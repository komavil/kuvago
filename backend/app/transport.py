# SPDX-License-Identifier: AGPL-3.0-or-later
"""Connexions TLS sortantes vers les équipements inventoriés (API vSphere, Proxmox, Redfish, XenAPI…).

Les équipements d'infrastructure ont souvent un certificat auto-signé, ou expiré, que l'inventaire doit pouvoir
joindre quand même. Désactiver la vérification enverrait les identifiants à n'importe qui en position d'intercepteur.
Deux modes, choisis par cible :

- « epingle » : le certificat feuille présenté doit avoir l'empreinte SHA-256 enregistrée (relevée à l'ajout de la
  cible et approuvée par l'administrateur). Le contrôle se fait juste après la poignée de main TLS, AVANT le moindre
  octet HTTP : un équipement qui présente un autre certificat ne reçoit jamais les identifiants. La date n'est pas
  contrôlée (un certificat expiré doit rester joignable pour être inventorié) ;
- « autorite » : vérification X.509 classique (nom d'hôte compris) contre les autorités données en PEM, ou celles du
  système si aucune n'est donnée.

Un équipement dont le certificat change (renouvellement) doit être réapprouvé : nouvelle empreinte relevée, montrée,
approuvée par l'administrateur ; d'ici là aucune connexion à identifiants ne part vers lui.

Échéance ferme : les délais des bibliothèques HTTP valent par lecture ; un équipement qui envoie un octet de temps
en temps (poignée de main, en-têtes, corps) tiendrait une collecte indéfiniment. Les sockets ouvertes par ces
contextes pendant une collecte sont donc suivies (`Coupure`, posée par `connecteurs.echeance_collecte`) et coupées à
l'échéance (revue 0.2.0 KL2-ATK-01 / KL2-SYS-06)."""
from __future__ import annotations

import hashlib
import socket
import ssl
import threading

import httpx

DELAI = 20.0


_SUIVI = threading.local()


class Coupure:
    """Sockets TLS ouvertes pendant une collecte ; `couper()` (minuteur de l'échéance, autre fil) les ferme en lecture
    et en écriture, ce qui débloque toute lecture en cours, et refuse toute nouvelle connexion."""

    def __init__(self):
        self.sockets: list = []
        self.coupe = False
        self._verrou = threading.Lock()

    def ajouter(self, sock) -> None:
        """`sock` : socket TCP pas encore chiffrée. wrap_socket la détache (son descripteur passe à la SSLSocket) :
        on garde un double du descripteur, et shutdown() sur ce double coupe la connexion elle-même — poignée de main
        comprise."""
        with self._verrou:
            if self.coupe:
                raise OSError("échéance de la collecte atteinte : connexion refusée")
            self.sockets.append(sock.dup())

    def couper(self) -> None:
        with self._verrou:
            self.coupe = True
            liste = list(self.sockets)
        for sock in liste:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def fermer(self) -> None:
        """Fin de la collecte : doubles des descripteurs fermés (les connexions restent à leurs propriétaires)."""
        with self._verrou:
            liste, self.sockets = self.sockets, []
        for sock in liste:
            try:
                sock.close()
            except OSError:
                pass


def poser_coupure(c: Coupure | None) -> None:
    _SUIVI.coupure = c


class _Suivi:
    """Mélange des contextes TLS des cibles : la socket est inscrite à la coupure de la collecte en cours."""

    def wrap_socket(self, sock, *a, **k):
        c = getattr(_SUIVI, "coupure", None)
        if c is not None:
            c.ajouter(sock)
        return super().wrap_socket(sock, *a, **k)


class EmpreinteDifferente(ssl.SSLError):
    """Le certificat présenté n'est pas celui qui a été approuvé."""

    def __init__(self, attendue: str, vue: str):
        super().__init__(f"empreinte présentée {vue} ≠ empreinte approuvée {attendue}")
        self.attendue, self.vue = attendue, vue


def normaliser_empreinte(e: str) -> str:
    """« AB:CD:… », « abcd… » → 64 caractères hexadécimaux minuscules ; ValueError sinon."""
    h = (e or "").replace(":", "").replace(" ", "").strip().lower()
    if len(h) != 64 or any(c not in "0123456789abcdef" for c in h):
        raise ValueError("empreinte SHA-256 attendue (64 caractères hexadécimaux)")
    return h


def empreinte_der(der: bytes) -> str:
    return hashlib.sha256(der).hexdigest()


class ContexteEpingle(_Suivi, ssl.SSLContext):
    """SSLContext qui refuse, juste après la poignée de main, un certificat feuille d'une autre empreinte."""

    attendue: str = ""

    def wrap_socket(self, *a, **k):                      # httpx (synchrone) passe par ici
        s = super().wrap_socket(*a, **k)
        self._controler(s)
        return s

    def _controler(self, s) -> None:
        der = s.getpeercert(binary_form=True) or b""
        vue = empreinte_der(der)
        if vue != self.attendue:
            try:
                s.close()
            finally:
                raise EmpreinteDifferente(self.attendue, vue)


def contexte_epingle(empreinte: str) -> ContexteEpingle:
    ctx = ContexteEpingle(ssl.PROTOCOL_TLS_CLIENT)
    ctx.attendue = normaliser_empreinte(empreinte)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE                      # remplacé par la comparaison exacte de l'empreinte
    return ctx


class ContexteAutorite(_Suivi, ssl.SSLContext):
    """Vérification X.509 classique (contexte de ssl.create_default_context), sockets suivies."""


def contexte_autorite(autorites_pem: str | None = None) -> ssl.SSLContext:
    ctx = ssl.create_default_context(cadata=autorites_pem) if autorites_pem else ssl.create_default_context()
    ctx.__class__ = ContexteAutorite
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def contexte(cible: dict) -> ssl.SSLContext:
    """Contexte TLS d'une cible : `verification` = "epingle" (défaut, `empreinte` exigée) ou "autorite"."""
    mode = cible.get("verification") or "epingle"
    if mode == "autorite":
        return contexte_autorite(cible.get("autorites_pem") or None)
    if mode == "epingle":
        if not cible.get("empreinte"):
            raise ValueError("cible sans empreinte approuvée : relever et approuver le certificat d'abord")
        return contexte_epingle(cible["empreinte"])
    raise ValueError(f"mode de vérification inconnu : {mode}")


def client(cible: dict, base_url: str, delai: float = DELAI, **k) -> httpx.Client:
    """Client HTTP synchrone vers une cible ; ne suit jamais les redirections (un 30x vers un autre hôte
    emporterait les identifiants). Aucune compression demandée (`Accept-Encoding: identity`) : httpx décode gzip /
    deflate / zstd sans borne avant que la taille ne soit contrôlée (bombe de décompression d'un équipement hostile,
    revue 0.0.1 KF-ATK-01) ; une réponse compressée quand même est refusée par la session."""
    return httpx.Client(base_url=base_url, verify=contexte(cible), timeout=delai, follow_redirects=False,
                        headers={"User-Agent": "kuvago", "Accept-Encoding": "identity"}, trust_env=False, **k)
