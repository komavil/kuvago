# SPDX-License-Identifier: AGPL-3.0-or-later
"""Outils communs aux connecteurs d'API : requêtes bornées, erreurs lisibles.

- Toute connexion passe par `transport.client()` (empreinte épinglée ou autorité vérifiée, pas de redirection suivie).
- Une réponse est lue par morceaux et abandonnée au-delà de `LIMITE_OCTETS` ; une liste au-delà de `LIMITE_ELEMENTS`.
- Toute anomalie devient une `ErreurConnecteur` de clé `connecteur.<type>.<cas>` et de détail en français ; le détail
  ne contient jamais d'identifiant, de jeton ni de clé privée (`nettoyer` retire les valeurs secrètes connues).
- Une réponse refusée garde le texte que l'équipement donne (`Reponse.refus()` : code HTTP puis message), jamais le
  code seul."""
from __future__ import annotations

import json as _json
import ssl
import time
from http import HTTPStatus
from dataclasses import dataclass, field

import httpx

from .. import transport
from . import ErreurConnecteur, temps_restant

DUREE_MAX_REPONSE = 60.0                 # lecture complète d'une réponse, secondes au plus
LIMITE_OCTETS = 4 * 1024 * 1024
LIMITE_ELEMENTS = 1000
LIMITE_DETAIL = 300
LIMITE_MESSAGE = 200                     # texte d'erreur repris d'un équipement dans un détail

def erreur(type_: str, cas: str, detail: str) -> ErreurConnecteur:
    return ErreurConnecteur(f"connecteur.{type_}.{cas}", detail)


def nettoyer(texte, secrets=()) -> str:
    """Texte venu d'un équipement, rendu affichable : secrets connus masqués, caractères de contrôle retirés, borné."""
    s = str(texte if texte is not None else "")
    for v in secrets:
        if isinstance(v, str) and len(v) >= 3:
            s = s.replace(v, "***")
    s = "".join(c if c.isprintable() else " " for c in s)
    return s[:LIMITE_DETAIL]


def _cause(e: BaseException, classe):
    vus = set()
    while e is not None and id(e) not in vus:
        if isinstance(e, classe):
            return e
        vus.add(id(e))
        e = e.__cause__ or e.__context__
    return None


@dataclass
class Reponse:
    code: int
    entetes: httpx.Headers
    corps: bytes
    der_presente: bytes | None = None          # certificat feuille présenté par le serveur (si demandé)
    type_: str = ""
    raison: str = ""                           # texte de la ligne d'état HTTP (« No such cluster node »…)
    secrets: tuple = ()                        # valeurs à masquer dans un texte repris de la réponse

    def message(self) -> str:
        """Texte d'erreur renvoyé par l'équipement, affichable (secrets masqués, borné) ; « » s'il n'y en a pas."""
        return message_equipement(self.corps, self.raison, self.secrets)

    def refus(self) -> str:
        """« code HTTP 500 : No such cluster node » — le code, puis le texte de l'équipement quand il en donne un."""
        m = self.message()
        return f"code HTTP {self.code}" + (f" : {m}" if m else "")

    def json(self, quoi: str = "réponse"):
        try:
            return _json.loads(self.corps.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError):      # RecursionError : KF-ATK-06
            raise erreur(self.type_, "reponse_invalide", f"{quoi} : JSON attendu (code HTTP {self.code})") from None


@dataclass
class Session:
    """Client HTTP d'un connecteur : `requete()` lève une ErreurConnecteur lisible au lieu d'une exception brute."""
    connecteur: object
    secrets: tuple = field(default_factory=tuple)

    def __post_init__(self):
        self.t = self.connecteur.type
        try:
            self.h = transport.client(self.connecteur.cible, self.connecteur.base)
        except (ValueError, KeyError, ssl.SSLError) as e:
            raise erreur(self.t, "cible_invalide", f"cible mal définie : {nettoyer(e)}") from None
        self.entetes: dict[str, str] = {}

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.fermer()

    def fermer(self):
        try:
            self.h.close()
        except Exception:  # noqa: BLE001 - fermeture best-effort
            pass

    def requete(self, methode: str, chemin: str, *, entetes: dict | None = None, json=None, data=None, auth=None,
                presente: bool = False, contenu: bytes | None = None) -> Reponse:
        """`data` : formulaire (dict) ; `contenu` : corps brut déjà encodé (XML SOAP…)."""
        tous = dict(self.entetes)
        tous.update(entetes or {})
        try:
            req = self.h.build_request(methode, chemin, headers=tous, json=json, data=data, content=contenu)
            r = self.h.send(req, auth=auth, stream=True)
        except ErreurConnecteur:                         # corps diffusé qui se refuse lui-même (paquet modifié)
            raise
        except Exception as e:  # noqa: BLE001 - toute erreur réseau devient une ErreurConnecteur
            raise self._erreur_reseau(e) from None
        try:
            der = None
            if presente:
                der = _der_presente(r)
            morceaux, total = [], 0
            duree = temps_restant(DUREE_MAX_REPONSE, self.t)          # échéance de la collecte entière
            echeance = time.monotonic() + duree
            codage = r.headers.get("content-encoding", "identity").strip().lower()
            if codage not in ("", "identity"):          # jamais décompressé (bombe zstd / gzip : KF-ATK-01)
                raise erreur(self.t, "reponse_invalide", f"réponse compressée refusée ({codage[:20]})")
            for m in r.iter_raw():                       # octets reçus tels quels, comptés avant tout décodage
                if time.monotonic() > echeance:          # octets au compte-gouttes (revue 0.0.1 R-02)
                    raise erreur(self.t, "injoignable", f"réponse trop lente (plus de {duree:g} s)")
                total += len(m)
                if total > LIMITE_OCTETS:
                    raise erreur(self.t, "reponse_invalide",
                                 f"réponse trop volumineuse (plus de {LIMITE_OCTETS // (1024 * 1024)} Mio)")
                morceaux.append(m)
        except ErreurConnecteur:
            raise
        except Exception as e:  # noqa: BLE001
            raise self._erreur_reseau(e) from None
        finally:
            r.close()
        if 300 <= r.status_code < 400:
            raise erreur(self.t, "reponse_invalide",
                         f"redirection refusée (code HTTP {r.status_code}) : l'adresse ou le port de la cible est à "
                         "corriger")
        return Reponse(r.status_code, r.headers, b"".join(morceaux), der, self.t, r.reason_phrase or "",
                       tuple(self.secrets))

    def _erreur_reseau(self, e: BaseException) -> ErreurConnecteur:
        try:
            temps_restant(1.0, self.t)               # échéance passée : sockets coupées par la collecte → délai
        except ErreurConnecteur as d:
            return d
        ep = _cause(e, transport.EmpreinteDifferente)
        if ep is not None:
            return erreur(self.t, "empreinte_differente",
                          f"le certificat présenté (SHA-256 {ep.vue}) n'est pas celui qui a été approuvé : aucune "
                          "donnée envoyée")
        if _cause(e, ssl.SSLCertVerificationError) is not None:
            return erreur(self.t, "certificat_refuse",
                          "le certificat présenté n'est pas reconnu par les autorités configurées : aucune donnée "
                          "envoyée")
        if _cause(e, httpx.TimeoutException) is not None:
            return erreur(self.t, "injoignable", "délai dépassé")
        return erreur(self.t, "injoignable", f"connexion impossible ({type(e).__name__} : {nettoyer(e, self.secrets)})")


_RAISONS_HTTP = frozenset(p.phrase.lower() for p in HTTPStatus)


def _textes(v, limite: int = 4) -> list[str]:
    """Textes d'une valeur JSON d'erreur : chaîne, liste de chaînes, ou objet {paramètre: texte}."""
    if isinstance(v, str):
        return [v] if v.strip() else []
    if isinstance(v, dict):
        return [f"{k} : {x}" for k, x in list(v.items())[:limite] if isinstance(x, str) and x.strip()]
    if isinstance(v, list):
        return [x for x in v[:limite] if isinstance(x, str) and x.strip()]
    return []


def message_equipement(corps: bytes, raison: str = "", secrets=()) -> str:
    """Texte d'erreur d'une réponse HTTP refusée, tel que l'équipement le donne :
    - Proxmox VE : champs `message` et `errors` ({paramètre: texte}) du JSON, sinon la ligne d'état HTTP, où pveproxy
      met le texte de l'erreur (« 500 No such cluster node ») ;
    - Redfish (DSP0266) : `error.@Message.ExtendedInfo[].Message`, sinon `error.message` ;
    - autre : la ligne d'état HTTP quand elle n'est pas le libellé normal du code (« Internal Server Error »).
    Jamais le corps brut (page HTML d'un mandataire, données) : seulement ces champs, nettoyés et bornés."""
    morceaux: list[str] = []
    d = None
    if corps and len(corps) <= 65536:
        try:
            d = _json.loads(corps.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError):
            d = None
    if isinstance(d, dict):
        e = d.get("error")
        if isinstance(e, dict):
            info = e.get("@Message.ExtendedInfo")
            if isinstance(info, list):
                morceaux += [m["Message"] for m in info[:3] if isinstance(m, dict) and isinstance(m.get("Message"), str)
                             and m["Message"].strip()]
            if not morceaux:
                morceaux += _textes(e.get("message"))
        elif isinstance(e, str):
            morceaux += _textes(e)
        morceaux += _textes(d.get("message"))
        morceaux += _textes(d.get("errors"))
    if not morceaux and raison and raison.strip().lower() not in _RAISONS_HTTP:
        morceaux.append(raison)
    vus, uniques = set(), []
    for m in morceaux:
        m = " ".join(m.split())
        if m and m not in vus:
            vus.add(m)
            uniques.append(m)
    return nettoyer(" ; ".join(uniques), secrets)[:LIMITE_MESSAGE]


def _der_presente(r: httpx.Response) -> bytes | None:
    flux = r.extensions.get("network_stream")
    ssl_obj = flux.get_extra_info("ssl_object") if flux is not None else None
    return ssl_obj.getpeercert(True) if ssl_obj is not None else None


def liste_bornee(type_: str, valeur, quoi: str) -> list:
    if not isinstance(valeur, list):
        raise erreur(type_, "reponse_invalide", f"{quoi} : liste attendue")
    if len(valeur) > LIMITE_ELEMENTS:
        raise erreur(type_, "reponse_invalide", f"{quoi} : plus de {LIMITE_ELEMENTS} éléments")
    return valeur


def texte(type_: str, valeur, quoi: str, maxi: int = 512) -> str:
    if not isinstance(valeur, str) or not valeur or len(valeur) > maxi:
        raise erreur(type_, "reponse_invalide", f"{quoi} : texte attendu")
    return valeur


def entier(type_: str, valeur, quoi: str, mini: int | None = None, maxi: int | None = None) -> int:
    if isinstance(valeur, bool) or not isinstance(valeur, int) or (mini is not None and valeur < mini) or \
            (maxi is not None and valeur > maxi):
        raise erreur(type_, "reponse_invalide", f"{quoi} : entier attendu")
    return valeur
