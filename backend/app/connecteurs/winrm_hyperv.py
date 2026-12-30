# SPDX-License-Identifier: AGPL-3.0-or-later
"""Connecteur Hyper-V par WinRM (type `winrm_hyperv`) : lance à distance des **scripts PowerShell fixes** de kuvago
(état d'un nœud de cluster de basculement, mise en pause avec drainage, reprise ; `maintenance.py`), les valeurs
passant en paramètres PowerShell, jamais dans le texte du script.

Copie adaptée du connecteur de kartovia (même auteur, même licence) : transport, contrôle du certificat, adaptateur
requests borné, jeton de liaison de canal et erreurs lisibles repris tels quels ; la collecte d'inventaire (script
windows-hyperv.ps1 et son analyse) retirée, `lancer()` ajouté.

Transport (sources : https://learn.microsoft.com/en-us/windows/win32/winrm/installation-and-configuration-for-windows-remote-management
— écouteur HTTPS sur 5986, `winrm quickconfig -transport:https` ; https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/winrm-security
— Kerberos par défaut avec un nom en domaine, NTLM sinon, NTLM ne prouve pas l'identité du serveur, d'où HTTPS ;
bibliothèque pypsrp 0.10 https://github.com/jborean93/pypsrp, MIT) :
- **HTTPS seulement** (WinRM 5986), jamais HTTP 5985 : l'identité du serveur est le certificat de l'écouteur, relevé
  et approuvé avant tout identifiant (`identite.relever_tls`, même flux que les autres cibles TLS) ;
- le certificat est contrôlé par le contexte TLS de kuvago (`transport.contexte`) passé à urllib3 sous pypsrp :
  en mode « epingle », l'empreinte SHA-256 du certificat feuille est comparée juste après la poignée de main, avant
  le premier octet HTTP (le jeton NTLM de négociation compris) ; en mode « autorite », vérification X.509 contre les
  autorités de la cible seulement ;
- pas de proxy, pas de redirection, aucune compression acceptée, chaque réponse HTTP lue par morceaux et abandonnée
  au-delà de LIMITE_REPONSE, sortie totale bornée à LIMITE_SORTIE, échéance de l'échange contrôlée à chaque lecture ;
- authentification : `negotiate` (Kerberos si disponible, NTLMv2 sinon), `ntlm`, `kerberos` ; jeton de liaison de
  canal (CBT, RFC 5929 tls-server-end-point) envoyé sur HTTPS ; **Basic et CredSSP refusés** ; aucun certificat
  client.

Droits : le compte doit ouvrir une session PowerShell à distance et piloter le cluster (Suspend-ClusterNode /
Resume-ClusterNode : droits d'administration du cluster). Options de cible : `winrm_auth` (negotiate | ntlm |
kerberos). Secret : {utilisateur, mot_de_passe} (« DOMAINE\\compte » ou « compte@domaine »)."""
from __future__ import annotations

import logging
import socket
import ssl
import threading
import time
import warnings

import requests
import requests.adapters
import urllib3.exceptions

from .. import transport
from . import Connecteur, ErreurConnecteur, Releve, enregistrer, temps_restant
from ._commun import _cause, erreur, nettoyer

T = "winrm_hyperv"
AUTHS = ("negotiate", "ntlm", "kerberos")
# une réponse HTTP WS-Management : pypsrp demande des enveloppes de 150 Kio (max_envelope_size 153600) ; 2 Mio
# laissent de la marge sans permettre à un écouteur hostile de faire gonfler l'analyse XML (16 Mio de petits éléments
# = 483 Mio de mémoire mesurés, revue 0.2.0 KL2-ATK-02)
LIMITE_REPONSE = 2 * 1024 * 1024
LIMITE_SORTIE = 4 * 1024 * 1024            # sortie d'un script de kuvago (quelques lignes JSON)
DUREE_SCRIPT = 300.0                       # durée du script sur l'hôte, au plus (dans l'échéance de la collecte)
DUREE_ECHANGE = DUREE_SCRIPT + 60.0        # tout l'échange WinRM, coupé ferme à l'échéance (KL2-ATK-01)
# urllib3 signale toute connexion sans vérification X.509 ; en mode « epingle » le certificat est contrôlé par son
# empreinte (ContexteEpingle), l'avertissement ne s'applique pas (kuvago n'utilise urllib3 que pour WinRM)
warnings.filterwarnings("ignore", message="Unverified HTTPS request", category=urllib3.exceptions.InsecureRequestWarning)
# pypsrp écrit en WARNING, sans borne, toute sortie de l'hôte qui n'est pas du XML attendu (serializer) : un hôte
# hostile ferait tourner le journal (volatile, plafonné sur l'appliance) et y forgerait des lignes (revue 0.2.0
# KL2-SYS-04). Seules les erreurs de la bibliothèque passent ; kuvago journalise lui-même ses refus, nettoyés.
logging.getLogger("pypsrp").setLevel(logging.ERROR)
logging.getLogger("spnego").setLevel(logging.ERROR)


def kerberos_disponible() -> bool:
    """Kerberos demande python-gssapi et une bibliothèque krb5, absents de l'image et de l'appliance : sans eux, le
    choix « kerberos » est refusé avant toute connexion (revue 0.2.0 KL2-SYS-02) au lieu d'échouer après un premier
    échange en « injoignable »."""
    try:
        import gssapi  # noqa: F401
    except Exception:  # noqa: BLE001 — module absent ou bibliothèque krb5 introuvable
        return False
    return True


def _installer_cbt() -> None:
    """Jeton de liaison de canal (RFC 5929 tls-server-end-point) : pypsrp lit le certificat du serveur dans la socket
    de la réponse (`response.raw._fp.fp.raw._sock`), qui n'existe plus quand AdaptateurBorne a lu et borné le corps.
    Le certificat est donc gardé par le contexte TLS à la poignée de main (`contexte_temoin`), posé sur la réponse par
    l'adaptateur (`_kuvago_der`) et rendu ici ;
    sans lui, l'écouteur réglé en « Strict » (CbtHardeningLevel) refuserait l'authentification, et en « Relaxed » une
    authentification NTLM relayée par un intercepteur ne serait pas détectée."""
    from pypsrp import negotiate

    origine = negotiate.HTTPNegotiateAuth._get_cbt_data
    if getattr(origine, "_kuvago", False):
        return

    def cbt(response):
        der = getattr(response, "_kuvago_der", None)
        if der:
            return b"tls-server-end-point:" + negotiate.HTTPNegotiateAuth._get_certificate_hash(der)
        return origine(response)
    cbt._kuvago = True
    negotiate.HTTPNegotiateAuth._get_cbt_data = staticmethod(cbt)


class _Temoin:
    """Contexte TLS de la cible qui garde le certificat présenté (contrôlé) pour le jeton de liaison de canal, et les
    sockets ouvertes pour pouvoir les couper à l'échéance de la collecte (`couper`) : les délais de requests / urllib3
    ne valent que par lecture, un écouteur qui envoie un octet de temps en temps (en-têtes ou corps, poignée de main
    comprise) tiendrait la collecte — et toute la boucle de collecte — indéfiniment (revue 0.2.0 KL2-ATK-01)."""
    der: bytes | None = None
    coupe: bool = False

    def wrap_socket(self, sock, *a, **k):
        if self.coupe:
            raise erreur(T, "delai", "collecte WinRM arrêtée à l'échéance")
        self.__dict__.setdefault("sockets", []).append(sock.dup())   # wrap_socket détache sock (transport.Coupure)
        s = super().wrap_socket(sock, *a, **k)         # empreinte contrôlée d'abord (transport.ContexteEpingle)
        self.der = s.getpeercert(True)
        return s

    def couper(self) -> None:
        self.coupe = True
        for sock in self.__dict__.get("sockets", []):
            try:
                sock.shutdown(socket.SHUT_RDWR)        # débloque toute lecture en cours sur cette socket
            except OSError:
                pass

    def fermer(self) -> None:
        for sock in self.__dict__.pop("sockets", []):
            try:
                sock.close()
            except OSError:
                pass


class _TemoinEpingle(_Temoin, transport.ContexteEpingle):
    pass


class _TemoinAutorite(_Temoin, transport.ContexteAutorite):
    pass


def contexte_temoin(cible: dict) -> ssl.SSLContext:
    """transport.contexte(cible) (mêmes contrôles) qui garde en plus le certificat présenté dans `.der`."""
    ctx = transport.contexte(cible)
    ctx.__class__ = _TemoinEpingle if isinstance(ctx, transport.ContexteEpingle) else _TemoinAutorite
    return ctx


class _Refus(requests.adapters.BaseAdapter):
    """Toute URL hors https:// (http:// en clair) : refusée sans connexion."""

    def send(self, request, **k):
        raise erreur(T, "cible_invalide", "WinRM en HTTP refusé : écouteur HTTPS (5986) seulement")

    def close(self):
        pass


class AdaptateurBorne(requests.adapters.HTTPAdapter):
    """Adaptateur requests de la session pypsrp : contexte TLS de kuvago (empreinte épinglée ou autorités de la
    cible), réponses bornées en taille et en durée, compression refusée."""

    def __init__(self, ctx: ssl.SSLContext, autorite: bool, secrets: tuple = ()):
        self._ctx, self._autorite, self._secrets = ctx, autorite, secrets
        self.octets = 0
        super().__init__(max_retries=0)

    def init_poolmanager(self, connections, maxsize, block=False, **kw):
        kw["ssl_context"] = self._ctx
        super().init_poolmanager(connections, maxsize, block, **kw)

    def proxy_manager_for(self, proxy, **kw):              # jamais de proxy (trust_env coupé en plus)
        raise erreur(T, "cible_invalide", "proxy refusé pour WinRM")

    def build_connection_pool_key_attributes(self, request, verify, cert=None):
        hote, pool = super().build_connection_pool_key_attributes(request, verify, cert)
        pool["cert_reqs"] = "CERT_REQUIRED" if self._autorite else "CERT_NONE"
        pool.pop("ca_certs", None)
        pool.pop("ca_cert_dir", None)
        return hote, pool

    def cert_verify(self, conn, url, verify, cert):
        # requests ajouterait le magasin de certifi (DEFAULT_CA_BUNDLE_PATH) aux autorités : le contexte de la cible
        # décide seul (épinglage, ou autorités de la cible / du système)
        conn.cert_reqs = "CERT_REQUIRED" if self._autorite else "CERT_NONE"
        conn.ca_certs = None
        conn.ca_cert_dir = None

    def send(self, request, stream=False, timeout=None, verify=True, cert=None, proxies=None):
        r = super().send(request, stream=True, timeout=timeout, verify=verify, cert=cert, proxies=None)
        try:
            r._kuvago_der = getattr(self._ctx, "der", None)     # certificat de la poignée de main (CBT)
            codage = r.headers.get("content-encoding", "identity").strip().lower()
            if codage not in ("", "identity"):
                raise erreur(T, "reponse_invalide", f"réponse compressée refusée ({codage[:20]})")
            duree = temps_restant(120.0, T)
            echeance = time.monotonic() + duree
            morceaux, total = [], 0
            while True:
                # read1 : rend ce qui est arrivé sans attendre 64 Kio pleins, l'échéance est contrôlée à chaque
                # réception (stream(65536) cumulait, KL2-ATK-01)
                m = r.raw.read1(65536, decode_content=False)
                if not m:
                    break
                if time.monotonic() > echeance:
                    raise erreur(T, "injoignable", f"réponse trop lente (plus de {duree:g} s)")
                total += len(m)
                if total > LIMITE_REPONSE:
                    raise erreur(T, "sortie_trop_grosse",
                                 f"réponse WS-Management de plus de {LIMITE_REPONSE // 1048576} Mio")
                morceaux.append(m)
            self.octets += total
            if self.octets > LIMITE_SORTIE * 4:            # l'échange entier (enveloppes XML, base64, fragments)
                raise erreur(T, "sortie_trop_grosse", "échange WinRM trop volumineux")
        except BaseException:
            r.close()
            raise
        r._content = b"".join(morceaux)
        r._content_consumed = True
        r.raw.release_conn()                               # même connexion pour la suite de NTLM / Kerberos
        if 300 <= r.status_code < 400:
            r.close()
            raise erreur(T, "reponse_invalide", f"redirection refusée (code HTTP {r.status_code})")
        return r


@enregistrer
class WinRMHyperV(Connecteur):
    type = T
    libelle = "Hyper-V par WinRM (HTTPS 5986, lecture seule)"
    plateformes = ("hyperv",)
    port_defaut = 5986
    transport = "tls"

    def _wsman(self, u: str, p: str):
        from pypsrp.wsman import WSMan
        _installer_cbt()

        auth = self.options.get("winrm_auth") or "negotiate"
        if auth not in AUTHS:
            raise erreur(T, "cible_invalide", "option winrm_auth : negotiate, ntlm ou kerberos (Basic et CredSSP "
                                              "refusés)")
        if auth == "kerberos" and not kerberos_disponible():
            raise erreur(T, "cible_invalide", "Kerberos non disponible sur ce système (python-gssapi / krb5 absents) : "
                                              "choisir negotiate ou ntlm")
        try:
            ctx = contexte_temoin(self.cible)
        except (ValueError, ssl.SSLError) as e:
            raise erreur(T, "cible_invalide", f"cible mal définie : {nettoyer(e)}") from None
        delai = int(max(1, min(60, temps_restant(30.0, T))))
        w = WSMan(self.cible["hote"].strip("[]"), port=int(self.cible.get("port") or self.port_defaut), username=u,
                  password=p, ssl=True, auth=auth, cert_validation=True, connection_timeout=delai,
                  read_timeout=delai + 30, operation_timeout=20, encryption="auto", no_proxy=True,
                  reconnection_retries=0)
        tr = w.transport
        construire = tr._build_session
        self._ctx = ctx
        adaptateur = AdaptateurBorne(ctx, (self.cible.get("verification") or "epingle") == "autorite", (u, p))

        def session():
            s = construire()
            s.trust_env = False                        # ni HTTPS_PROXY, ni REQUESTS_CA_BUNDLE, ni .netrc
            s.proxies = {}
            s.verify = True                             # cert_reqs décidé par l'adaptateur (épinglage / autorité)
            s.max_redirects = 0
            s.headers["User-Agent"] = "kuvago"
            s.mount("https://", adaptateur)
            s.mount("http://", _Refus())
            return s
        tr._build_session = session
        return w

    def executer(self, wsman, script: str, parametres: dict | None = None) -> list:
        """Script lancé dans un espace d'exécution distant (sans profil) ; morceaux de texte rendus dans l'ordre.
        Le script est un texte fixe de kuvago ; les valeurs (nom du nœud…) passent en **paramètres PowerShell**,
        jamais assemblées dans le texte. Sortie bornée en taille et en durée au fil de la réception (poll_invoke)."""
        from pypsrp.powershell import PowerShell, PSInvocationState, RunspacePool

        with RunspacePool(wsman, no_profile=True) as pool:
            ps = PowerShell(pool)
            ps.add_script(script)
            for k, v in (parametres or {}).items():
                ps.add_parameter(k, v)
            ps.begin_invoke()
            echeance = time.monotonic() + temps_restant(DUREE_SCRIPT, T)
            while ps.state == PSInvocationState.RUNNING:
                if time.monotonic() > echeance:
                    try:
                        ps.stop()
                    except Exception:  # noqa: BLE001 - arrêt best-effort
                        pass
                    raise erreur(T, "delai", f"script de collecte trop long (plus de {DUREE_SCRIPT:g} s)")
                ps.poll_invoke()
                if sum(len(x) for x in ps.output if isinstance(x, str)) > LIMITE_SORTIE:
                    try:
                        ps.stop()
                    except Exception:  # noqa: BLE001
                        pass
                    raise erreur(T, "sortie_trop_grosse", "sortie du script trop grosse")
            if ps.had_errors and not ps.output:
                e = ps.streams.error[0] if ps.streams.error else None
                raise erreur(T, "commande", "le script a échoué sur l'hôte : " + nettoyer(str(e) if e else "erreur"))
            return list(ps.output)

    def lancer(self, script: str, parametres: dict | None = None, duree: float | None = None) -> list:
        """Ouvre la session WinRM, lance `script` (texte fixe) avec `parametres`, ferme ; échéance ferme de tout
        l'échange (sockets coupées, quoi que fasse l'écouteur : revue kartovia 0.2.0 KL2-ATK-01)."""
        u, p = self.secret.get("utilisateur"), self.secret.get("mot_de_passe")
        if not u or not p:
            raise erreur(T, "auth_refusee", "identifiants WinRM manquants (utilisateur et mot de passe)")
        duree = temps_restant(duree or DUREE_ECHANGE, T)
        minuterie = None
        try:
            w = self._wsman(u, p)
            minuterie = threading.Timer(duree, self._ctx.couper)
            minuterie.daemon = True
            minuterie.start()
            try:
                return self.executer(w, script, parametres)
            finally:
                try:
                    w.close()
                except Exception:  # noqa: BLE001 - fermeture best-effort
                    pass
        except ErreurConnecteur as e:
            if getattr(self, "_ctx", None) is not None and self._ctx.coupe and not e.cle.endswith(".delai"):
                raise erreur(T, "delai", f"échange WinRM trop long (plus de {duree:g} s) : coupé") from None
            raise
        except Exception as e:  # noqa: BLE001 - toute erreur pypsrp / requests devient une erreur lisible
            if getattr(self, "_ctx", None) is not None and self._ctx.coupe:
                raise erreur(T, "delai", f"échange WinRM trop long (plus de {duree:g} s) : coupé") from None
            raise self._erreur(e, (u, p)) from None
        finally:
            if minuterie is not None:
                minuterie.cancel()
            if getattr(self, "_ctx", None) is not None:
                self._ctx.fermer()

    def collecter(self) -> Releve:
        raise erreur(T, "non_pris_en_charge", "kuvago ne relève pas l'inventaire Hyper-V (lancer() seulement)")

    @staticmethod
    def _erreur(e: BaseException, secrets: tuple) -> ErreurConnecteur:
        from pypsrp.exceptions import AuthenticationError, WinRMTransportError, WSManFaultError

        interne = _cause(e, ErreurConnecteur)
        if interne is not None:
            return interne
        ep = _cause(e, transport.EmpreinteDifferente)
        if ep is not None:
            return erreur(T, "empreinte_differente", f"le certificat présenté (SHA-256 {ep.vue}) n'est pas celui qui "
                                                     "a été approuvé : aucune donnée envoyée")
        if _cause(e, ssl.SSLCertVerificationError) is not None:
            return erreur(T, "certificat_refuse", "le certificat présenté n'est pas reconnu par les autorités "
                                                  "configurées : aucune donnée envoyée")
        if isinstance(e, AuthenticationError) or (isinstance(e, WinRMTransportError) and
                                                  getattr(e, "code", None) == 401):
            return erreur(T, "auth_refusee", "l'hôte a refusé les identifiants WinRM")
        if isinstance(e, WinRMTransportError) and getattr(e, "code", None) == 403:
            return erreur(T, "droits_insuffisants", "session PowerShell à distance refusée à ce compte")
        if isinstance(e, WSManFaultError):
            return erreur(T, "faute", f"faute WS-Management : {nettoyer(getattr(e, 'reason', '') or e, secrets)}")
        if _cause(e, requests.exceptions.Timeout) is not None:
            return erreur(T, "delai", "délai dépassé")
        return erreur(T, "injoignable", f"connexion WinRM impossible ({type(e).__name__} : {nettoyer(e, secrets)})")
