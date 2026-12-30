# SPDX-License-Identifier: AGPL-3.0-or-later
"""Connecteur Hyper-V par WinRM (winrm_hyperv) contre un faux écouteur WinRM local (127.0.0.1, HTTPS, certificat
auto-signé jetable) : identité approuvée avant tout identifiant (aucun octet HTTP vers un certificat d'une autre
empreinte), proxys de l'environnement ignorés, HTTP en clair refusé, Basic / CredSSP refusés, réponses bornées et
compression refusée, refus d'authentification lisible et sans secret ; scripts fixes, valeurs passées en paramètres
PowerShell (jamais concaténées au texte du script), sortie bornée. Copie adaptée des tests de kartovia."""
import pytest
from app.connecteurs import ErreurConnecteur, charger, winrm_hyperv
from outils import ServeurTLS, feuille, pem
from outils_connecteurs import cible, cible_autre_empreinte

U, P = "KUVAG\\lecteur", "mdp-winrm-de-test"
charger()


def _connecteur(c, secret=None):
    return winrm_hyperv.WinRMHyperV(c, {"utilisateur": U, "mot_de_passe": P} if secret is None else secret)


def _refus_401(req):
    return 401, b"", {"WWW-Authenticate": "Negotiate"}


@pytest.fixture
def serveur():
    cert, k = feuille("hv01.exemple.test")
    with ServeurTLS([cert], k, {("POST", "/wsman"): _refus_401}) as s:
        s.cert = cert
        yield s


def _lancer(c):
    return c.lancer("Get-ClusterNode -Name $Noeud", {"Noeud": "hv01"}, 30)


def test_enregistre_comme_cible_tls_hyperv():
    t = charger()["winrm_hyperv"]
    assert t.transport == "tls" and t.port_defaut == 5986 and t.plateformes == ("hyperv",)


def test_empreinte_differente_aucun_octet_http(serveur):
    with pytest.raises(ErreurConnecteur) as e:
        _lancer(_connecteur(cible_autre_empreinte(serveur)))
    assert e.value.cle == "connecteur.winrm_hyperv.empreinte_differente"
    assert serveur.recues == []                     # ni requête, ni jeton de négociation : rien après la poignée TLS


def test_autorite_inconnue_refusee(serveur):
    autre, _ = feuille("autre-ca")
    c = {"hote": "127.0.0.1", "port": serveur.port, "verification": "autorite", "autorites_pem": pem(autre)}
    with pytest.raises(ErreurConnecteur) as e:
        _lancer(_connecteur(c))
    assert e.value.cle == "connecteur.winrm_hyperv.certificat_refuse" and serveur.recues == []


def test_identifiants_refuses_lisible_sans_secret(serveur):
    with pytest.raises(ErreurConnecteur) as e:
        _lancer(_connecteur(cible(serveur, serveur.cert)))
    assert e.value.cle == "connecteur.winrm_hyperv.auth_refusee"
    assert serveur.recues and all(r["chemin"] == "/wsman" for r in serveur.recues)
    tout = repr(serveur.recues)
    assert P not in tout and P not in e.value.detail
    assert all(r["entetes"].get("User-Agent") == "kuvago" for r in serveur.recues)


def test_proxy_de_l_environnement_ignore(serveur, monkeypatch):
    for v in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY"):
        monkeypatch.setenv(v, "http://127.0.0.1:9")
    monkeypatch.setenv("REQUESTS_CA_BUNDLE", "/nexistepas")
    with pytest.raises(ErreurConnecteur) as e:
        _lancer(_connecteur(cible(serveur, serveur.cert)))
    assert e.value.cle == "connecteur.winrm_hyperv.auth_refusee" and serveur.recues   # joint en direct


@pytest.mark.parametrize("auth", ["basic", "credssp", "certificate", "xx"])
def test_basic_credssp_refuses(serveur, auth):
    with pytest.raises(ErreurConnecteur) as e:
        _lancer(_connecteur(cible(serveur, serveur.cert, winrm_auth=auth)))
    assert e.value.cle == "connecteur.winrm_hyperv.cible_invalide" and serveur.recues == []


def test_kerberos_indisponible_refuse_avant_connexion(serveur, monkeypatch):
    """Revue 0.2.0 KL2-SYS-02 : sans python-gssapi, « kerberos » est refusé avant tout octet (il partait sur le
    réseau puis échouait en « injoignable »)."""
    monkeypatch.setattr(winrm_hyperv, "kerberos_disponible", lambda: False)
    with pytest.raises(ErreurConnecteur) as e:
        _lancer(_connecteur(cible(serveur, serveur.cert, winrm_auth="kerberos")))
    assert e.value.cle == "connecteur.winrm_hyperv.cible_invalide" and "Kerberos" in str(e.value.detail)
    assert serveur.recues == []


def test_journal_de_pypsrp_borne():
    """Revue 0.2.0 KL2-SYS-04 : les avertissements de pypsrp (sortie non XML de l'hôte recopiée sans borne) ne vont
    pas au journal."""
    import logging
    assert not logging.getLogger("pypsrp.serializer").isEnabledFor(logging.WARNING)
    assert not logging.getLogger("spnego").isEnabledFor(logging.WARNING)


def test_identifiants_manquants(serveur):
    with pytest.raises(ErreurConnecteur) as e:
        _lancer(_connecteur(cible(serveur, serveur.cert), {}))
    assert e.value.cle == "connecteur.winrm_hyperv.auth_refusee" and serveur.recues == []


def test_reponse_trop_grosse(monkeypatch):
    cert, k = feuille("hv01")
    monkeypatch.setattr(winrm_hyperv, "LIMITE_REPONSE", 4096)
    with ServeurTLS([cert], k, {("POST", "/wsman"): lambda r: (401, b"x" * 10000,
                                                                {"WWW-Authenticate": "Negotiate"})}) as s:
        with pytest.raises(ErreurConnecteur) as e:
            _lancer(_connecteur(cible(s, cert)))
    assert e.value.cle == "connecteur.winrm_hyperv.sortie_trop_grosse"


def test_reponse_compressee_refusee():
    cert, k = feuille("hv01")
    with ServeurTLS([cert], k, {("POST", "/wsman"): lambda r: (401, b"\x1f\x8b", {"Content-Encoding": "gzip",
                                                                               "WWW-Authenticate": "Negotiate"})}) as s:
        with pytest.raises(ErreurConnecteur) as e:
            _lancer(_connecteur(cible(s, cert)))
    assert e.value.cle == "connecteur.winrm_hyperv.reponse_invalide"


def test_redirection_refusee():
    cert, k = feuille("hv01")
    with ServeurTLS([cert], k, {("POST", "/wsman"): lambda r: (302, b"", {"Location": "https://ailleurs.test/"})}) \
            as s:
        with pytest.raises(ErreurConnecteur) as e:
            _lancer(_connecteur(cible(s, cert)))
    assert e.value.cle == "connecteur.winrm_hyperv.reponse_invalide" and len(s.recues) == 1


def test_http_en_clair_refuse():
    with pytest.raises(ErreurConnecteur) as e:
        winrm_hyperv._Refus().send(None)
    assert e.value.cle == "connecteur.winrm_hyperv.cible_invalide"


# ------------------------------------------------------------------------------- scripts fixes, paramètres
def test_valeurs_en_parametres_jamais_dans_le_script(serveur, monkeypatch):
    """Le nom du nœud (donnée de l'admin) ne touche jamais le texte du script : paramètre PowerShell seulement."""
    from app.pilotes import hyperv
    vu = []

    def executer(self, wsman, script, parametres=None):
        vu.append((script, parametres))
        return ['{"etat": "Paused", "drainage": "Completed", "version": "10.0.26100"}']
    monkeypatch.setattr(winrm_hyperv.WinRMHyperV, "executer", executer)
    p = hyperv.PiloteHyperV(cible(serveur, serveur.cert), {"utilisateur": U, "mot_de_passe": P}, "hv01")
    assert p.etat()["maintenance"] is True
    p.entrer()
    p.sortir()
    assert [v[0] for v in vu] == [hyperv.SCRIPT_ETAT, hyperv.SCRIPT_ENTRER, hyperv.SCRIPT_SORTIR]
    assert all(v[1] == {"Noeud": "hv01"} for v in vu)
    for sc in (hyperv.SCRIPT_ETAT, hyperv.SCRIPT_ENTRER, hyperv.SCRIPT_SORTIR):
        assert sc.startswith("param([Parameter(Mandatory=$true)][string]$Noeud)")
    assert "-ComputerName" not in hyperv.SCRIPT_ETAT          # pas de second saut (identifiants non délégués)


def test_drainage_en_echec_est_une_erreur(serveur, monkeypatch):
    from app.pilotes import hyperv
    monkeypatch.setattr(winrm_hyperv.WinRMHyperV, "executer",
                        lambda self, w, s, p=None: ['{"etat": "Up", "drainage": "Failed"}'])
    with pytest.raises(ErreurConnecteur) as e:
        hyperv.PiloteHyperV(cible(serveur, serveur.cert), {"utilisateur": U, "mot_de_passe": P}, "hv01").etat()
    assert e.value.cle == "connecteur.winrm_hyperv.drainage"


def test_nom_de_noeud_hostile_refuse():
    from app.pilotes import hyperv
    with pytest.raises(ErreurConnecteur):
        hyperv.PiloteHyperV({"hote": "127.0.0.1", "port": 5986, "verification": "epingle", "empreinte": "0" * 64},
                            {"utilisateur": U, "mot_de_passe": P}, "hv01; Remove-Item C:\\")


def test_collecte_non_prise_en_charge():
    with pytest.raises(ErreurConnecteur) as e:
        _connecteur({"hote": "127.0.0.1", "port": 5986, "verification": "epingle", "empreinte": "0" * 64}).collecter()
    assert e.value.cle == "connecteur.winrm_hyperv.non_pris_en_charge"


# ------------------------------------------------------------- NTLM complet et jeton de liaison de canal (CBT)
def _ecouteur_ntlm(cert, k, cbt_attendu: bytes, etat: dict):
    """Faux écouteur : authentification Negotiate / NTLM réelle côté serveur (pyspnego, base de comptes
    NTLM_USER_FILE), jeton de liaison de canal exigé ; une fois authentifié, 403 (session refusée)."""
    import base64

    import spnego
    from spnego.channel_bindings import GssChannelBindings

    def f(req):
        a = req["entetes"].get("Authorization", "")
        if not a.startswith("Negotiate "):
            return 401, b"", {"WWW-Authenticate": "Negotiate"}
        if etat.get("ctx") is None:
            etat["ctx"] = spnego.server(protocol="negotiate",
                                        channel_bindings=GssChannelBindings(application_data=cbt_attendu))
        try:
            out = etat["ctx"].step(base64.b64decode(a.split(" ", 1)[1]))
        except Exception as e:  # noqa: BLE001 - échec d'authentification côté serveur
            etat["erreur"] = type(e).__name__
            return 401, b"", {}
        if not etat["ctx"].complete:
            return 401, b"", {"WWW-Authenticate": "Negotiate " + base64.b64encode(out).decode()}
        etat["client"] = etat["ctx"].client_principal
        return 403, b"", {}
    return f


def _cbt(cert) -> bytes:
    from cryptography.hazmat.primitives import hashes, serialization
    der = cert.public_bytes(serialization.Encoding.DER)
    from cryptography import x509
    h = hashes.Hash(hashes.SHA256())
    h.update(x509.load_der_x509_certificate(der).public_bytes(serialization.Encoding.DER))
    return b"tls-server-end-point:" + h.finalize()


@pytest.fixture
def comptes_ntlm(tmp_path, monkeypatch):
    f = tmp_path / "ntlm"
    f.write_text(f"KUVAG:lecteur:{P}\n")
    monkeypatch.setenv("NTLM_USER_FILE", str(f))


def test_ntlm_avec_cbt_accepte(comptes_ntlm):
    cert, k = feuille("hv01")
    etat = {}
    with ServeurTLS([cert], k, {("POST", "/wsman"): _ecouteur_ntlm(cert, k, _cbt(cert), etat)}) as s:
        with pytest.raises(ErreurConnecteur) as e:
            _lancer(_connecteur(cible(s, cert)))
    assert etat.get("client", "").lower() == "kuvag\\lecteur", etat          # authentifié, CBT vérifié
    assert e.value.cle == "connecteur.winrm_hyperv.droits_insuffisants"
    assert P not in repr(s.recues)


def test_ntlm_cbt_d_un_autre_certificat_refuse(comptes_ntlm):
    """L'écouteur attend le CBT d'un autre certificat (relais NTLM par un intercepteur) : authentification refusée."""
    cert, k = feuille("hv01")
    autre, _ = feuille("autre")
    etat = {}
    with ServeurTLS([cert], k, {("POST", "/wsman"): _ecouteur_ntlm(cert, k, _cbt(autre), etat)}) as s:
        with pytest.raises(ErreurConnecteur) as e:
            _lancer(_connecteur(cible(s, cert)))
    assert "client" not in etat and etat.get("erreur")
    assert e.value.cle == "connecteur.winrm_hyperv.auth_refusee"
