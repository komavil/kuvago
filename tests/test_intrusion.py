# SPDX-License-Identifier: AGPL-3.0-or-later
"""Essais d'intrusion de la revue de sécurité 0.0.1 (expert n° 3, docs/securite/0.0.1.md) rejoués en tests : chaque
attaque prouvée sur l'instance locale doit échouer. Aucun équipement contacté (exécution remplacée par un relevé)."""
import json

import pytest
from fastapi.testclient import TestClient

from test_api import E, _cible, _pret, client  # noqa: F401 - fixture réutilisée

MDP = "MotDePasseTresLong-2026!"


def _jeton(client, role="admin") -> str:
    r = client.post("/api/v1/access/tokens", json={"name": f"ci-{role}", "role": role})
    assert r.status_code == 200, r.text
    return r.json()["valeur"]


def _plan(client, nom="BIOS R650"):
    s, p = _pret(client)
    d = {"nom": nom, "serveurs": [s["id"]], "paquets": [p["id"]],
         "reglages": {"sans_maintenance": True, "accepter_compat_inconnue": True}}
    pl = client.post("/api/v1/proposals", json=d).json()
    assert pl["etat"] == "propose", pl
    return s, p, pl


# ------------------------------------------------------------------ S3-01 : jeton d'API → compte humain
def test_s3_01_jeton_ne_cree_pas_de_compte_local(client):
    t = _jeton(client)
    nu = TestClient(client.main.app)
    r = nu.post("/api/v1/access/local", headers={"Authorization": f"Bearer {t}"},
                json={"username": "pirate", "password": MDP, "role": "admin"})
    assert r.status_code == 403, r.text
    assert not client.main.socle.stock.lire("SELECT 1 FROM socle_comptes WHERE utilisateur='pirate'")


def test_s3_01_jeton_ne_change_pas_les_acces(client):
    t = _jeton(client)
    nu = TestClient(client.main.app)
    h = {"Authorization": f"Bearer {t}"}
    assert nu.post("/api/v1/access/tokens", headers=h, json={"name": "autre", "role": "admin"}).status_code == 403
    assert nu.post("/api/v1/config/apply", headers=h, json={"id": "x"}).status_code == 403


def test_s3_01_jeton_ne_valide_pas(client):
    _, _, pl = _plan(client)
    t = _jeton(client)
    nu = TestClient(client.main.app)
    r = nu.post(f"/api/v1/plans/{pl['id']}/approve", headers={"Authorization": f"Bearer {t}"},
                json={"sceau": pl["sceau"], "confirmation": pl["nom"]})
    assert r.status_code == 403 and r.json()["key"] == "plan.humain_requis"


# ------------------------------------------------------------------ KV-ATK-02 : passerelle sans preuve d'identité
def test_atk_02_passerelle_ne_touche_jamais_un_plan(client, monkeypatch):
    """Valider, lancer, reprendre un plan par la passerelle : toujours 403 plan.passerelle, avec ou sans
    KUVAGO_REAUTH_PASSERELLE=1 (identité et ré-authentification réelles, sans la session locale simulée)."""
    m = client.main
    _, _, pl = _plan(client)
    assert m.socle.appli.reauth_passerelle is True            # le réglage est posé par la fixture : sans effet ici
    monkeypatch.setattr(m, "ident", m.vraie_ident)
    monkeypatch.setattr(m.socle.acces, "reauth", m.vraie_reauth)
    for reglage in (True, False):
        m.socle.appli.reauth_passerelle = reglage
        r = client.post(f"/api/v1/plans/{pl['id']}/approve", json={"sceau": pl["sceau"], "confirmation": pl["nom"]})
        assert r.status_code == 403 and r.json()["key"] == "plan.passerelle", r.text
        assert m.base.un("SELECT etat FROM plans WHERE id=?", (pl["id"],))["etat"] != "valide"
    # plan validé par une session locale, puis lancement / reprise tentés par la passerelle
    m.base.ecrire("UPDATE plans SET etat='valide' WHERE id=?", (pl["id"],))
    m.socle.appli.reauth_passerelle = True
    r = client.post(f"/api/v1/plans/{pl['id']}/launch", json={})
    assert r.status_code == 403 and r.json()["key"] == "plan.passerelle"
    m.base.ecrire("UPDATE plans SET etat='pause', attente='confirmation' WHERE id=?", (pl["id"],))
    r = client.post(f"/api/v1/plans/{pl['id']}/resume", json={})
    assert r.status_code == 403 and r.json()["key"] == "plan.passerelle"
    assert client.lances == []
    gestes = [a for a in m.socle.audit.lister(limite=50)["entrees"] if a["action"] in
              ("plan.approve", "plan.launch", "plan.resume")]
    assert len(gestes) == 4 and all(a["resultat"] == "refus" and a["methode"] == "passerelle" for a in gestes)


def test_atk_02_reglage_passerelle_reste_pour_les_autres_gestes(client, monkeypatch):
    """Hors plans, la ré-authentification par la passerelle suit toujours KUVAGO_REAUTH_PASSERELLE (socle)."""
    m = client.main
    monkeypatch.setattr(m, "ident", m.vraie_ident)
    monkeypatch.setattr(m.socle.acces, "reauth", m.vraie_reauth)
    m.socle.appli.reauth_passerelle = False
    r = client.put("/api/v1/settings", json={"quatre_yeux": False, "accepter_signature_embarquee": True})
    assert r.status_code == 403 and r.json()["key"] == "auth.reauth_passerelle", r.text


# ------------------------------------------------------------------ S3-03 : reprise sans recontrôle
def test_s3_03_reprise_refusee_si_un_controle_devient_bloquant(client):
    s, _, pl = _plan(client)
    assert client.post(f"/api/v1/plans/{pl['id']}/approve",
                       json={"sceau": pl["sceau"], "confirmation": pl["nom"]}).status_code == 200
    assert client.post(f"/api/v1/plans/{pl['id']}/launch", json={}).status_code == 200
    b = client.main.base
    b.ecrire("UPDATE plans SET etat='pause', attente='confirmation' WHERE id=?", (pl["id"],))
    b.ecrire("UPDATE serveurs SET actif=0 WHERE id=?", (s["id"],))          # serveur retiré pendant la pause
    r = client.post(f"/api/v1/plans/{pl['id']}/resume", json={})
    assert r.status_code == 409, r.text
    assert client.get(f"/api/v1/plans/{pl['id']}").json()["etat"] != "en_cours"


# ------------------------------------------------------------------ validation : sceau, nom, CSRF
def test_sceau_forge_ou_rejoue_refuse(client):
    _, _, pl = _plan(client)
    for sc in ("0" * 64, "", None, pl["sceau"].upper(), [pl["sceau"]]):
        r = client.post(f"/api/v1/plans/{pl['id']}/approve", json={"sceau": sc, "confirmation": pl["nom"]})
        assert r.status_code == 400 and r.json()["key"] == "plan.sceau", (sc, r.text)
    # aperçu stocké modifié (base) : sceau recalculé ≠ sceau enregistré
    ap = client.main.base.un("SELECT apercu FROM plans WHERE id=?", (pl["id"],))["apercu"]
    client.main.base.ecrire("UPDATE plans SET apercu=? WHERE id=?",
                            (ap.replace('"taille_vague":5', '"taille_vague":500'), pl["id"]))
    r = client.post(f"/api/v1/plans/{pl['id']}/approve", json={"sceau": pl["sceau"], "confirmation": pl["nom"]})
    assert r.status_code == 400 and r.json()["key"] == "plan.sceau"


def test_csrf_sans_en_tete_refuse(client):
    _, _, pl = _plan(client)
    h = {"X-Kuvago-Cle": "cle-de-test-passerelle", "Remote-User": "alice"}
    nu = TestClient(client.main.app)
    for ent in ({}, {"X-Requested-With": "XMLHttpRequest"}):
        r = nu.post(f"/api/v1/plans-stop/{pl['id']}", headers=h | ent)
        assert r.status_code == 403 and r.json()["key"] == "auth.csrf"


def test_lancement_refuse_si_l_aperçu_a_change(client):
    s, _, pl = _plan(client)
    assert client.post(f"/api/v1/plans/{pl['id']}/approve",
                       json={"sceau": pl["sceau"], "confirmation": pl["nom"]}).status_code == 200
    bmc = client.main.base.un("SELECT bmc_id FROM serveurs WHERE id=?", (s["id"],))["bmc_id"]
    r = client.put(f"/api/v1/targets/{bmc}", json={"hote": "127.0.0.2", "empreinte": "cd" * 32})
    assert r.status_code == 200
    r = client.post(f"/api/v1/plans/{pl['id']}/launch", json={})
    assert r.status_code == 409 and r.json()["key"] == "plan.change" and client.lances == []


# ------------------------------------------------------------------ entrées hostiles
def test_json_profond_et_corps_geant(client):
    profond = '{"a":' * 100000 + "1" + "}" * 100000
    r = client.post("/api/v1/proposals/preview", content=profond, headers={"Content-Type": "application/json"})
    assert r.status_code == 400
    r = client.post("/api/v1/matrices", content="[" * 1000000)
    assert r.status_code == 400
    r = client.post("/api/v1/targets", content=b"a" * (3 * 1024 * 1024))
    assert r.status_code == 413
    assert client.get("/api/v1/health").status_code == 200


@pytest.mark.parametrize("noeud", ["x;Remove-Item C:\\", "a$(whoami)", "a`b", "a'b", "a b", "-Force"])
def test_noeud_hyperv_injection_refusee(client, noeud):
    from app.connecteurs._commun import ErreurConnecteur
    from app.pilotes.hyperv import PiloteHyperV
    with pytest.raises(ErreurConnecteur):
        PiloteHyperV({"id": 1, "type": "winrm_hyperv", "hote": "127.0.0.1", "port": 5986, "options": {}}, {}, noeud)


def test_noeud_api_injection_refusee(client):
    b = _cible(client, "b1")
    hv = _cible(client, "hv1", type_="winrm_hyperv")
    r = client.post("/api/v1/servers", json={"nom": "s1", "bmc_id": b["id"], "hyperviseur_id": hv["id"],
                                             "noeud": "n1;Stop-Computer"})
    assert r.status_code == 400


def test_identifiants_jamais_renvoyes(client):
    _cible(client, "<img src=x onerror=alert(1)>", hote="xss.exemple.test", identifiants={"utilisateur": "root", "mot_de_passe": "S3CRET-zz"})
    for chemin in ("/api/v1/targets", "/api/v1/audit", "/api/v1/dashboard", "/api/v1/config/export"):
        r = client.get(chemin)
        assert "S3CRET-zz" not in r.text, chemin


def test_reception_non_rejouable(client):
    r = client.post("/api/v1/uploads", content=b"BIOS X").json()
    meta = {"reception": r["reception"], "constructeur": "dell", "famille": "bios", "version": "1.0",
            "fichier": "../../etc/passwd", "sha256_attendu": "00" * 32}
    assert client.post("/api/v1/packages", json=meta).status_code == 400      # « / » refusé dans le nom
    meta["fichier"] = "B.EXE"
    assert client.post("/api/v1/packages", json=meta).status_code == 404      # jeton consommé
    r = client.post("/api/v1/uploads", content=b"BIOS X").json()
    autre = TestClient(client.main.app, headers={"X-Kuvago-Cle": "cle-de-test-passerelle",
                                                  "X-Requested-With": "kuvago", "Remote-User": "mallory"})
    assert autre.post("/api/v1/packages", json=meta | {"reception": r["reception"],
                                                       "sha256_attendu": r["sha256"]}).status_code == 404
    assert json.dumps(client.get("/api/v1/packages").json()).count("B.EXE") == 0


# ------------------------------------------------------------------ S3-06 : jeton d'API → sauvegarde .kbak exfiltrée
def test_s3_06_jeton_ne_fabrique_ni_ne_telecharge_de_sauvegarde(client):
    """Un .kbak contient secrets/cle-maitre (tous les identifiants des BMC / hyperviseurs) et secrets/session.key
    (cookies de session forgeables → compte humain → validation d'un plan) : jamais à la portée d'un jeton."""
    t = _jeton(client)
    nu = TestClient(client.main.app)
    h = {"Authorization": f"Bearer {t}"}
    r = nu.post("/api/v1/appbackup/create", headers=h, json={"passphrase": "phrase-de-l-attaquant-2026"})
    assert r.status_code == 403, r.text
    cree = client.post("/api/v1/appbackup/create", json={"passphrase": "phrase-legitime-2026-ok"})
    assert cree.status_code == 200, cree.text
    assert nu.get(f"/api/v1/appbackup/files/{cree.json()['nom']}", headers=h).status_code == 403
    assert nu.put("/api/v1/appbackup", headers=h, json={"phrase": "phrase-de-l-attaquant-2026"}).status_code == 403
    assert nu.post("/api/v1/appbackup/run", headers=h).status_code == 403
