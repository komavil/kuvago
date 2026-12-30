# SPDX-License-Identifier: AGPL-3.0-or-later
"""API de bout en bout (TestClient, aucun équipement contacté : l'exécution est remplacée par un relevé des plans
lancés) : accès, cibles et identité exigée, identifiants jamais renvoyés, serveurs, dépôt en deux temps (empreinte
publiée exigée), clés, matrices, plan proposé → validé (sceau, nom retapé) → lancé, quatre yeux, jeton d'API refusé
pour un geste sensible, réglages affaiblis journalisés, Ports et À propos du socle."""
import hashlib
import json
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

H = {"X-Kuvago-Cle": "cle-de-test-passerelle", "X-Requested-With": "kuvago", "Remote-User": "alice"}
E = "ab" * 32


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("KUVAGO_DONNEES", str(tmp_path / "donnees"))
    monkeypatch.setenv("KUVAGO_CLE_PASSERELLE", "cle-de-test-passerelle")
    monkeypatch.setenv("KUVAGO_REAUTH_PASSERELLE", "1")     # passerelle de confiance du test (ksocle >= 0.5.2)
    monkeypatch.setenv("KUVAGO_DEPOT_MAJ", "")          # aucun appel GitHub pendant les tests
    import importlib

    from app import main
    importlib.reload(main)
    lances = []
    main.plans.lanceur = lances.append                   # aucune exécution réelle
    # La passerelle ne valide, ne lance ni ne reprend jamais un plan (plan.passerelle, fixe). Les tests jouent donc
    # ces gestes comme une session locale déjà ré-authentifiée, du même utilisateur ; le refus réel est vérifié
    # par test_intrusion.test_atk_02_passerelle_ne_touche_jamais_un_plan (identité et ré-authentification réelles).
    vraie_ident, vraie_reauth = main.ident, main.socle.acces.reauth
    main.vraie_ident, main.vraie_reauth = vraie_ident, vraie_reauth

    def ident_locale(request):
        i = vraie_ident(request)
        if i is not None and i.methode == "passerelle":
            return type(i)(i.utilisateur, i.role, "local", list(i.groupes))
        return i
    monkeypatch.setattr(main, "ident", ident_locale)
    monkeypatch.setattr(main.socle.acces, "reauth", lambda i, *a, **k: vraie_reauth(i, *a, **k)
                        if i.methode == "jeton" else None)
    with TestClient(main.app, headers=H) as c:
        c.main, c.lances = main, lances
        yield c


def _cible(client, nom="bmc01", type_="redfish", **k):
    r = client.post("/api/v1/targets", json={"nom": nom, "type": type_, "hote": f"{nom}.exemple.test",
                                             "empreinte": E,
                                             "identifiants": {"utilisateur": "root", "mot_de_passe": "mdp-xyz"}} | k)
    assert r.status_code == 200, r.text
    return r.json()


def _serveur(client, nom="esx01", **k):
    b = _cible(client, f"{nom}-bmc")
    r = client.post("/api/v1/servers", json={"nom": nom, "bmc_id": b["id"]} | k)
    assert r.status_code == 200, r.text
    return r.json()


def _paquet(client, contenu=b"BIOS 1.12.0", **meta):
    r = client.post("/api/v1/uploads", content=contenu)
    assert r.status_code == 200, r.text
    rec = r.json()
    assert rec["sha256"] == hashlib.sha256(contenu).hexdigest() and rec["taille"] == len(contenu)
    return client.post("/api/v1/packages", json={"reception": rec["reception"], "constructeur": "dell",
                                                 "famille": "bios", "version": "1.12.0", "fichier": "BIOS.EXE",
                                                 "sha256_attendu": rec["sha256"]} | meta)


def test_acces_et_sante(client):
    assert client.get("/api/v1/health").json() == {"ok": True, "version": client.main.VERSION, "appli": "kuvago"}
    nu = TestClient(client.main.app)
    assert nu.get("/api/v1/targets").status_code == 401
    assert nu.get("/api/v1/plans").status_code == 401
    assert client.post("/api/v1/targets", json={}, headers={"X-Requested-With": ""}).status_code == 403


def test_identite_exigee_et_identifiants_jamais_renvoyes(client):
    r = client.post("/api/v1/targets", json={"nom": "x", "type": "redfish", "hote": "192.0.2.10"})
    assert r.status_code == 400 and r.json()["key"] == "kv.identite_requise"
    c = _cible(client)
    assert c["identifiants"] is True and "secret" not in c and c["empreinte"] == E and c["role"] == "bmc"
    assert "mdp-xyz" not in json.dumps(client.get("/api/v1/targets").json())
    # changer d'hôte sans nouvelle empreinte : refusé ; avec : identifiants effacés
    assert client.put(f"/api/v1/targets/{c['id']}", json={"hote": "192.0.2.11"}).status_code == 400
    r = client.put(f"/api/v1/targets/{c['id']}", json={"hote": "192.0.2.11", "empreinte": "cd" * 32})
    assert r.status_code == 200 and r.json()["identifiants"] is False
    assert client.put(f"/api/v1/targets/{c['id']}", json={"type": "vsphere"}).status_code == 400


@pytest.mark.parametrize("corps", [{"type": "ssh"}, {"hote": "a b"}, {"hote": "x;rm -rf"}, {"port": 70000},
                                   {"options": {"auth": "digest"}}, {"verification": "aucune"}])
def test_cibles_invalides(client, corps):
    r = client.post("/api/v1/targets", json={"nom": "x", "type": "redfish", "hote": "h.exemple.test",
                                             "empreinte": E} | corps)
    assert r.status_code == 400


def test_serveurs(client):
    s = _serveur(client)
    assert s["nom"] == "esx01" and s["composants"] == []
    hv = _cible(client, "vc", "vsphere")
    r = client.put(f"/api/v1/servers/{s['id']}", json={"hyperviseur_id": hv["id"]})
    assert r.status_code == 400                           # nom de l'hôte dans l'hyperviseur requis
    r = client.put(f"/api/v1/servers/{s['id']}", json={"hyperviseur_id": hv["id"], "noeud": "esx01.exemple.test",
                                                       "groupe": "cluster-a"})
    assert r.status_code == 200 and r.json()["groupe"] == "cluster-a"
    assert client.post("/api/v1/servers", json={"nom": "y", "bmc_id": hv["id"]}).status_code == 400
    assert client.delete(f"/api/v1/targets/{s['bmc_id']}").status_code == 409


def test_depot_en_deux_temps(client):
    client.main._ecrire_reglages(client.main.reglages() | {"accepter_signature_embarquee": True})
    r = _paquet(client)
    assert r.status_code == 200, r.text
    p = r.json()
    assert p["signature"] == "embarquee" and p["sha256"] == hashlib.sha256(b"BIOS 1.12.0").hexdigest()
    assert client.get("/api/v1/packages").json()[0]["id"] == p["id"]
    # empreinte publiée différente : refusé
    r = _paquet(client, b"autre", sha256_attendu="0" * 64)
    assert r.status_code == 400 and r.json()["key"] == "paquet.empreinte_differente"
    # réception d'un autre utilisateur : introuvable
    rec = client.post("/api/v1/uploads", content=b"x").json()
    r = client.post("/api/v1/packages", json={"reception": rec["reception"]}, headers={"Remote-User": "bob"})
    assert r.status_code == 404
    assert client.post("/api/v1/uploads", content=b"").status_code == 400


def test_signature_requise_par_defaut(client):
    r = _paquet(client)
    assert r.status_code == 422 and r.json()["key"] == "paquet.signature_requise"


def test_cle_empreinte_saisie_controlee(client):
    r = client.post("/api/v1/keys", json={"constructeur": "dell", "armure": "pas une clé", "empreinte": "A" * 40})
    assert r.status_code == 400 and r.json()["key"].startswith("signature.")


def test_matrices(client):
    m = {"format": "kuvago-matrice", "version": 1, "nom": "Dell / ESXi", "source": "dell.com", "entrees": [
        {"constructeur": "dell", "famille": "bios", "versions": ["1.12.0"], "hyperviseur": "esxi",
         "hyperviseur_versions": ["8.0"], "verdict": "supporte", "reference": "notes de version"}]}
    r = client.post("/api/v1/matrices", content=json.dumps(m))
    assert r.status_code == 200 and r.json()["entrees"] == 1
    assert client.get("/api/v1/matrices").json()[0]["entrees"] == 1
    assert client.post("/api/v1/matrices", content=b"{}").status_code == 400


def _pret(client):
    """Serveur prêt (inventaire et composants inscrits directement, sans BMC réel) + paquet."""
    client.main._ecrire_reglages(client.main.reglages() | {"accepter_signature_embarquee": True})
    s = _serveur(client)
    b = client.main.base
    b.ecrire("UPDATE serveurs SET constructeur='dell', modele='PowerEdge R650', dernier_inventaire=? WHERE id=?",
             (client.main.maintenant(), s["id"]))
    b.ecrire("INSERT INTO composants (serveur_id, ref, nom, famille, version, software_id, modifiable, vu) VALUES "
             "(?,?,?,?,?,?,?,?)", (s["id"], "/redfish/v1/UpdateService/FirmwareInventory/Installed-159-1.10.0",
                                   "BIOS", "bios", "1.10.0", "159", 1, 0))
    p = _paquet(client).json()
    return s, p


def test_plan_propose_valide_lance(client):
    s, p = _pret(client)
    d = {"nom": "BIOS R650", "serveurs": [s["id"]], "paquets": [p["id"]],
         "reglages": {"sans_maintenance": True, "accepter_compat_inconnue": True}}
    essai = client.post("/api/v1/proposals/preview", json=d).json()
    assert essai["bloquants"] == 0 and client.get("/api/v1/plans").json() == []
    pl = client.post("/api/v1/proposals", json=d).json()
    assert pl["etat"] == "propose" and pl["sceau"] == essai["sceau"]
    r = client.post(f"/api/v1/plans/{pl['id']}/approve", json={"sceau": pl["sceau"], "confirmation": "bios r650"})
    assert r.status_code == 400 and r.json()["key"] == "plan.confirmation"
    r = client.post(f"/api/v1/plans/{pl['id']}/approve", json={"sceau": pl["sceau"], "confirmation": "BIOS R650"})
    assert r.status_code == 200 and r.json()["etat"] == "valide"
    r = client.post(f"/api/v1/plans/{pl['id']}/launch", json={})
    assert r.status_code == 200 and r.json()["etat"] == "en_cours" and client.lances == [pl["id"]]
    assert client.delete(f"/api/v1/packages/{p['id']}").status_code == 409     # utilisé par un plan actif
    gestes = [r["action"] for r in client.main.socle.stock.lire("SELECT action FROM socle_audit ORDER BY id")]
    assert [g for g in gestes if g.startswith("plan.")] == ["plan.propose", "plan.approve", "plan.approve",
                                                           "plan.launch"]


def test_quatre_yeux_par_l_api(client):
    client.main._ecrire_reglages(client.main.reglages() | {"quatre_yeux": True})
    s, p = _pret(client)
    pl = client.post("/api/v1/proposals", json={"nom": "p", "serveurs": [s["id"]], "paquets": [p["id"]],
                                                "reglages": {"sans_maintenance": True,
                                                             "accepter_compat_inconnue": True}}).json()
    r = client.post(f"/api/v1/plans/{pl['id']}/approve", json={"sceau": pl["sceau"], "confirmation": "p"})
    assert r.status_code == 403 and r.json()["key"] == "plan.quatre_yeux"
    r = client.post(f"/api/v1/plans/{pl['id']}/approve", json={"sceau": pl["sceau"], "confirmation": "p"},
                    headers={"Remote-User": "bob"})
    assert r.status_code == 200


def test_jeton_d_api_refuse_pour_un_geste_sensible(client):
    from ksocle.admin import Identite
    from ksocle.admin.messages import Refus
    req = SimpleNamespace(state=SimpleNamespace(identite=Identite("robot", "admin", "jeton")), client=None,
                          cookies={})
    with pytest.raises(Refus) as e:
        client.main._reauth(req, "x")
    assert e.value.code == 403


def test_reglages(client):
    r = client.get("/api/v1/settings").json()
    assert r["accepter_signature_embarquee"] is False and r["quatre_yeux"] is False
    assert client.put("/api/v1/settings", json={"intervalle_inventaire_h": 0}).status_code == 400
    r = client.put("/api/v1/settings", json={"accepter_signature_embarquee": True})
    assert r.status_code == 200 and r.json()["accepter_signature_embarquee"] is True


def test_ports_et_a_propos(client):
    r = client.get("/api/v1/ports")
    assert r.status_code == 200
    texte = json.dumps(r.json())
    assert "443" in texte
    a = client.get("/api/v1/about")
    assert a.status_code == 200 and "AGPL-3.0-or-later" in json.dumps(a.json())


def test_types(client):
    t = client.get("/api/v1/types").json()
    assert {c["id"] for c in t["cibles"]} == {"redfish", "vsphere", "proxmox", "winrm_hyperv"}
    assert t["familles"][0] == "bmc"


def test_jeton_d_api_refuse_sur_le_systeme_immuable(client):
    """L'administration du système de l'appliance est réservée à une personne : un jeton d'API, même
    administrateur, est refusé avant tout appel au moteur root."""
    r = client.post("/api/v1/access/tokens", json={"name": "jeton-essai", "role": "admin", "days": 1})
    assert r.status_code == 200, r.text
    r = client.post("/api/v1/immuable/nettoyage", json={}, headers={"Authorization": "Bearer " + r.json()["valeur"],
                                                                 "X-Kuvago-Cle": ""})
    assert r.status_code == 403, r.text
