# SPDX-License-Identifier: AGPL-3.0-or-later
"""Revue de sécurité 0.0.1 (docs/securite/0.0.1.md), expert application / API : un test par faille corrigée.

- KV-APP-01 : réglage de sécurité affaibli par le fichier de configuration du socle (import, retour à une révision)
  sans la ré-authentification de kuvago ;
- KV-APP-02 : quatre yeux coupés après la proposition pour valider son propre plan ;
- KV-APP-03 : paquet signé par une clé retirée encore envoyable (aperçu, lancement, contrôle avant envoi)."""
import pytest
import yaml

from aides import Monde
from app import vagues
from app.paquets import ErreurPaquet
from app.vagues import ErreurPlan
from test_api import _pret, client  # noqa: F401 - fixture réutilisée


# ---------------------------------------------------------------------------------------------- KV-APP-01
def _importer(client, reglages: dict):
    texte = yaml.safe_dump({"kuvago_config": 1, "settings": reglages})
    r = client.post("/api/v1/config/preview", json={"yaml": texte})
    assert r.status_code == 200, r.text
    return client.post("/api/v1/config/apply", json={"id": r.json()["id"]})


@pytest.mark.parametrize("avant, apres", [({"quatre_yeux": True}, {"quatre_yeux": False}),
                                          ({}, {"accepter_signature_embarquee": True}),
                                          ({"compat_inconnue": "bloquer"}, {"compat_inconnue": "avertir"})])
def test_config_import_ne_peut_pas_affaiblir(client, avant, apres):
    m = client.main
    m._ecrire_reglages(m.reglages() | avant)
    r = _importer(client, apres)
    assert r.status_code == 403 and r.json()["key"] == "reglages.affaibli", r.text
    for k, v in apres.items():
        assert m.reglages()[k] != v


def test_config_import_sans_affaiblir_reste_permis(client):
    m = client.main
    r = _importer(client, {"quatre_yeux": True})
    assert r.status_code == 200, r.text
    assert m.reglages()["quatre_yeux"] is True


def test_config_retour_revision_ne_peut_pas_affaiblir(client):
    m = client.main
    assert _importer(client, {"quatre_yeux": True}).status_code == 200
    rid = client.get("/api/v1/config/revisions").json()[0]["id"]
    r = client.post(f"/api/v1/config/revisions/{rid}/revert", json={})
    assert r.status_code == 403 and r.json()["key"] == "reglages.affaibli"
    assert m.reglages()["quatre_yeux"] is True


# ---------------------------------------------------------------------------------------------- KV-APP-02
def test_quatre_yeux_figes_a_la_proposition(client):
    m = client.main
    m._ecrire_reglages(m.reglages() | {"quatre_yeux": True})
    s, p = _pret(client)
    pl = client.post("/api/v1/proposals", json={"nom": "p", "serveurs": [s["id"]], "paquets": [p["id"]],
                                                "reglages": {"sans_maintenance": True,
                                                             "accepter_compat_inconnue": True}}).json()
    # le demandeur coupe les quatre yeux (ré-authentification de lui-même) puis tente de valider son propre plan
    assert client.put("/api/v1/settings", json={"quatre_yeux": False}).status_code == 200
    r = client.post(f"/api/v1/plans/{pl['id']}/approve", json={"sceau": pl["sceau"], "confirmation": "p"})
    assert r.status_code == 403 and r.json()["key"] == "plan.quatre_yeux"
    # casse différente du même nom : même personne
    r = client.post(f"/api/v1/plans/{pl['id']}/approve", json={"sceau": pl["sceau"], "confirmation": "p"},
                    headers={"Remote-User": "ALICE"})
    assert r.status_code == 403
    r = client.post(f"/api/v1/plans/{pl['id']}/approve", json={"sceau": pl["sceau"], "confirmation": "p"},
                    headers={"Remote-User": "bob"})
    assert r.status_code == 200


def test_quatre_yeux_non_falsifiable_par_la_definition(tmp_path):
    m = Monde(tmp_path, quatre_yeux=True)
    sid = m.serveur("esx01")
    p = m.paquet("bios", "1.12.0")
    d = m.definition([sid], [p["id"]], sans_maintenance=True, accepter_compat_inconnue=True) | {"quatre_yeux": False}
    pl = m.plans.proposer(d, "alice")
    assert pl["definition"]["quatre_yeux"] is True


# ---------------------------------------------------------------------------------------------- KV-APP-03
def _signe(m: Monde, empreinte: str) -> dict:
    p = m.paquet("bios", "1.12.0")
    m.base.ecrire("UPDATE paquets SET signature='verifiee', signature_cle=? WHERE id=?", (empreinte, p["id"]))
    return m.depot.lire(p["id"])


def test_cle_retiree_bloque_l_apercu_le_lancement_et_l_envoi(tmp_path):
    m = Monde(tmp_path)
    emp = "C" * 40
    m.base.ecrire("INSERT INTO cles (constructeur, nom, empreinte, armure, ajoutee_par, cree) VALUES "
                  "('dell','test',?,'-','admin',0)", (emp,))
    sid = m.serveur("esx01")
    p = _signe(m, emp)
    m.r["accepter_signature_embarquee"] = False
    d = m.definition([sid], [p["id"]], sans_maintenance=True, accepter_compat_inconnue=True)
    assert m.plans.essai(d)["bloquants"] == 0
    m.depot.controler(p["id"])
    pl = m.plans.proposer(d, "alice")
    m.plans.valider(pl["id"], "bob", pl["sceau"], pl["nom"])
    # la clé du constructeur est retirée (compromise) après la validation
    m.base.ecrire("DELETE FROM cles WHERE empreinte=?", (emp,))
    essai = m.plans.essai(d)
    assert any(c["id"] == "signature_cle" and c["niveau"] == "bloquant" for c in essai["apercu"]["controles"])
    with pytest.raises(ErreurPlan) as e:
        m.plans.lancer(pl["id"], "bob")
    assert e.value.cle == "plan.change" and m.lances == []
    with pytest.raises(ErreurPaquet) as e:
        m.depot.controler(p["id"])
    assert e.value.cle == "paquet.signature_requise"
    assert vagues.bloquants(essai["apercu"]["controles"])


# ---------------------------------------------------------------------------------------------- KV-ATK-01
def _jeton_admin(client) -> dict:
    """Vrai jeton d'API administrateur (créé par la passerelle du test) : le garde des gestes humains est celui du
    socle (ksocle >= 0.5.2), qui juge un jeton reconnu."""
    r = client.post("/api/v1/access/tokens", json={"name": "jeton-essai", "role": "admin", "days": 1})
    assert r.status_code == 200, r.text
    return {"Authorization": "Bearer " + r.json()["valeur"], "X-Kuvago-Cle": ""}


@pytest.mark.parametrize("methode, chemin", [("POST", "/api/v1/access/local"), ("PATCH", "/api/v1/access/local/x"),
                                             ("POST", "/api/v1/access/tokens"), ("PUT", "/api/v1/access/oidc"),
                                             ("POST", "/api/v1/config/apply"),
                                             ("POST", "/api/v1/config/revisions/1/revert"),
                                             ("POST", "/api/v1/appbackup/restore/apply"),
                                             ("DELETE", "/api/acces/locaux/x")])
def test_jeton_d_api_ne_gere_ni_comptes_ni_configuration(client, methode, chemin):
    r = client.request(methode, chemin, json={"username": "pirate", "password": "MotDePasseTresLong-2026!",
                                              "role": "admin"}, headers=_jeton_admin(client))
    assert r.status_code == 403 and r.json()["key"] == "auth.humain_requis"
    assert "pirate" not in str(client.main.socle.acces.lister_locaux())


def test_jeton_d_api_garde_la_lecture(client):
    r = client.get("/api/v1/access/local", headers={"Authorization": "Bearer kuvago_faux", "X-Kuvago-Cle": ""})
    assert r.status_code == 401                         # jeton inconnu : refusé par le socle, pas par ce garde


# ---------------------------------------------------------------------------------------------- KV-APP-05
def test_restauration_n_emporte_aucune_validation(client):
    m = client.main
    s, p = _pret(client)
    d = {"nom": "p", "serveurs": [s["id"]], "paquets": [p["id"]],
         "reglages": {"sans_maintenance": True, "accepter_compat_inconnue": True}}
    pl = client.post("/api/v1/proposals", json=d).json()
    assert client.post(f"/api/v1/plans/{pl['id']}/approve",
                       json={"sceau": pl["sceau"], "confirmation": "p"}).json()["etat"] == "valide"
    m.base.ecrire("UPDATE plans SET etat='planifie' WHERE id=?", (pl["id"],))
    assert m.plans_apres_restauration() == 1
    assert client.get(f"/api/v1/plans/{pl['id']}").json()["etat"] == "annule"
    assert m.plans.a_lancer() == []


# ---------------------------------------------------------------------------------------------- KV-ATK-03
def test_reprise_recontrole_les_serveurs_restants(tmp_path):
    from test_executeur import Banc
    b = Banc(tmp_path, n=3)
    p = b.m.paquet("bios", "1.12.0")
    pid = b.plan([p])
    assert b.derouler(pid) == "pause"                     # confirmation après la vague pilote
    b.m.base.ecrire("UPDATE serveurs SET actif=0 WHERE id=?", (b.ids[2],))
    with pytest.raises(ErreurPlan) as e:
        b.m.plans.reprendre(pid, "admin")
    assert e.value.cle == "plan.change" and b.etat(pid)["etat"] == "pause"
    b.m.base.ecrire("UPDATE serveurs SET actif=1 WHERE id=?", (b.ids[2],))
    b.m.plans.reprendre(pid, "admin")
    assert b.derouler(pid) == "fini"


def test_reprise_refusee_si_la_cle_du_paquet_est_retiree(tmp_path):
    from test_executeur import Banc
    b = Banc(tmp_path, n=3)
    emp = "D" * 40
    b.m.base.ecrire("INSERT INTO cles (constructeur, nom, empreinte, armure, ajoutee_par, cree) VALUES "
                    "('dell','test',?,'-','admin',0)", (emp,))
    p = _signe(b.m, emp)
    pid = b.plan([p])
    assert b.derouler(pid) == "pause"
    b.m.base.ecrire("DELETE FROM cles")
    with pytest.raises(ErreurPlan) as e:
        b.m.plans.reprendre(pid, "admin")
    assert e.value.cle == "plan.change"


def test_serveur_desactive_jamais_touche(tmp_path):
    from test_executeur import Banc
    b = Banc(tmp_path, n=1, confirmation="jamais")
    p = b.m.paquet("bios", "1.12.0")
    pid = b.plan([p])
    b.m.base.ecrire("UPDATE serveurs SET actif=0")
    assert b.derouler(pid) == "arrete"
    assert b.bmc[b.ids[0]].envois == [] and b.hv[b.ids[0]].gestes == []


# ---------------------------------------------------------------------------------------------- KV-APP-06
def test_cible_engagee_dans_un_plan_seule_l_empreinte_change(client):
    m = client.main
    s, p = _pret(client)
    hv = client.post("/api/v1/targets", json={"nom": "vc", "type": "vsphere", "hote": "vc.exemple.test",
                                              "empreinte": "ab" * 32}).json()
    pl = client.post("/api/v1/proposals", json={"nom": "p", "serveurs": [s["id"]], "paquets": [p["id"]],
                                                "reglages": {"sans_maintenance": True,
                                                             "accepter_compat_inconnue": True}}).json()
    m.base.ecrire("UPDATE plans SET etat='pause', attente='identite' WHERE id=?", (pl["id"],))
    bmc = s["bmc_id"]
    r = client.put(f"/api/v1/targets/{bmc}", json={"hote": "192.0.2.66", "empreinte": "cd" * 32})
    assert r.status_code == 409
    assert client.put(f"/api/v1/targets/{bmc}", json={"actif": False}).status_code == 409
    r = client.put(f"/api/v1/targets/{bmc}", json={"empreinte": "cd" * 32})      # certificat réapprouvé : permis
    assert r.status_code == 200 and r.json()["empreinte"] == "cd" * 32
    client.put(f"/api/v1/servers/{s['id']}", json={})                              # (serveur en plan : 409 ailleurs)
    m.base.ecrire("UPDATE serveurs SET hyperviseur_id=?, noeud='esx01' WHERE id=?", (hv["id"], s["id"]))
    assert client.delete(f"/api/v1/targets/{hv['id']}").status_code == 409


# ---------------------------------------------------------------------------------------------- KV-ATK-06
@pytest.mark.parametrize("methode, chemin", [("POST", "/api/v1/appbackup/create"), ("POST", "/api/v1/appbackup/run"),
                                             ("PUT", "/api/v1/appbackup"),
                                             ("GET", "/api/v1/appbackup/files/x.kbak"),
                                             ("GET", "/api/v1/appbackup"), ("POST", "/api/v1/config/export"),
                                             ("PUT", "/api/v1/updates/source"), ("PUT", "/api/v1/alerts"),
                                             ("POST", "/api/v1/immuable/basculer"),
                                             ("PUT", "/api/v1/security/settings")])
def test_jeton_d_api_ni_sauvegarde_ni_reglages_du_socle(client, methode, chemin):
    r = client.request(methode, chemin, json={"passphrase": "phrase-de-l-attaquant-2026"},
                       headers=_jeton_admin(client))
    assert r.status_code == 403 and r.json()["key"] == "auth.humain_requis"


def test_jeton_d_api_acquitte_encore_une_alerte(client):
    r = client.post("/api/v1/alerts/problems/x/ack", headers=_jeton_admin(client))
    assert r.status_code == 200, r.text                 # acquittement : permis au jeton


def test_cle_des_sessions_hors_des_sauvegardes(client):
    from ksocle.admin.sauvegarde import lister
    m = client.main
    assert (m.DONNEES / "secrets" / "session.key").is_file()
    fichiers = lister(m.DONNEES, m.EXCLUS_SAUVEGARDE)
    assert "secrets/session.key" not in fichiers and "secrets/cle-maitre" in fichiers
    assert "secrets/session.key" not in m.EXCLUS_SAUVEGARDE       # exclue par ksocle lui-même (0.5.2)
    assert "secrets/session.key" not in lister(m.DONNEES)


# ---------------------------------------------------------------------------------------------- KV-APP-07
def test_options_d_une_cible_dans_l_identite_scellee(tmp_path):
    from test_executeur import Banc
    c = {"id": 1, "type": "proxmox", "hote": "h", "port": 8006, "options": '{"cible_migration": "pve2", "vm_max": null}'}
    a = vagues.identite_cible(c)
    assert a["options"] == {"cible_migration": "pve2"}
    assert a == vagues.identite_cible(c | {"options": {"cible_migration": "pve2"}})        # texte de la base ou objet
    assert a != vagues.identite_cible(c | {"options": {"cible_migration": "pve3"}})
    b = Banc(tmp_path, n=1, confirmation="jamais")
    pid = b.plan([b.m.paquet("bios", "1.12.0")])
    b.m.base.ecrire("UPDATE cibles SET options='{\"cible_migration\": \"autre\"}'")
    assert b.derouler(pid) == "arrete"
    assert b.bmc[b.ids[0]].envois == [] and b.hv[b.ids[0]].gestes == []


# ---------------------------------------------------------------------------------------------- KV-APP-09
@pytest.mark.parametrize("type_", ["winrm_hyperv", "proxmox"])
def test_nom_de_noeud_refuse_a_la_saisie_comme_par_le_pilote(client, type_):
    s, _ = _pret(client)
    hv = client.post("/api/v1/targets", json={"nom": "hv", "type": type_, "hote": "hv.exemple.test",
                                              "empreinte": "ab" * 32}).json()
    for noeud, code in (("hv1.exemple.test", 400), ("hv_1", 400), ("hv-1", 200)):
        r = client.put(f"/api/v1/servers/{s['id']}", json={"hyperviseur_id": hv["id"], "noeud": noeud})
        assert r.status_code == code, (noeud, r.text)


# ---------------------------------------------------------------------------------------------- KV-APP-10
def test_reprise_pendant_que_le_fil_finit_n_est_pas_perdue(client, monkeypatch):
    import threading
    m = client.main
    tours, dedans, suite, fini = [], threading.Event(), threading.Event(), threading.Event()

    class Fausse:
        def __init__(self, _ctx, pid):
            pass

        def derouler(self):
            tours.append(1)
            if len(tours) == 1:
                dedans.set()
                assert suite.wait(10)
            else:
                fini.set()
    monkeypatch.setattr(m, "Execution", Fausse)
    m.lancer_execution(987)
    assert dedans.wait(10)
    fil = m._executions[987]
    m.lancer_execution(987)                  # reprise : le premier fil n'a pas encore rendu la main
    suite.set()
    assert fini.wait(10), "reprise perdue : plan en cours sans exécution"
    fil.join(10)
    assert len(tours) == 2 and 987 not in m._executions and 987 not in m._relances
