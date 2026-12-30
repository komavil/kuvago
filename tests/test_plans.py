# SPDX-License-Identifier: AGPL-3.0-or-later
"""Cycle d'un plan : aucune mise à jour sans validation explicite d'un administrateur (aperçu scellé, nom retapé,
quatre yeux en option), aperçu recalculé au lancement (tout changement arrête le plan avant le moindre envoi),
contrôles bloquants (identité, inventaire, compatibilité, maintenance, rétrogradation), retour arrière."""
import json

import pytest
from app.db import maintenant
from app.vagues import ErreurPlan

from aides import Monde


@pytest.fixture
def m(tmp_path):
    return Monde(tmp_path)


def _matrice(m, verdict="supporte"):
    m.base.ecrire("INSERT INTO matrices (nom, source, version, sha256, entrees, importee_par, cree) VALUES "
                  "(?,?,?,?,?,?,?)", ("m", "test", "", "0" * 64, json.dumps([{
                      "constructeur": "dell", "modeles": [], "famille": "bios", "versions": [], "version_min": "1.0",
                      "version_max": None, "hyperviseur": "esxi", "hyperviseur_versions": ["8.0"],
                      "verdict": verdict, "reference": "ref", "note": ""}]), "admin", 0))


def _prets(m, n=3, groupe="c1"):
    hv = m.cible("vcenter", "vsphere", "b" * 64)
    _matrice(m)
    ids = [m.serveur(f"esx{i:02d}", hv=hv, groupe=groupe) for i in range(1, n + 1)]
    return ids, m.paquet()


def test_essai_ne_cree_rien(m):
    ids, p = _prets(m)
    r = m.plans.essai(m.definition(ids, [p["id"]]))
    assert r["bloquants"] == 0 and r["apercu"]["totaux"]["vagues"] == 3
    assert m.base.lire("SELECT * FROM plans") == []


def test_cycle_complet_proposer_valider_lancer(m):
    ids, p = _prets(m)
    pl = m.plans.proposer(m.definition(ids, [p["id"]]), "operateur")
    assert pl["etat"] == "propose" and len(pl["sceau"]) == 64
    v = m.plans.valider(pl["id"], "admin", pl["sceau"], "Plan essai")
    assert v["etat"] == "valide" and v["valideur"] == "admin"
    lance = m.plans.lancer(pl["id"], "admin")
    assert lance["etat"] == "en_cours" and m.lances == [pl["id"]]


@pytest.mark.parametrize("sceau,nom,cle", [("0" * 64, "Plan essai", "plan.sceau"), (None, "Plan essai", "plan.sceau"),
                                           ("OK", "plan essai", "plan.confirmation"), ("OK", "", "plan.confirmation")])
def test_validation_exige_le_sceau_vu_et_le_nom_retape(m, sceau, nom, cle):
    ids, p = _prets(m)
    pl = m.plans.proposer(m.definition(ids, [p["id"]]), "operateur")
    with pytest.raises(ErreurPlan) as e:
        m.plans.valider(pl["id"], "admin", pl["sceau"] if sceau == "OK" else sceau, nom)
    assert e.value.cle == cle
    assert m.plans.lire(pl["id"])["etat"] == "propose"


def test_lancer_sans_validation_impossible(m):
    ids, p = _prets(m)
    pl = m.plans.proposer(m.definition(ids, [p["id"]]), "operateur")
    with pytest.raises(ErreurPlan) as e:
        m.plans.lancer(pl["id"], "admin")
    assert e.value.cle == "plan.etat" and m.lances == []


def test_quatre_yeux(m):
    m.r["quatre_yeux"] = True
    ids, p = _prets(m)
    pl = m.plans.proposer(m.definition(ids, [p["id"]]), "alice")
    with pytest.raises(ErreurPlan) as e:
        m.plans.valider(pl["id"], "alice", pl["sceau"], "Plan essai")
    assert e.value.cle == "plan.quatre_yeux"
    assert m.plans.valider(pl["id"], "bob", pl["sceau"], "Plan essai")["etat"] == "valide"


def test_changement_apres_validation_arrete_le_plan_avant_tout_envoi(m):
    ids, p = _prets(m)
    pl = m.plans.proposer(m.definition(ids, [p["id"]]), "operateur")
    m.plans.valider(pl["id"], "admin", pl["sceau"], "Plan essai")
    # le BMC d'un serveur présente maintenant un autre certificat approuvé (cible changée)
    m.base.ecrire("UPDATE cibles SET empreinte=? WHERE nom='esx01-bmc'", ("c" * 64,))
    with pytest.raises(ErreurPlan) as e:
        m.plans.lancer(pl["id"], "admin")
    assert e.value.cle == "plan.change" and m.lances == []
    assert m.plans.lire(pl["id"])["etat"] == "arrete"


def test_version_changee_apres_validation_arrete_le_plan(m):
    ids, p = _prets(m)
    pl = m.plans.proposer(m.definition(ids, [p["id"]]), "operateur")
    m.plans.valider(pl["id"], "admin", pl["sceau"], "Plan essai")
    m.base.ecrire("UPDATE composants SET version='1.11.0' WHERE famille='bios' AND serveur_id=?", (ids[0],))
    with pytest.raises(ErreurPlan) as e:
        m.plans.lancer(pl["id"], "admin")
    assert e.value.cle == "plan.change"


def test_inventaire_ancien_bloque_la_validation_mais_pas_le_lancement(m):
    ids, p = _prets(m)
    pl = m.plans.proposer(m.definition(ids, [p["id"]]), "operateur")
    m.plans.valider(pl["id"], "admin", pl["sceau"], "Plan essai")
    m.base.ecrire("UPDATE serveurs SET dernier_inventaire=?", (maintenant() - 48 * 3600,))
    assert m.plans.lancer(pl["id"], "admin")["etat"] == "en_cours"   # relu en direct par l'étape « contrôle »
    autre = m.plans.essai(m.definition(ids, [p["id"]], nom="autre"))
    assert autre["bloquants"] >= 1


@pytest.mark.parametrize("prepa,controle", [
    (lambda m, ids: m.base.ecrire("UPDATE cibles SET empreinte=NULL WHERE nom='esx01-bmc'"), "bmc_identite"),
    (lambda m, ids: m.base.ecrire("UPDATE serveurs SET dernier_inventaire=NULL WHERE id=?", (ids[0],)), "inventaire"),
    (lambda m, ids: m.base.ecrire("UPDATE serveurs SET hyperviseur_id=NULL WHERE id=?", (ids[0],)), "maintenance"),
    (lambda m, ids: m.base.ecrire("DELETE FROM matrices"), "compat"),
    (lambda m, ids: m.base.ecrire("UPDATE matrices SET entrees=replace(entrees, 'supporte', 'non_supporte')"),
     "compat"),
    (lambda m, ids: m.base.ecrire("UPDATE cibles SET actif=0 WHERE type='vsphere'"), "hyperviseur"),
])
def test_controles_bloquants(m, prepa, controle):
    ids, p = _prets(m)
    prepa(m, ids)
    r = m.plans.essai(m.definition(ids, [p["id"]]))
    assert controle in {c["id"] for c in r["apercu"]["controles"] if c["niveau"] == "bloquant"}
    pl = m.plans.proposer(m.definition(ids, [p["id"]]), "operateur")
    with pytest.raises(ErreurPlan) as e:
        m.plans.valider(pl["id"], "admin", pl["sceau"], "Plan essai")
    assert e.value.cle == "plan.bloquant"


def test_compatibilite_inconnue_acceptee_explicitement(m):
    ids, p = _prets(m)
    m.base.ecrire("DELETE FROM matrices")
    r = m.plans.essai(m.definition(ids, [p["id"]], accepter_compat_inconnue=True))
    assert r["bloquants"] == 0
    m.r["compat_inconnue"] = "bloquer"
    assert m.plans.essai(m.definition(ids, [p["id"]], accepter_compat_inconnue=True))["bloquants"] > 0


def test_serveur_dans_un_autre_plan_actif_bloque(m):
    ids, p = _prets(m)
    m.plans.proposer(m.definition(ids[:1], [p["id"]], nom="premier"), "op")
    r = m.plans.essai(m.definition(ids, [p["id"]], nom="second"))
    assert "serveur_occupe" in {c["id"] for c in r["apercu"]["controles"] if c["niveau"] == "bloquant"}


def test_proposition_expiree(m):
    ids, p = _prets(m)
    pl = m.plans.proposer(m.definition(ids, [p["id"]]), "op")
    m.base.ecrire("UPDATE plans SET cree=?", (maintenant() - 100 * 3600,))
    with pytest.raises(ErreurPlan) as e:
        m.plans.valider(pl["id"], "admin", pl["sceau"], "Plan essai")
    assert e.value.cle == "plan.expire"


def test_aperçu_modifie_en_base_refuse(m):
    ids, p = _prets(m)
    pl = m.plans.proposer(m.definition(ids, [p["id"]]), "op")
    ap = m.plans.lire(pl["id"])["apercu"]
    ap["vagues"] = [ap["vagues"][0] + ap["vagues"][1]]
    m.base.ecrire("UPDATE plans SET apercu=?", (json.dumps(ap),))
    with pytest.raises(ErreurPlan) as e:
        m.plans.valider(pl["id"], "admin", pl["sceau"], "Plan essai")
    assert e.value.cle == "plan.sceau"


def test_fenetre_planifiee(m):
    ids, p = _prets(m)
    t = maintenant()
    d = m.definition(ids, [p["id"]]) | {"fenetre": {"debut": t + 3600, "fin": t + 7200}}
    pl = m.plans.proposer(d, "op")
    assert m.plans.valider(pl["id"], "admin", pl["sceau"], "Plan essai")["etat"] == "planifie"
    with pytest.raises(ErreurPlan) as e:
        m.plans.lancer(pl["id"], "admin")
    assert e.value.cle == "plan.fenetre"
    assert m.plans.a_lancer() == []
    ap = m.plans.lire(pl["id"])["apercu"]
    assert ap["fenetre"] == {"debut": t + 3600, "fin": t + 7200}


def _racine():
    """Moteur root simulé : clé gardée hors de la base."""
    import hashlib
    import hmac
    cle = b"disque systeme"

    def viseur(texte, visa=None):
        v = hmac.new(cle, texte.encode(), hashlib.sha256).hexdigest()
        return {"visa": v} if visa is None else {"ok": v == visa}
    return viseur


def _planifie(m, viseur):
    ids, p = _prets(m)
    t = maintenant()
    m.plans.viseur = viseur
    pl = m.plans.proposer(m.definition(ids, [p["id"]]) | {"fenetre": {"debut": t - 10, "fin": t + 7200}}, "op")
    return pl


def test_plan_valide_par_cette_machine_lance(m):
    pl = _planifie(m, _racine())
    m.plans.valider(pl["id"], "admin", pl["sceau"], "Plan essai")
    assert m.plans.a_lancer() == [pl["id"]]
    assert m.plans.lancer(pl["id"], "admin", auto=True)["etat"] == "en_cours"


@pytest.mark.parametrize("ordre", [
    "UPDATE plans SET etat='planifie', valideur='chef', valide_le=cree",                       # jamais validé
    "UPDATE plans SET etat='planifie', valideur='chef', valide_le=cree, visa='00'"])
def test_plan_ecrit_machine_eteinte_jamais_lance(m, ordre):
    pl = _planifie(m, _racine())
    m.base.ecrire(ordre)
    with pytest.raises(ErreurPlan) as e:
        m.plans.lancer(pl["id"], "chef", auto=True)
    assert e.value.cle == "plan.visa" and m.plans.lire(pl["id"])["etat"] == "arrete" and m.plans.a_lancer() == []


def test_validation_d_un_autre_plan_recopiee_refusee(m):
    pl = _planifie(m, _racine())
    m.plans.valider(pl["id"], "admin", pl["sceau"], "Plan essai")
    ap = m.plans.lire(pl["id"])["apercu"]
    ap["fenetre"]["fin"] += 86400
    m.base.ecrire("UPDATE plans SET apercu=?", (json.dumps(ap),))
    with pytest.raises(ErreurPlan) as e:
        m.plans.lancer(pl["id"], "admin", auto=True)
    assert e.value.cle == "plan.visa"


def test_moteur_root_absent_validation_refusee_plan_intact(m):
    pl = _planifie(m, lambda *a: 1 / 0)
    with pytest.raises(ErreurPlan) as e:
        m.plans.valider(pl["id"], "admin", pl["sceau"], "Plan essai")
    assert e.value.cle == "plan.visa" and m.plans.lire(pl["id"])["etat"] == "propose"


def test_arreter_refuser_annuler(m):
    ids, p = _prets(m)
    a = m.plans.proposer(m.definition(ids[:1], [p["id"]], nom="a"), "op")
    assert m.plans.refuser(a["id"], "admin", "pas maintenant")["etat"] == "refuse"
    b = m.plans.proposer(m.definition(ids[1:2], [p["id"]], nom="b"), "op")
    with pytest.raises(ErreurPlan) as e:
        m.plans.annuler(b["id"], "autre-op", admin=False)
    assert e.value.cle == "plan.pas_demandeur"
    assert m.plans.annuler(b["id"], "op", admin=False)["etat"] == "annule"
    c = m.plans.proposer(m.definition(ids[2:], [p["id"]], nom="c"), "op")
    m.plans.valider(c["id"], "admin", c["sceau"], "c")
    assert m.plans.arreter(c["id"], "admin")["etat"] == "arrete"


def test_retour_arriere_propose_depuis_un_plan_arrete(m):
    ids, p = _prets(m, n=1)
    pl = m.plans.proposer(m.definition(ids, [p["id"]]), "op")
    m.base.ecrire("UPDATE plans SET etat='arrete' WHERE id=?", (pl["id"],))
    ancien = m.composants(ids[0])
    bios = next(c for c in ancien if c["famille"] == "bios")
    m.base.ecrire("UPDATE plan_serveurs SET etat='echec', versions_avant=? WHERE plan_id=?",
                  (json.dumps({c["ref"]: c["version"] for c in ancien}), pl["id"]))
    # le BIOS est passé en 1.12.0 (élément Dell renommé), l'iDRAC garde la version précédente
    m.base.ecrire("UPDATE composants SET ref=?, version='1.12.0', precedente='1.10.0', precedente_ref=? WHERE id=?",
                  ("/redfish/v1/UpdateService/FirmwareInventory/Installed-159-1.12.0",
                   "/redfish/v1/UpdateService/FirmwareInventory/Previous-159-1.10.0", bios["id"]))
    r = m.plans.proposer_retour(pl["id"], "op")
    assert r["nature"] == "retour" and r["etat"] == "propose"
    acts = r["apercu"]["serveurs"][0]["actions"]
    assert [(a["methode"], a["version"]) for a in acts] == [("precedente_bmc", "1.10.0")]
    assert r["bloquants"] == 0


def test_retour_impossible_montre_et_bloquant(m):
    ids, p = _prets(m, n=1)
    pl = m.plans.proposer(m.definition(ids, [p["id"]]), "op")
    m.base.ecrire("UPDATE plans SET etat='fini' WHERE id=?", (pl["id"],))
    ancien = m.composants(ids[0])
    m.base.ecrire("UPDATE plan_serveurs SET etat='fait', versions_avant=? WHERE plan_id=?",
                  (json.dumps({c["ref"]: c["version"] for c in ancien}), pl["id"]))
    m.base.ecrire("UPDATE composants SET version='1.12.0' WHERE famille='bios'")
    r = m.plans.proposer_retour(pl["id"], "op")
    assert "retour_impossible" in {c["id"] for c in r["apercu"]["controles"] if c["niveau"] == "bloquant"}


@pytest.mark.parametrize("d", [
    {"nom": "", "serveurs": [1], "paquets": [1]}, {"nom": "x", "serveurs": [], "paquets": [1]},
    {"nom": "x", "serveurs": [1, 1], "paquets": [1]}, {"nom": "x", "serveurs": [True], "paquets": [1]},
    {"nom": "x", "serveurs": [1], "paquets": []}, {"nom": "x", "serveurs": [1], "paquets": [1], "nature": "autre"},
    {"nom": "x\ny", "serveurs": [1], "paquets": [1]},
])
def test_definitions_invalides(m, d):
    with pytest.raises(ErreurPlan):
        m.plans.valider_definition(d)


# ---------------------------------------------------------------------------------------------- correctifs 0.0.2
def test_base_0_0_1_recoit_la_colonne_hyperviseur_etat(tmp_path):
    """Une base créée par la 0.0.1 (schéma 1, sans la colonne) est complétée à l'ouverture, données gardées."""
    import sqlite3

    from app import db
    f = tmp_path / "kuvago.sqlite"
    ancien = db.SCHEMA.replace("  hyperviseur_etat TEXT NOT NULL DEFAULT '{}',", "  ")
    c = sqlite3.connect(f)
    c.executescript(ancien)
    c.execute("INSERT INTO meta (cle, valeur) VALUES ('schema', '1')")
    c.execute("INSERT INTO cibles (nom, type, role, hote, cree, modifie) VALUES ('b', 'redfish', 'bmc', 'h', 0, 0)")
    c.execute("INSERT INTO serveurs (nom, bmc_id, cree) VALUES ('srv', 1, 0)")
    c.commit()
    assert "hyperviseur_etat" not in {r[1] for r in c.execute("PRAGMA table_info(serveurs)")}
    c.close()
    b = db.Base(f)
    assert b.un("SELECT nom, hyperviseur_etat FROM serveurs") == {"nom": "srv", "hyperviseur_etat": "{}"}
    assert b.un("SELECT valeur FROM meta WHERE cle='schema'")["valeur"] == "2"
    db.Base(f)                                               # deuxième ouverture : rien à refaire


def test_inventaire_releve_l_hote_autonome_et_l_apercu_le_montre(m):
    """L'inventaire range « autonome » et le nombre d'invités en marche ; l'aperçu du plan refuse ou annonce l'arrêt
    propre selon le réglage du plan, sans rien contacter."""
    from app.inventaire import Inventaire
    hv = m.cible("pve", "proxmox", "b" * 64)
    _matrice(m)
    m.base.ecrire("UPDATE matrices SET entrees=replace(entrees, 'esxi', 'proxmox')")
    sid = m.serveur("pve1", hv=hv, produit="proxmox", version_hv="8.0")
    comps = m.composants(sid)
    etat = {"maintenance": False, "connecte": True, "produit": "proxmox", "version": "8.0", "autonome": True,
            "invites": [{"type": "qemu", "vmid": 100, "nom": "web"}]}

    class Inv(Inventaire):
        def pilote_bmc(self, serveur, cible=None):
            return type("B", (), {"inventaire": lambda s: {
                "systeme": "", "constructeur": "dell", "modele": "PowerEdge R650", "serie": "SN", "bmc_modele": "",
                "maj": {}, "composants": [dict(c, modifiable=True) for c in comps]}})()

        def pilote_hyperviseur(self, serveur, cible=None):
            return type("H", (), {"etat": lambda s: dict(etat)})()

    inv = Inv(m.base, None, lambda: m.r)
    inv.lire(sid)
    assert json.loads(m.base.un("SELECT hyperviseur_etat FROM serveurs WHERE id=?", (sid,))["hyperviseur_etat"]) == \
        {"autonome": True, "invites": 1}
    p = m.paquet()
    r = m.plans.essai(m.definition([sid], [p["id"]]))
    assert [c["id"] for c in r["apercu"]["controles"] if c["niveau"] == "bloquant"] == ["noeud_autonome"]
    r = m.plans.essai(m.definition([sid], [p["id"]], arreter_invites_autonome=True))
    assert r["bloquants"] == 0
    assert [c["niveau"] for c in r["apercu"]["controles"] if c["id"] == "noeud_autonome"] == ["avert"]
    etat["invites"] = []
    inv.lire(sid)
    r = m.plans.essai(m.definition([sid], [p["id"]]))
    assert r["bloquants"] == 0 and "maintenance sans objet, non demandée" in " ".join(
        c["fr"] for c in r["apercu"]["controles"])
