# SPDX-License-Identifier: AGPL-3.0-or-later
"""Vagues (modèle de la mise à jour roulante de kstore) : vague pilote, taille des vagues, jamais deux serveurs d'un
même cluster dans une vague, actions par serveur (ordre des familles, sens), sceau de l'aperçu, retour arrière."""
import pytest
from app import vagues
from app.paquets import comparer
from app.vagues import ErreurPlan

R = vagues.valider_reglages_plan({})


def srv(i, g=""):
    return {"id": i, "nom": f"s{i}", "groupe": g}


def test_reglages_par_defaut_et_bornes():
    assert R == {"taille_pilote": 1, "taille_vague": 5, "max_par_groupe": 1, "pause_min": 10,
                 "confirmation": "apres_pilote", "accepter_compat_inconnue": False,
                 "autoriser_retrogradation": False, "sans_maintenance": False}
    for k, v in (("taille_vague", 0), ("taille_pilote", 51), ("max_par_groupe", True), ("pause_min", "10")):
        with pytest.raises(ErreurPlan):
            vagues.valider_reglages_plan({k: v})
    with pytest.raises(ErreurPlan):
        vagues.valider_reglages_plan({"confirmation": "jamais_vu"})
    with pytest.raises(ErreurPlan):
        vagues.valider_reglages_plan({"sans_maintenance": "oui"})


def test_vague_pilote_puis_vagues_de_taille_fixe():
    v = vagues.former_vagues([srv(i) for i in range(1, 12)], dict(R, taille_vague=4))
    assert v == [[1], [2, 3, 4, 5], [6, 7, 8, 9], [10, 11]]


def test_sans_vague_pilote():
    assert vagues.former_vagues([srv(i) for i in range(1, 5)], dict(R, taille_pilote=0, taille_vague=3)) == \
        [[1, 2, 3], [4]]


def test_jamais_deux_noeuds_du_meme_cluster_dans_une_vague():
    s = [srv(1, "c1"), srv(2, "c1"), srv(3, "c1"), srv(4, "c2"), srv(5, "c2"), srv(6)]
    v = vagues.former_vagues(s, dict(R, taille_pilote=0, taille_vague=10))
    for lot in v:
        groupes = [x["groupe"] for x in s if x["id"] in lot and x["groupe"]]
        assert len(groupes) == len(set(groupes))
    assert sorted(i for lot in v for i in lot) == [1, 2, 3, 4, 5, 6]
    assert v[0] == [1, 4, 6]


def test_deux_par_groupe_si_permis():
    s = [srv(i, "c1") for i in range(1, 6)]
    assert vagues.former_vagues(s, dict(R, taille_pilote=0, taille_vague=10, max_par_groupe=2)) == \
        [[1, 2], [3, 4], [5]]


def test_groupe_entier_dans_une_vague_bloque():
    serveurs = {1: {"groupe": "c1"}, 2: {"groupe": "c1"}}
    c = vagues.controles_plan(R, [[1, 2]], serveurs, None, 0)
    assert [x["id"] for x in vagues.bloquants(c)] == ["groupe_entier"]
    assert not vagues.bloquants(vagues.controles_plan(R, [[1], [2]], serveurs, None, 0))


def _p(pid, famille, version, **k):
    return {"id": pid, "fichier": f"{famille}-{version}.bin", "sha256": "0" * 64, "taille": 10, "signature": "verifiee",
            "signature_cle": "F" * 40, "constructeur": "dell", "famille": famille, "version": version, "modeles": [],
            "software_ids": [], **k}


COMPS = [{"ref": "/x/Installed-159-1.10.0", "nom": "BIOS", "famille": "bios", "version": "1.10.0",
          "software_id": "159", "modifiable": 1},
         {"ref": "/x/Installed-25227-7.00.00.00", "nom": "iDRAC", "famille": "bmc", "version": "7.00.00.00",
          "software_id": "25227", "modifiable": 1},
         {"ref": "/x/Installed-1-22.5", "nom": "NIC", "famille": "nic", "version": "22.5", "software_id": "1",
          "modifiable": 0}]
SERVEUR = {"constructeur": "dell", "modele": "PowerEdge R650"}


def test_actions_dans_l_ordre_bmc_puis_bios_et_sens():
    a = vagues.actions_serveur(SERVEUR, COMPS, [_p(1, "bios", "1.12.0"), _p(2, "bmc", "7.10.00.00")])
    assert [x["famille"] for x in a] == ["bmc", "bios"]
    assert all(x["sens"] == "mise_a_jour" for x in a)
    assert a[1]["avant"] == ["1.10.0"] and a[1]["cibles"] == ["/x/Installed-159-1.10.0"]


def test_composant_non_modifiable_ignore_et_deja_a_jour_saute():
    assert vagues.actions_serveur(SERVEUR, COMPS, [_p(1, "nic", "23.0")]) == []
    assert vagues.actions_serveur(SERVEUR, COMPS, [_p(1, "bios", "1.10.0")]) == []


def test_retrogradation_detectee_et_bloquee_sans_permission():
    a = vagues.actions_serveur(SERVEUR, COMPS, [_p(1, "bios", "1.9.0")])
    assert a[0]["sens"] == "retrogradation"
    c = vagues.controles_serveur({"nom": "s1", "actif": 1, "dernier_inventaire": 1e10}, {"actif": 1, "empreinte": "a"},
                                 None, a, [], dict(R, sans_maintenance=True), {"inventaire_max_h": 24,
                                                                             "compat_inconnue": "avertir"}, False, 1e10)
    assert "retrogradation" in [x["id"] for x in vagues.bloquants(c)]


def test_autre_constructeur_ou_modele_non_vise():
    assert vagues.actions_serveur(SERVEUR, COMPS, [_p(1, "bios", "2.0", constructeur="hpe")]) == []
    assert vagues.actions_serveur(SERVEUR, COMPS, [_p(1, "bios", "2.0", modeles=["PowerEdge R760"])]) == []
    assert vagues.actions_serveur(SERVEUR, COMPS, [_p(1, "bios", "2.0", modeles=["poweredge r650"])])


def test_software_id_prime_sur_la_famille():
    a = vagues.actions_serveur(SERVEUR, COMPS, [_p(1, "autre", "9.0", software_ids=["159"])])
    assert a[0]["cibles"] == ["/x/Installed-159-1.10.0"]


@pytest.mark.parametrize("a,b,attendu", [("1.10.0", "1.9.0", 1), ("7.00.00.00", "7.0", 0), ("2.3a", "2.3", 1),
                                         ("A12", "A9", 1), ("1.0", "1.0.1", -1)])
def test_comparaison_des_versions(a, b, attendu):
    assert comparer(a, b) == attendu


def test_sceau_stable_et_sensible():
    ap = vagues.apercu("p", "mise_a_jour", R, None, [], [], [])
    assert vagues.sceau(ap) == vagues.sceau(dict(ap))
    assert vagues.sceau(ap) != vagues.sceau(dict(ap, nom="q"))


def test_retour_par_version_gardee_par_le_bmc_ou_par_paquet():
    comps = [{"ref": "/x/Installed-159-1.12.0", "nom": "BIOS", "famille": "bios", "version": "1.12.0",
              "software_id": "159", "precedente": "1.10.0", "precedente_ref": "/x/Previous-159-1.10.0"},
             {"ref": "/x/Installed-1-23.0", "nom": "NIC", "famille": "nic", "version": "23.0", "software_id": "1",
              "precedente": None, "precedente_ref": None},
             {"ref": "/x/Installed-2-5.0", "nom": "PERC", "famille": "stockage", "version": "5.0",
              "software_id": "2", "precedente": None, "precedente_ref": None}]
    avant = {"/x/Installed-159-1.12.0": "1.10.0", "/x/Installed-1-23.0": "22.5", "/x/Installed-2-5.0": "4.0"}
    a = vagues.actions_retour(SERVEUR, comps, avant, [_p(7, "nic", "22.5")])
    par = {x["famille"]: x for x in a}
    assert par["bios"]["methode"] == "precedente_bmc" and par["bios"]["image"] == "/x/Previous-159-1.10.0"
    assert par["nic"]["methode"] == "paquet" and par["nic"]["paquet"] == 7
    assert par["stockage"]["methode"] == "impossible"


@pytest.mark.parametrize("ref,attendu", [
    ("/r/FirmwareInventory/Installed-159-1.10.0", "/r/FirmwareInventory/Installed-159"),
    ("/r/FirmwareInventory/Installed-109229-52.26.0-5179__RAID.Integrated.1-1",
     "/r/FirmwareInventory/Installed-109229__RAID.Integrated.1-1"),
    ("/r/FirmwareInventory/BMC-Primary", "/r/FirmwareInventory/BMC-Primary"),
    ("/r/FirmwareInventory/1", "/r/FirmwareInventory/1"),
])
def test_cle_stable_des_elements_dell(ref, attendu):
    assert vagues.cle_stable(ref) == attendu


def test_retour_retrouve_un_element_dell_renomme():
    comps = [{"ref": "/x/Installed-159-1.12.0", "nom": "BIOS", "famille": "bios", "version": "1.12.0",
              "software_id": "159", "precedente": "1.10.0", "precedente_ref": "/x/Previous-159-1.10.0"}]
    a = vagues.actions_retour(SERVEUR, comps, {"/x/Installed-159-1.10.0": "1.10.0"}, [])
    assert [x["methode"] for x in a] == ["precedente_bmc"]


def test_arret_propre_des_invites_reglage_explicite_absent_par_defaut():
    """0.0.2 : la clé n'entre dans les réglages (donc dans le sceau) que cochée ; jamais par une valeur approchée."""
    assert "arreter_invites_autonome" not in R
    assert "arreter_invites_autonome" not in vagues.valider_reglages_plan({"arreter_invites_autonome": False})
    assert vagues.valider_reglages_plan({"arreter_invites_autonome": True})["arreter_invites_autonome"] is True
    for v in ("oui", 1, None):
        with pytest.raises(ErreurPlan):
            vagues.valider_reglages_plan({"arreter_invites_autonome": v})


@pytest.mark.parametrize("etat_hv, coche, niveau", [
    ('{"autonome":true,"invites":2}', False, "bloquant"), ('{"autonome":true,"invites":0}', False, "avert"),
    ('{"autonome":true,"invites":2}', True, "avert"), ('{"autonome":false,"invites":2}', False, None),
    ("{}", False, None), ("pas du json", False, None), (None, False, None),
])
def test_controle_de_l_hote_autonome(etat_hv, coche, niveau):
    s = {"nom": "pve1", "actif": 1, "dernier_inventaire": 1000.0, "hyperviseur_id": 2, "noeud": "pve1",
         "hyperviseur_etat": etat_hv}
    cible = {"actif": 1, "verification": "epingle", "empreinte": "a" * 64, "etat": "ok"}
    regl = dict(R, **({"arreter_invites_autonome": True} if coche else {}))
    action = {"sens": "mise_a_jour", "signature": "verifiee", "fichier": "bios.EXE", "version": "2", "avant": ["1"]}
    c = vagues.controles_serveur(s, cible, cible, [action], [], regl, {"inventaire_max_h": 24}, False, 1000.0)
    assert [x["niveau"] for x in c if x["id"] == "noeud_autonome"] == ([niveau] if niveau else [])
