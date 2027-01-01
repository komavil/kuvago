# SPDX-License-Identifier: AGPL-3.0-or-later
"""Exécution d'un plan validé contre des pilotes simulés (aucune machine réelle) : vagues dans l'ordre, maintenance
avant tout envoi, envoi puis versions relues, sortie de maintenance ; premier échec = arrêt et retour arrière
proposable ; certificat du BMC changé après sa mise à jour = pause jusqu'à réapprobation ; arrêt demandé ;
confirmation après la vague pilote ; fichier altéré jamais envoyé."""
import dataclasses
import os

import pytest
from app.db import dj
from app.executeur import DELAIS, Contexte, Execution, Horloge

from aides import FauxBMC, FauxHV, FauxHVAutonome, HorlogeTest, Monde


class Banc:
    def __init__(self, tmp_path, n=3, composants=None, **reglages_plan):
        self.m = Monde(tmp_path)
        self.hv_cible = self.m.cible("vcenter", "vsphere", "b" * 64)
        self.ids = [self.m.serveur(f"esx{i:02d}", composants=composants, hv=self.hv_cible, groupe="c1")
                    for i in range(1, n + 1)]
        self.m.base.ecrire("DELETE FROM matrices")
        self.bmc = {sid: FauxBMC(self.m.composants(sid)) for sid in self.ids}
        self.hv = {sid: FauxHV() for sid in self.ids}
        self.reglages_plan = {"accepter_compat_inconnue": True, "pause_min": 0, **reglages_plan}
        self.horloge = HorlogeTest()
        self.alertes = []

    def contexte(self):
        return Contexte(base=self.m.base, depot=self.m.depot,
                        fabrique_bmc=lambda srv, cible: self.bmc[srv["id"]],
                        fabrique_hyperviseur=lambda srv, cible: self.hv[srv["id"]],
                        alerter=lambda cle, p: self.alertes.append(cle),
                        horloge=Horloge(self.horloge.maintenant, self.horloge.dormir), pas=15.0)

    def plan(self, paquets, nom="Plan essai"):
        d = self.m.definition(self.ids, [p["id"] for p in paquets], nom=nom, **self.reglages_plan)
        pl = self.m.plans.proposer(d, "op")
        assert pl["bloquants"] == 0, [c for c in pl["apercu"]["controles"] if c["niveau"] == "bloquant"]
        self.m.plans.valider(pl["id"], "admin", pl["sceau"], nom)
        self.m.plans.lancer(pl["id"], "admin")
        return pl["id"]

    def derouler(self, pid):
        return Execution(self.contexte(), pid).derouler()

    def etat(self, pid):
        return self.m.plans.lire(pid)


def test_plan_complet_trois_vagues_avec_confirmation_apres_pilote(tmp_path):
    b = Banc(tmp_path, n=3)
    p = b.m.paquet("bios", "1.12.0")
    pid = b.plan([p])
    assert b.derouler(pid) == "pause"                      # vague pilote finie : confirmation attendue
    pl = b.etat(pid)
    assert pl["attente"] == "confirmation" and pl["vague_courante"] == 1
    assert [s["etat"] for s in pl["serveurs"]] == ["fait", "attente", "attente"]
    assert len(b.bmc[b.ids[1]].envois) == 0                # rien envoyé au-delà de la vague pilote
    b.m.plans.reprendre(pid, "admin")
    assert b.derouler(pid) == "fini"
    pl = b.etat(pid)
    assert [s["etat"] for s in pl["serveurs"]] == ["fait"] * 3
    for sid in b.ids:
        assert b.hv[sid].gestes == ["entrer", "sortir"]
        assert [c["version"] for c in b.bmc[sid].comps.values() if c["famille"] == "bios"] == ["1.12.0"]
    s0 = pl["serveurs"][0]
    assert all(s0["etapes"][e]["etat"] in ("fait", "sans_objet") for e in s0["etapes"])
    assert any("/Installed-159-1.12.0" in r for r in s0["versions_apres"])   # élément Dell renommé, retrouvé


def test_maintenance_avant_tout_envoi_et_jamais_deux_hotes_du_cluster(tmp_path):
    b = Banc(tmp_path, n=2, confirmation="jamais")
    ordre = []
    for sid in b.ids:
        hv, bmc = b.hv[sid], b.bmc[sid]
        e0, s0, env0 = hv.entrer, hv.sortir, bmc.envoyer
        hv.entrer = (lambda f, sid=sid: lambda: (ordre.append(("entrer", sid)), f())[1])(e0)
        hv.sortir = (lambda f, sid=sid: lambda: (ordre.append(("sortir", sid)), f())[1])(s0)
        bmc.envoyer = (lambda f, sid=sid: lambda a, fi: (ordre.append(("envoi", sid)), f(a, fi))[1])(env0)
    pid = b.plan([b.m.paquet("bios", "1.12.0")])
    assert b.derouler(pid) == "fini"
    a, c = b.ids
    assert ordre == [("entrer", a), ("envoi", a), ("sortir", a), ("entrer", c), ("envoi", c), ("sortir", c)]


def test_premier_echec_arrete_le_plan_et_rien_d_autre_ne_demarre(tmp_path):
    b = Banc(tmp_path, n=3, confirmation="jamais")
    b.bmc[b.ids[0]].echec = "bios"
    pid = b.plan([b.m.paquet("bios", "1.12.0")])
    assert b.derouler(pid) == "arrete"
    pl = b.etat(pid)
    assert pl["erreur_cle"] == "plan.echec_serveur" and "plan_arrete" in b.alertes
    assert [s["etat"] for s in pl["serveurs"]] == ["echec", "attente", "attente"]
    assert pl["serveurs"][0]["etapes"]["installation"]["etat"] == "echec"
    assert b.bmc[b.ids[1]].envois == [] and b.hv[b.ids[1]].gestes == []
    assert b.hv[b.ids[0]].gestes == ["entrer"]              # hôte laissé en maintenance : rien n'est forcé


def test_evacuation_qui_n_aboutit_pas_echoue_sans_rien_envoyer(tmp_path):
    b = Banc(tmp_path, n=1)
    b.hv[b.ids[0]].evacue = False
    pid = b.plan([b.m.paquet("bios", "1.12.0")])
    assert b.derouler(pid) == "arrete"
    s = b.etat(pid)["serveurs"][0]
    assert s["erreur_cle"] == "etape.delai.maintenance" and b.bmc[b.ids[0]].envois == []


def test_version_changee_entre_validation_et_intervention(tmp_path):
    b = Banc(tmp_path, n=1)
    pid = b.plan([b.m.paquet("bios", "1.12.0")])
    for c in b.bmc[b.ids[0]].comps.values():
        if c["famille"] == "bios":
            c["version"] = "1.11.0"                         # quelqu'un a flashé à la main entre-temps
    assert b.derouler(pid) == "arrete"
    s = b.etat(pid)["serveurs"][0]
    assert s["erreur_cle"] == "etape.version_changee" and b.bmc[b.ids[0]].envois == []
    assert b.hv[b.ids[0]].gestes == []                      # contrôle avant la maintenance


def test_fichier_altere_jamais_envoye(tmp_path):
    b = Banc(tmp_path, n=1)
    p = b.m.paquet("bios", "1.12.0")
    pid = b.plan([p])
    f = b.m.depot.chemin(p["sha256"])
    os.chmod(f, 0o600)
    f.write_bytes(b"remplace apres la validation")
    assert b.derouler(pid) == "arrete"
    assert b.etat(pid)["serveurs"][0]["erreur_cle"] == "paquet.altere" and b.bmc[b.ids[0]].envois == []


def test_certificat_du_bmc_change_apres_sa_mise_a_jour_pause_puis_reprise(tmp_path):
    b = Banc(tmp_path, n=1)
    bmc = b.bmc[b.ids[0]]
    bmc.empreinte_apres_bmc = "d" * 64
    pid = b.plan([b.m.paquet("bmc", "7.10.00.00"), b.m.paquet("bios", "1.12.0")])
    assert b.derouler(pid) == "pause"
    pl = b.etat(pid)
    assert pl["attente"] == "identite" and "identite_bmc" in b.alertes
    assert [a["famille"] for a in bmc.envois] == ["bmc"]    # rien d'autre envoyé au BMC au certificat inconnu
    # reprise sans approbation : toujours en pause, rien de renvoyé
    b.m.plans.reprendre(pid, "admin")
    assert b.derouler(pid) == "pause" and len(bmc.envois) == 1
    # l'administrateur approuve la nouvelle empreinte (page Cibles), puis reprend
    b.m.base.ecrire("UPDATE cibles SET empreinte=? WHERE nom='esx01-bmc'", ("d" * 64,))
    b.m.plans.reprendre(pid, "admin")
    assert b.derouler(pid) == "fini"
    assert [a["famille"] for a in bmc.envois] == ["bmc", "bios"]   # le paquet du BMC n'est pas renvoyé
    j = [x["message"] for x in b.m.plans.journal(pid)]
    assert any("réapprouvé" in x for x in j)


def test_paquet_programme_au_redemarrage_un_seul_reset(tmp_path):
    comps = [("bmc", "iDRAC", "7.00.00.00", "25227"), ("bios", "BIOS", "1.10.0", "159"),
             ("nic", "NIC", "22.5", "1")]
    b = Banc(tmp_path, n=1, composants=comps)
    bmc = b.bmc[b.ids[0]]
    bmc.programme = True
    pid = b.plan([b.m.paquet("bios", "1.12.0"), b.m.paquet("nic", "23.0")])
    assert b.derouler(pid) == "fini"
    assert bmc.resets == 1
    assert {c["famille"]: c["version"] for c in bmc.comps.values()} == {"bmc": "7.00.00.00", "bios": "1.12.0",
                                                                        "nic": "23.0"}


def test_arret_demande_ne_demarre_aucun_autre_serveur(tmp_path):
    b = Banc(tmp_path, n=3, confirmation="jamais")
    pid = b.plan([b.m.paquet("bios", "1.12.0")])
    hv0 = b.hv[b.ids[0]]
    sortir = hv0.sortir

    def sortir_puis_arret():
        sortir()
        b.m.plans.arreter(pid, "admin")                    # arrêt pendant le premier serveur
    hv0.sortir = sortir_puis_arret
    assert b.derouler(pid) == "arrete"
    pl = b.etat(pid)
    assert pl["erreur_cle"] == "plan.arret_demande"
    assert [s["etat"] for s in pl["serveurs"]] == ["fait", "attente", "attente"]
    assert b.bmc[b.ids[1]].envois == []


def test_cible_changee_pendant_le_plan_rien_n_est_envoye(tmp_path):
    b = Banc(tmp_path, n=2, confirmation="chaque_vague")
    pid = b.plan([b.m.paquet("bios", "1.12.0")])
    assert b.derouler(pid) == "pause"
    b.m.base.ecrire("UPDATE cibles SET hote='autre.exemple.test' WHERE nom='esx02-bmc'")
    # la reprise recontrôle les serveurs pas encore commencés (revue 0.0.1 KV-ATK-03) : refusée
    from app.vagues import ErreurPlan
    with pytest.raises(ErreurPlan) as e:
        b.m.plans.reprendre(pid, "admin")
    assert e.value.cle == "plan.change"
    # seconde barrière : l'exécution compare l'identité avant tout geste
    b.m.base.ecrire("UPDATE plans SET etat='en_cours', attente=NULL WHERE id=?", (pid,))
    assert b.derouler(pid) == "arrete"
    s = b.etat(pid)["serveurs"][1]
    assert s["erreur_cle"] == "etape.cible_changee" and b.bmc[b.ids[1]].envois == []


def test_retour_arriere_par_la_version_gardee_par_le_bmc(tmp_path):
    b = Banc(tmp_path, n=1, confirmation="jamais")
    sid = b.ids[0]
    pid = b.plan([b.m.paquet("bios", "1.12.0")])
    assert b.derouler(pid) == "fini"
    # inventaire relu après le plan : BIOS 1.12.0, version précédente 1.10.0 gardée (Previous-…)
    bmc = b.bmc[sid]
    b.m.base.ecrire("DELETE FROM composants WHERE serveur_id=?", (sid,))
    for c in bmc.comps.values():
        b.m.composant(sid, c["famille"], c["nom"], c["version"], c["software_id"],
                      "1.10.0" if c["famille"] == "bios" else None)
    bmc.comps = {c["ref"]: dict(c) for c in b.m.composants(sid)}
    r = b.m.plans.proposer_retour(pid, "op")
    b.m.plans.valider(r["id"], "admin", r["sceau"], r["nom"])
    b.m.plans.lancer(r["id"], "admin")
    assert b.derouler(r["id"]) == "fini"
    assert [a["methode"] for a in bmc.envois[-1:]] == ["precedente_bmc"]
    assert {c["famille"]: c["version"] for c in bmc.comps.values()}["bios"] == "1.10.0"


def test_serveur_sans_hyperviseur_accepte_explicitement(tmp_path):
    m = Monde(tmp_path)
    sid = m.serveur("baie01", hv=None)
    p = m.paquet("bios", "1.12.0")
    d = m.definition([sid], [p["id"]])
    assert m.plans.essai(d)["bloquants"] == 1               # maintenance impossible : bloquant
    d = m.definition([sid], [p["id"]], sans_maintenance=True)
    pl = m.plans.proposer(d, "op")
    m.plans.valider(pl["id"], "admin", pl["sceau"], "Plan essai")
    m.plans.lancer(pl["id"], "admin")
    bmc = FauxBMC(m.composants(sid))
    h = HorlogeTest()
    ctx = Contexte(base=m.base, depot=m.depot, fabrique_bmc=lambda s, c: bmc,
                   fabrique_hyperviseur=lambda s, c: pytest.fail("aucun hyperviseur"),
                   horloge=Horloge(h.maintenant, h.dormir))
    assert Execution(ctx, pl["id"]).derouler() == "fini"
    et = m.plans.lire(pl["id"])["serveurs"][0]["etapes"]
    assert et["maintenance"]["etat"] == "sans_objet" and et["sortie"]["etat"] == "sans_objet"


def test_etat_de_reprise_cache_dans_l_api(tmp_path):
    b = Banc(tmp_path, n=1)
    pid = b.plan([b.m.paquet("bios", "1.12.0")])
    b.derouler(pid)
    brut = dj(b.m.base.un("SELECT etapes FROM plan_serveurs WHERE plan_id=?", (pid,))["etapes"])
    assert "_reprise" in brut
    assert "_reprise" not in b.etat(pid)["serveurs"][0]["etapes"]


# ---------------------------------------------------------------------------------------------- correctifs 0.0.2
INVITES = [{"type": "qemu", "vmid": 100, "nom": "web"}, {"type": "lxc", "vmid": 200, "nom": "dns"}]


def _banc_autonome(tmp_path, invites, sourds=(), **reglages_plan):
    """Un serveur sur un nœud Proxmox VE autonome ; l'état relevé à l'inventaire est en base comme après
    `Inventaire.lire`."""
    b = Banc(tmp_path, n=1, confirmation="jamais", **reglages_plan)
    sid = b.ids[0]
    b.hv[sid] = FauxHVAutonome(invites, sourds)
    b.m.base.ecrire("UPDATE serveurs SET hyperviseur_produit='proxmox', hyperviseur_etat=? WHERE id=?",
                    ('{"autonome":true,"invites":%d}' % len(invites), sid))
    return b, sid


def test_maintenance_toujours_demandee_meme_sans_vm(tmp_path):
    """Défaut 3 du banc du 2026-12-28 : un hôte vide était compté « en maintenance » sans demande. La maintenance
    est demandée, puis relue ; l'étape le dit."""
    b = Banc(tmp_path, n=1)
    pid = b.plan([b.m.paquet("bios", "1.12.0")])
    assert b.derouler(pid) == "fini"
    s = b.etat(pid)["serveurs"][0]
    assert b.hv[b.ids[0]].gestes == ["entrer", "sortir"]
    assert s["etapes"]["maintenance"] == {"etat": "fait", "t": s["etapes"]["maintenance"]["t"],
                                          "detail": "maintenance demandée et relue"}


def test_hote_deja_en_maintenance_relue_rien_demande_et_etape_le_dit(tmp_path):
    b = Banc(tmp_path, n=1)
    b.hv[b.ids[0]].maintenance = True                       # état réellement relu sur l'hyperviseur
    pid = b.plan([b.m.paquet("bios", "1.12.0")])
    assert b.derouler(pid) == "fini"
    s = b.etat(pid)["serveurs"][0]
    assert b.hv[b.ids[0]].gestes == ["sortir"]
    assert "déjà en maintenance" in s["etapes"]["maintenance"]["detail"]


def test_maintenance_non_relisible_demandee_et_dite(tmp_path):
    """Nœud de cluster sans entrée HA : la demande part quand même ; l'étape dit que l'état n'a pas pu être relu."""
    b = Banc(tmp_path, n=1)
    hv = b.hv[b.ids[0]]
    hv.etat = lambda: {"maintenance": False, "maintenance_illisible": True, "invites": [], "connecte": True}
    pid = b.plan([b.m.paquet("bios", "1.12.0")])
    assert b.derouler(pid) == "fini"
    s = b.etat(pid)["serveurs"][0]
    assert hv.gestes == ["entrer", "sortir"]
    assert s["etapes"]["maintenance"]["etat"] == "fait" and "non relisible" in s["etapes"]["maintenance"]["detail"]


def test_hote_autonome_sans_invite_maintenance_sans_objet_pas_fait(tmp_path):
    """Défauts 2 et 3 : nœud autonome vide. Rien n'est demandé, et l'étape est « sans objet », pas « fait »."""
    b, sid = _banc_autonome(tmp_path, [])
    pid = b.plan([b.m.paquet("bios", "1.12.0")])
    assert b.derouler(pid) == "fini"
    s = b.etat(pid)["serveurs"][0]
    assert b.hv[sid].gestes == []
    assert s["etapes"]["maintenance"]["etat"] == "sans_objet"
    assert "aucune VM ni conteneur en marche, maintenance non demandée" in s["etapes"]["maintenance"]["detail"]
    assert s["etapes"]["sortie"]["etat"] == "sans_objet" and s["etapes"]["sante"]["etat"] == "fait"
    assert len(b.bmc[sid].envois) == 1


def test_hote_autonome_avec_invites_refuse_par_defaut_dans_l_apercu(tmp_path):
    b, sid = _banc_autonome(tmp_path, INVITES)
    d = b.m.definition(b.ids, [b.m.paquet("bios", "1.12.0")["id"]], **b.reglages_plan)
    r = b.m.plans.essai(d)
    bloquants = [c for c in r["apercu"]["controles"] if c["niveau"] == "bloquant"]
    assert [c["id"] for c in bloquants] == ["noeud_autonome"]
    assert "pas de mode maintenance" in bloquants[0]["fr"] and "no maintenance mode" in bloquants[0]["en"]
    assert "arreter_invites_autonome" not in r["apercu"]["reglages"]


def test_hote_autonome_invite_demarre_apres_la_validation_refuse_sans_rien_arreter(tmp_path):
    """Aperçu validé sur un nœud vide, sans l'arrêt propre ; un invité est en marche au lancement : refus net."""
    b, sid = _banc_autonome(tmp_path, [])
    pid = b.plan([b.m.paquet("bios", "1.12.0")])
    b.hv[sid].invites = [dict(i) for i in INVITES]
    assert b.derouler(pid) == "arrete"
    s = b.etat(pid)["serveurs"][0]
    assert s["erreur_cle"] == "etape.noeud_autonome" and s["etapes"]["maintenance"]["etat"] == "echec"
    assert "VM 100 web, CT 200 dns" in s["erreur"] and "rien n'a été arrêté ni envoyé" in s["erreur"]
    assert b.hv[sid].gestes == [] and b.bmc[sid].envois == []


def test_hote_autonome_arret_propre_valide_dans_l_apercu_puis_relance(tmp_path):
    b, sid = _banc_autonome(tmp_path, INVITES, arreter_invites_autonome=True)
    paquet = b.m.paquet("bios", "1.12.0")
    d = b.m.definition(b.ids, [paquet["id"]], **b.reglages_plan)
    ap = b.m.plans.essai(d)["apercu"]
    assert ap["reglages"]["arreter_invites_autonome"] is True
    avert = [c for c in ap["controles"] if c["id"] == "noeud_autonome"]
    assert avert[0]["niveau"] == "avert" and "arrêtés proprement" in avert[0]["fr"] and "jamais forcé" in avert[0]["fr"]
    ordre = []
    hv, bmc = b.hv[sid], b.bmc[sid]
    a0, d0, e0 = hv.arreter_invites, hv.demarrer_invites, bmc.envoyer
    hv.arreter_invites = lambda i: (ordre.append("arreter"), a0(i))[1]
    hv.demarrer_invites = lambda i: (ordre.append("demarrer"), d0(i))[1]
    bmc.envoyer = lambda a, f: (ordre.append("envoi"), e0(a, f))[1]
    pid = b.plan([paquet])
    assert b.derouler(pid) == "fini"
    assert ordre == ["arreter", "envoi", "demarrer"]
    assert hv.gestes == [("arreter", [100, 200]), ("demarrer", [100, 200])]
    s = b.etat(pid)["serveurs"][0]
    assert s["etapes"]["maintenance"]["etat"] == "fait" and "arrêté(s) proprement" in s["etapes"]["maintenance"]["detail"]
    assert s["etapes"]["sortie"]["etat"] == "fait" and s["etapes"]["sante"]["etat"] == "fait"
    assert sorted(i["vmid"] for i in hv.invites) == [100, 200]
    journal = " | ".join(x["message"] for x in b.m.plans.journal(pid))
    assert "arrêt propre demandé pour VM 100 web, CT 200 dns" in journal and "jamais forcé" in journal


def test_hote_autonome_invite_qui_ne_s_arrete_pas_rien_force_rien_envoye(tmp_path):
    b, sid = _banc_autonome(tmp_path, INVITES, sourds=(200,), arreter_invites_autonome=True)
    pid = b.plan([b.m.paquet("bios", "1.12.0")])
    assert b.derouler(pid) == "arrete"
    s = b.etat(pid)["serveurs"][0]
    assert s["erreur_cle"] == "etape.arret_invites"
    assert "CT 200 dns encore en marche" in s["erreur"] and "rien n'a été forcé" in s["erreur"]
    assert b.hv[sid].gestes == [("arreter", [100, 200])] and b.bmc[sid].envois == []
    journal = " | ".join(x["message"] for x in b.m.plans.journal(pid))
    assert "non relancés" in journal and "VM 100 web" in journal


def test_etapes_franchies_annoncees_jamais_l_attente(tmp_path):
    """Travail intouchable : sa durée repart à chaque étape écrite au journal, pas à chaque relecture d'une tâche figée."""
    b = Banc(tmp_path, n=1)
    pid, n = b.plan([b.m.paquet("bios", "1.12.0")]), []
    x = Execution(dataclasses.replace(b.contexte(), avance=lambda: n.append(1)), pid)
    lignes = lambda: b.m.base.un("SELECT count(*) AS n FROM journal WHERE plan_id=?", (pid,))["n"]      # noqa: E731
    debut = lignes()
    assert x.derouler() == "fini" and len(n) == lignes() - debut > 5
    avant, tours = len(n), iter([None] * 20 + [True])
    x.attendre("installation", lambda: next(tours), 3600)
    assert len(n) == avant


def test_etape_la_plus_longue_tient_dans_la_protection():
    assert max(v for k, v in DELAIS.items() if k != "identite") < 4 * 3600      # limite de ksocle ; identité : plan en pause, rien d'annoncé
