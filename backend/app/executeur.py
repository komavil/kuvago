# SPDX-License-Identifier: AGPL-3.0-or-later
"""Exécution d'un plan validé : vagues successives, serveurs d'une vague en parallèle, étapes de chaque serveur.

Les gestes sur les équipements passent par des **pilotes** injectés (`fabrique_bmc(serveur)`,
`fabrique_hyperviseur(serveur)`), jamais par ce module : les tests unitaires jouent tout le déroulé contre des
pilotes simulés, aucune machine réelle n'est touchée. Pilotes réels : `pilotes.py` (Redfish, vSphere, Proxmox VE,
Hyper-V).

Contrat d'un pilote BMC :
    inventaire() -> {composants: [...], …}             relecture des versions
    envoyer(action, fichier: Path | None) -> {tache, mode, programme: bool}
    suivre(tache) -> {etat: en_cours | programme | fini | echec, pourcentage, message}
    redemarrer() -> None                                  ComputerSystem.Reset
    empreinte_presentee() -> str | None                   certificat TLS présenté (sans identifiant)
Contrat d'un pilote hyperviseur :
    etat() -> {maintenance: bool, connecte: bool, detail}    `maintenance` = état **relu** sur l'hyperviseur
              facultatifs : maintenance_illisible (rien à relire : la demande et l'hôte vide font foi),
              autonome (hôte sans mode maintenance : nœud Proxmox VE hors cluster), invites [{type, vmid, nom}]
    entrer() -> None ; sortir() -> None
    hôte autonome seulement : arreter_invites(invites) -> [invites] (arrêt propre, jamais forcé) ;
                              demarrer_invites(invites) -> [identifiants relancés]

Règles :
- avant chaque geste, l'identité approuvée de la cible est comparée à celle figée dans l'aperçu scellé ;
- la maintenance d'un hôte est toujours **demandée puis relue** : un hôte sans VM n'est jamais tenu pour « en
  maintenance » ; quand il n'y a rien à demander (hôte autonome sans invité en marche), l'étape est « sans objet »,
  pas « fait » ;
- hôte autonome avec des invités en marche : refus net, sauf si le plan validé porte `arreter_invites_autonome` —
  alors arrêt propre des invités relevés (liste gardée pour la reprise), relancés à la sortie ; jamais d'arrêt forcé ;
- un fichier de paquet est relu et son empreinte recalculée juste avant l'envoi (`Depot.controler`) ;
- après le retour du BMC, son certificat est relu **sans identifiant** : s'il a changé (fréquent après une mise à
  jour du BMC), le plan passe en pause « identité à réapprouver » ; rien n'est envoyé tant que l'administrateur n'a
  pas approuvé la nouvelle empreinte (page Cibles) puis repris le plan ;
- premier échec d'un serveur : arrêt du plan après les serveurs déjà commencés de la vague ; retour arrière proposé ;
- l'arrêt demandé par un administrateur ne coupe jamais un flash en cours : le serveur termine son étape d'envoi /
  installation, ne redémarre pas s'il n'a rien reçu, et aucun autre serveur ne démarre."""
from __future__ import annotations

import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

from . import vagues
from .db import Base, dj, j

log = logging.getLogger("kuvago.executeur")

DELAIS = {                         # secondes ; au-delà, échec de l'étape
    "maintenance": 2 * 3600,       # évacuation des VM (DRS, migration HA, drainage du nœud)
    "arret_invites": 45 * 60,      # arrêt propre des invités d'un hôte autonome (10 min par invité côté Proxmox VE)
    "installation": 2 * 3600,      # tâche Redfish d'un paquet
    "retour": 45 * 60,             # BMC (et serveur) de nouveau joignables après le redémarrage
    "identite": 24 * 3600,         # nouvelle empreinte à réapprouver par l'administrateur
    "verification": 30 * 60,       # versions relues égales aux versions visées (tâches de démarrage comprises)
    "sortie": 30 * 60,
    "sante": 60 * 60,              # hôte reconnecté à l'hyperviseur
}
PAS = 15.0                         # intervalle de relecture


class EchecEtape(Exception):
    def __init__(self, cle: str, detail: str):
        super().__init__(detail)
        self.cle, self.detail = cle, detail


class ArretDemande(Exception):
    pass


@dataclass
class Horloge:
    """Temps et attente injectables (les tests avancent le temps sans dormir)."""
    maintenant: callable = time.time
    dormir: callable = time.sleep


@dataclass
class Contexte:
    base: Base
    depot: object                                   # paquets.Depot
    fabrique_bmc: callable                          # (serveur, cible_bmc) -> pilote BMC
    fabrique_hyperviseur: callable                  # (serveur, cible_hv) -> pilote hyperviseur
    avance: callable = lambda: None                 # étape franchie : le travail annoncé (ksocle) n'est pas figé
    alerter: callable = lambda *a, **k: None        # (cle, params) : problème remonté à la page Alertes
    horloge: Horloge = field(default_factory=Horloge)
    delais: dict = field(default_factory=lambda: dict(DELAIS))
    pas: float = PAS


class Execution:
    """Un plan en cours ; `derouler()` est appelé dans un fil dédié (main.py) et rend la main à la fin, à l'arrêt
    ou à une pause (confirmation entre vagues, identité à réapprouver)."""

    def __init__(self, ctx: Contexte, plan_id: int):
        self.ctx, self.pid = ctx, plan_id
        self.b = ctx.base
        self._verrou = threading.Lock()

    # ------------------------------------------------------------------ outils
    def plan(self) -> dict:
        p = self.b.un("SELECT * FROM plans WHERE id=?", (self.pid,))
        p["apercu"] = dj(p["apercu"], {})
        p["definition"] = dj(p["definition"], {})
        return p

    def t(self) -> float:
        return self.ctx.horloge.maintenant()

    def journal(self, serveur: str, message: str, niveau: str = "info", etape: str = "") -> None:
        self.b.ecrire("INSERT INTO journal (plan_id, t, serveur, niveau, etape, message) VALUES (?,?,?,?,?,?)",
                      (self.pid, self.t(), serveur, niveau, etape, str(message)[:2000]))
        self.ctx.avance()

    def arret(self) -> bool:
        r = self.b.un("SELECT arret_demande FROM plans WHERE id=?", (self.pid,))
        return bool(r and r["arret_demande"])

    def etape(self, sid: int, nom: str, eid: str, etat: str, detail: str = "") -> None:
        with self._verrou:
            r = self.b.un("SELECT etapes, etat FROM plan_serveurs WHERE plan_id=? AND serveur_id=?", (self.pid, sid))
            e = dj(r["etapes"], {}) or vagues.etapes_vides()
            ancien = e.get(eid, {})
            if ancien.get("etat") != etat or (detail and detail != ancien.get("detail")):
                fr = vagues.LIBELLES[eid][0]
                self.journal(nom, f"{fr} : {vagues.ETATS_ETAPE.get(etat, etat)}" + (f" — {detail}" if detail else ""),
                             "erreur" if etat == "echec" else "info", eid)
            e[eid] = {"etat": etat, "t": self.t(), "detail": str(detail)[:500]}
            etat_srv = r["etat"]
            if etat == "encours" and etat_srv == "attente":
                etat_srv = "en_cours"
            self.b.ecrire("UPDATE plan_serveurs SET etapes=?, etape=?, etat=?, debut=COALESCE(debut, ?) WHERE "
                          "plan_id=? AND serveur_id=?", (j(e), eid, etat_srv, self.t(), self.pid, sid))

    def attendre(self, quoi: str, test, delai: float, arret_permis: bool = True):
        """Relit `test()` tous les `pas` jusqu'à une valeur vraie ; EchecEtape au-delà du délai."""
        fin = self.t() + delai
        while True:
            v = test()
            if v:
                return v
            if arret_permis and self.arret():
                raise ArretDemande()
            if self.t() >= fin:
                raise EchecEtape(f"etape.delai.{quoi}", f"délai dépassé ({int(delai // 60)} min)")
            self.ctx.horloge.dormir(self.ctx.pas)

    # ------------------------------------------------------------------ identité
    def _identite_ok(self, cible_id: int, figee: dict | None) -> dict:
        """Cible actuelle comparée à l'identité figée dans l'aperçu : hôte, port, mode, empreinte, options."""
        c = self.b.un("SELECT * FROM cibles WHERE id=?", (cible_id,))
        if c is None or not c["actif"]:
            raise EchecEtape("etape.cible_absente", "cible supprimée ou désactivée depuis la validation")
        if figee is None or vagues.identite_cible(c) != figee:
            raise EchecEtape("etape.cible_changee", "la cible a changé (hôte, port, certificat ou options) "
                                                    "depuis la validation : rien n'a été envoyé")
        c["options"] = dj(c.get("options"), {})
        return c

    # ------------------------------------------------------------------ déroulé
    def derouler(self) -> str:
        p = self.plan()
        ap = p["apercu"]
        n_vagues = len(ap["vagues"])
        par_nom = {s["nom"]: s for s in ap["serveurs"]}
        v = p["vague_courante"]
        if p["etat"] not in ("en_cours",):
            return p["etat"]
        self.journal("", f"plan « {p['nom']} » : vague {v + 1} sur {n_vagues}")
        while v < n_vagues:
            if self.arret():
                return self._finir("arrete", "plan.arret_demande", "arrêt demandé par un administrateur")
            noms = ap["vagues"][v]
            a_faire = [par_nom[n] for n in noms if self._etat_srv(par_nom[n]["id"]) in ("attente", "en_cours")]
            if a_faire:
                self.journal("", f"vague {v + 1} : {', '.join(s['nom'] for s in a_faire)}")
                with ThreadPoolExecutor(max_workers=max(1, len(a_faire)), thread_name_prefix="kuvago-srv") as pool:
                    resultats = list(pool.map(self._serveur, a_faire))
                if "identite" in resultats:
                    self.b.ecrire("UPDATE plans SET etat='pause', attente=?, modifie=? WHERE id=?",
                                  ("identite", self.t(), self.pid))
                    self.journal("", "pause : certificat d'un BMC changé, à réapprouver puis reprendre le plan",
                                 "avert")
                    self.ctx.alerter("identite_bmc", {"plan": p["nom"]})
                    return "pause"
                if "echec" in resultats:
                    return self._finir("arrete", "plan.echec_serveur", "échec d'un serveur : vagues suivantes "
                                                                        "annulées, retour arrière proposé")
                if "arret" in resultats:
                    return self._finir("arrete", "plan.arret_demande", "arrêt demandé par un administrateur")
            v += 1
            self.b.ecrire("UPDATE plans SET vague_courante=?, modifie=? WHERE id=?", (v, self.t(), self.pid))
            if v < n_vagues:
                conf = ap["reglages"]["confirmation"]
                if conf == "chaque_vague" or (conf == "apres_pilote" and v == 1 and ap["reglages"]["taille_pilote"]):
                    self.b.ecrire("UPDATE plans SET etat='pause', attente='confirmation', modifie=? WHERE id=?",
                                  (self.t(), self.pid))
                    self.journal("", f"vague {v} terminée : confirmation d'un administrateur attendue avant la "
                                     f"vague {v + 1}")
                    return "pause"
                pause = ap["reglages"]["pause_min"] * 60
                if pause:
                    self.journal("", f"pause de {ap['reglages']['pause_min']} min avant la vague {v + 1}")
                    fin = self.t() + pause
                    while self.t() < fin:
                        if self.arret():
                            return self._finir("arrete", "plan.arret_demande", "arrêt demandé par un administrateur")
                        self.ctx.horloge.dormir(min(self.ctx.pas, max(0.0, fin - self.t())))
                fen = ap.get("fenetre") or {}
                if fen.get("fin") and self.t() >= fen["fin"]:
                    return self._finir("arrete", "plan.fenetre_passee", "fin de la fenêtre de maintenance : les "
                                                                        "vagues suivantes ne démarrent pas")
        return self._finir("fini", None, None)

    def _etat_srv(self, sid: int) -> str:
        r = self.b.un("SELECT etat FROM plan_serveurs WHERE plan_id=? AND serveur_id=?", (self.pid, sid))
        return r["etat"] if r else "saute"

    def _finir(self, etat: str, cle, detail) -> str:
        self.b.ecrire("UPDATE plans SET etat=?, fin=?, erreur_cle=?, erreur=?, attente=NULL, modifie=? WHERE id=?",
                      (etat, self.t(), cle, detail, self.t(), self.pid))
        self.journal("", ("plan fini" if etat == "fini" else "plan arrêté") + (f" : {detail}" if detail else ""),
                     "info" if etat == "fini" else "avert")
        if etat == "arrete" and cle == "plan.echec_serveur":
            self.ctx.alerter("plan_arrete", {"plan": self.plan()["nom"]})
        return etat

    # ------------------------------------------------------------------ un serveur
    def _serveur(self, s: dict) -> str:
        sid, nom = s["id"], s["nom"]
        try:
            return self._serveur_etapes(s)
        except ArretDemande:
            self.journal(nom, "arrêt demandé : serveur laissé dans son état actuel", "avert")
            self._signaler_invites_arretes(s)
            self.b.ecrire("UPDATE plan_serveurs SET etat=CASE WHEN etat='attente' THEN 'saute' ELSE 'echec' END, "
                          "fin=?, erreur_cle='plan.arret_demande', erreur='arrêt demandé' WHERE plan_id=? AND "
                          "serveur_id=?", (self.t(), self.pid, sid))
            return "arret"
        except _Pause:
            return "identite"
        except EchecEtape as e:
            self._echec(s, e.cle, e.detail)
            return "echec"
        except Exception as e:  # noqa: BLE001 - toute erreur d'un pilote devient un échec lisible du serveur
            cle = getattr(e, "cle", "etape.erreur")
            detail = getattr(e, "detail", None) or f"erreur inattendue ({type(e).__name__})"
            if cle == "etape.erreur":
                log.exception("serveur %s", nom)
            self._echec(s, cle, detail)
            return "echec"

    def _echec(self, s: dict, cle: str, detail: str) -> None:
        r = self.b.un("SELECT etape FROM plan_serveurs WHERE plan_id=? AND serveur_id=?", (self.pid, s["id"]))
        if r and r["etape"]:
            self.etape(s["id"], s["nom"], r["etape"], "echec", detail)
        self.b.ecrire("UPDATE plan_serveurs SET etat='echec', fin=?, erreur_cle=?, erreur=? WHERE plan_id=? AND "
                      "serveur_id=?", (self.t(), cle, str(detail)[:500], self.pid, s["id"]))
        self._signaler_invites_arretes(s)

    def _signaler_invites_arretes(self, s: dict) -> None:
        """Serveur arrêté en cours de route sur un hôte autonome : les invités que kuvago a arrêtés ne sont pas
        relancés d'office (l'hôte peut être à mi-chemin d'une mise à jour) ; le journal dit lesquels."""
        r = self.b.un("SELECT etapes FROM plan_serveurs WHERE plan_id=? AND serveur_id=?", (self.pid, s["id"]))
        e = dj(r["etapes"], {}) if r else {}
        arretes = (e.get("_reprise") or {}).get("invites_arretes") or []
        if arretes and e.get("sante", {}).get("etat") != "fait":
            self.journal(s["nom"], "hôte autonome : invités arrêtés par kuvago et non relancés, à relancer à la main "
                                   f"une fois l'hôte contrôlé : {_liste_invites(arretes)}", "avert", "sortie")

    def _serveur_etapes(self, s: dict) -> str:
        sid, nom = s["id"], s["nom"]
        ps = self.b.un("SELECT * FROM plan_serveurs WHERE plan_id=? AND serveur_id=?", (self.pid, sid))
        etapes = dj(ps["etapes"], {}) or vagues.etapes_vides()
        fait = {k for k, v in etapes.items() if v.get("etat") in ("fait", "sans_objet")}
        srv = self.b.un("SELECT * FROM serveurs WHERE id=?", (sid,))
        if srv is None:
            raise EchecEtape("etape.serveur_absent", "serveur supprimé depuis la validation")
        if not srv.get("actif") and "controle" not in fait:
            raise EchecEtape("etape.serveur_inactif", "serveur désactivé depuis la validation : rien n'a été envoyé")
        actions = s["actions"]
        if not actions:
            for e in vagues.ETAPES:
                self.etape(sid, nom, e, "sans_objet", "rien à envoyer")
            self.b.ecrire("UPDATE plan_serveurs SET etat='saute', fin=? WHERE plan_id=? AND serveur_id=?",
                          (self.t(), self.pid, sid))
            return "fait"
        avec_hv = bool(s.get("hyperviseur"))
        reprise = etapes.get("_reprise") or {}
        if reprise.get("bmc_empreinte"):
            s = dict(s, bmc=dict(s["bmc"], empreinte=reprise["bmc_empreinte"]))
        envois_faits = set(reprise.get("envois") or [])
        autonome = bool(reprise.get("autonome"))                 # hôte sans mode maintenance (relu à l'étape 2)
        arretes = list(reprise.get("invites_arretes") or [])     # invités arrêtés par kuvago, à relancer à la sortie
        if reprise.get("identite_attendue"):
            # reprise après la pause « certificat du BMC changé » : rien n'est envoyé tant que la nouvelle empreinte
            # n'est pas approuvée (sinon nouvelle pause)
            self._retour_bmc(s, srv, nom)
            self._reprise(sid, identite_attendue=False)

        def bmc():
            c = self._identite_ok(s["bmc"]["id"], s["bmc"])
            return self.ctx.fabrique_bmc(srv, c)

        def hv():
            c = self._identite_ok(s["hyperviseur"]["id"], s["hyperviseur"])
            return self.ctx.fabrique_hyperviseur(srv, c)

        # 1. contrôle : identités, versions actuelles égales à celles de l'aperçu (rien n'a bougé entre-temps)
        if "controle" not in fait:
            self.etape(sid, nom, "controle", "encours")
            if self.arret():
                raise ArretDemande()
            inv = bmc().inventaire()
            actuelles = {c["ref"]: c.get("version") or "" for c in inv["composants"]}
            for a in actions:
                for ref in a["cibles"]:
                    if a["methode"] == "precedente_bmc":
                        continue
                    if ref not in actuelles:
                        raise EchecEtape("etape.composant_absent", f"composant {ref} absent de l'inventaire")
                    if actuelles[ref] not in a["avant"]:
                        raise EchecEtape("etape.version_changee", f"{ref} : version {actuelles[ref]} au lieu de "
                                                                  f"{', '.join(a['avant'])} : rien n'a été envoyé")
            self.b.ecrire("UPDATE plan_serveurs SET versions_avant=? WHERE plan_id=? AND serveur_id=?",
                          (j(actuelles), self.pid, sid))
            for a in actions:
                if a["methode"] == "paquet":
                    self.ctx.depot.controler(a["paquet"])        # fichier intact, signature encore admise
            self.etape(sid, nom, "controle", "fait", f"{len(actions)} paquet(s) à envoyer")

        # 2. maintenance de l'hôte
        if "maintenance" not in fait:
            if avec_hv:
                self.etape(sid, nom, "maintenance", "encours", s["noeud"])
                if self.arret():
                    raise ArretDemande()
                pilote = hv()
                e = pilote.etat()
                if e.get("autonome"):
                    autonome = True
                    self._reprise(sid, autonome=True)
                    arretes = self._maintenance_autonome(s, pilote, e, hv, arretes,
                                                         bool(self.plan()["apercu"]["reglages"]
                                                              .get("arreter_invites_autonome")))
                elif e.get("maintenance"):
                    self.etape(sid, nom, "maintenance", "fait", "déjà en maintenance (état relu sur l'hyperviseur) : "
                                                                "rien demandé")
                else:
                    pilote.entrer()                      # toujours demandée, même sans VM sur l'hôte

                    def atteinte():
                        x = hv().etat()
                        return x if x.get("maintenance") or (x.get("maintenance_illisible")
                                                             and not x.get("invites")) else None
                    x = self.attendre("maintenance", atteinte, self.ctx.delais["maintenance"])
                    self.etape(sid, nom, "maintenance", "fait",
                               "maintenance demandée et relue" if x.get("maintenance") else
                               "maintenance demandée ; état non relisible sur l'hyperviseur (aucune entrée HA du "
                               "nœud), aucun invité en marche")
            else:
                self.etape(sid, nom, "maintenance", "sans_objet", "serveur sans hyperviseur (accepté dans le plan)")

        # 3 + 4. envoi et installation, paquet par paquet ; redémarrage si un paquet attend un reset
        programme = False
        if "installation" not in fait:
            self.etape(sid, nom, "envoi", "encours")
            for i, a in enumerate(actions, 1):
                if i in envois_faits:
                    continue                    # reprise après une pause : paquet déjà installé
                if self.arret():
                    raise ArretDemande()
                fichier = None
                if a["methode"] == "paquet":
                    self.ctx.depot.controler(a["paquet"])
                    fichier = Path(self.ctx.depot.chemin(a["sha256"]))
                elif a["methode"] != "precedente_bmc":
                    raise EchecEtape("etape.retour_impossible", f"{a['composant']} : aucun moyen de revenir à "
                                                                f"{a['version']}")
                pilote = bmc()
                r = pilote.envoyer(a, fichier)
                self.etape(sid, nom, "envoi", "encours", f"{i}/{len(actions)} {a['fichier']} ({r.get('mode')})")
                self.etape(sid, nom, "installation", "encours", a["fichier"])
                tache = r.get("tache")
                if tache:
                    fin_etat = self.attendre("installation", lambda: _fin_tache(bmc().suivre(tache)),
                                             self.ctx.delais["installation"], arret_permis=False)
                    if fin_etat["etat"] == "echec":
                        raise EchecEtape("etape.tache_echec", f"{a['fichier']} : {fin_etat.get('message') or 'échec'}")
                    if fin_etat["etat"] == "programme":
                        programme = True
                elif r.get("programme"):
                    programme = True
                if a["famille"] == "bmc" and not programme:
                    # le BMC redémarre de lui-même après sa mise à jour : attendre son retour avant le paquet suivant
                    self._reprise(sid, envois=sorted(envois_faits | {i}))
                    self._retour_bmc(s, srv, nom)
                envois_faits.add(i)
                self._reprise(sid, envois=sorted(envois_faits))
            self.etape(sid, nom, "envoi", "fait")
            self.etape(sid, nom, "installation", "fait" if not programme else "encours",
                       "" if not programme else "installation au prochain démarrage")

        # 5. redémarrage (paquets programmés au prochain démarrage)
        if "redemarrage" not in fait:
            if programme or etapes.get("installation", {}).get("etat") == "encours":
                self.etape(sid, nom, "redemarrage", "encours")
                bmc().redemarrer()
                self.etape(sid, nom, "redemarrage", "fait")
            else:
                self.etape(sid, nom, "redemarrage", "sans_objet", "aucun paquet en attente de redémarrage")

        # 6. retour du BMC, identité contrôlée sans identifiant
        if "retour" not in fait:
            self._retour_bmc(s, srv, nom)

        # 7. versions relues
        if "verification" not in fait:
            self.etape(sid, nom, "verification", "encours")
            visees = {ref: a["version"] for a in actions for ref in a["cibles"]}

            def versions_ok():
                inv = bmc().inventaire()
                vues = {c["ref"]: c.get("version") or "" for c in inv["composants"]}
                stables = vagues.par_cle_stable(vues)
                manque = {r: v for r, v in visees.items() if vues.get(r, stables.get(vagues.cle_stable(r))) != v}
                return vues if not manque else None
            try:
                vues = self.attendre("verification", versions_ok, self.ctx.delais["verification"], arret_permis=False)
            except EchecEtape:
                raise EchecEtape("etape.version_non_atteinte", "versions relues différentes des versions visées") \
                    from None
            self.b.ecrire("UPDATE plan_serveurs SET versions_apres=? WHERE plan_id=? AND serveur_id=?",
                          (j(vues), self.pid, sid))
            if etapes.get("installation", {}).get("etat") != "fait":
                self.etape(sid, nom, "installation", "fait")
            self.etape(sid, nom, "verification", "fait", ", ".join(f"{a['famille']} {a['version']}" for a in actions))

        # 8 + 9. sortie de maintenance, hôte de nouveau en service
        if avec_hv:
            if "sortie" not in fait:
                self.etape(sid, nom, "sortie", "encours")
                self.attendre("sortie", lambda: hv().etat().get("connecte"), self.ctx.delais["sortie"],
                              arret_permis=False)
                if not autonome:
                    hv().sortir()
                    self.etape(sid, nom, "sortie", "fait")
                elif arretes:
                    relances = hv().demarrer_invites(arretes)
                    self.etape(sid, nom, "sortie", "fait", f"hôte autonome : {len(relances)} invité(s) relancé(s) sur "
                                                           f"{len(arretes)} arrêté(s) par kuvago, les autres déjà en "
                                                           "marche")
                else:
                    self.etape(sid, nom, "sortie", "sans_objet", "hôte autonome : maintenance non demandée")
            if "sante" not in fait:
                self.etape(sid, nom, "sante", "encours")
                attendus = {i["vmid"] for i in arretes} if autonome else set()

                def en_service():
                    e = hv().etat()
                    if not e.get("connecte") or e.get("maintenance"):
                        return False
                    return attendus <= {i.get("vmid") for i in e.get("invites") or []}
                try:
                    self.attendre("sante", en_service, self.ctx.delais["sante"], arret_permis=False)
                except EchecEtape:
                    if not attendus:
                        raise
                    raise EchecEtape("etape.invites_non_relances", "des invités arrêtés par kuvago ne sont pas "
                                     "revenus en marche : " + _liste_invites(arretes)) from None
                self.etape(sid, nom, "sante", "fait",
                           f"{len(attendus)} invité(s) de nouveau en marche" if attendus else "")
        else:
            self.etape(sid, nom, "sortie", "sans_objet")
            self.etape(sid, nom, "sante", "sans_objet")
        self.b.ecrire("UPDATE plan_serveurs SET etat='fait', fin=? WHERE plan_id=? AND serveur_id=?",
                      (self.t(), self.pid, sid))
        self.journal(nom, "serveur terminé")
        return "fait"

    def _maintenance_autonome(self, s: dict, pilote, e: dict, hv, deja: list, arret_valide: bool) -> list:
        """Hôte sans mode maintenance (nœud Proxmox VE hors cluster). Aucun invité en marche : étape « sans objet »,
        rien n'est demandé. Sinon : refus net, sauf si l'arrêt propre a été validé dans l'aperçu du plan
        (`arreter_invites_autonome`) — les invités relevés sont alors notés (reprise), arrêtés proprement, et l'étape
        attend qu'aucun ne reste en marche ; rien n'est jamais forcé. Rend les invités arrêtés par kuvago."""
        sid, nom = s["id"], s["nom"]
        invites = [i for i in e.get("invites") or [] if isinstance(i, dict)]
        if not invites:
            if deja:
                self.etape(sid, nom, "maintenance", "fait", f"hôte autonome : {len(deja)} invité(s) arrêté(s) "
                                                            "proprement, aucun en marche")
            else:
                self.etape(sid, nom, "maintenance", "sans_objet", "hôte autonome (hors cluster) : aucune VM ni "
                                                                  "conteneur en marche, maintenance non demandée")
            return deja
        if not arret_valide:
            raise EchecEtape("etape.noeud_autonome",
                             f"hôte autonome (hors cluster) : pas de mode maintenance, {len(invites)} invité(s) en "
                             f"marche ({_liste_invites(invites)}) ; rien n'a été arrêté ni envoyé. Les arrêter à la "
                             "main, ou proposer un plan avec « arrêt propre des VM et conteneurs »")
        connus = {i.get("vmid") for i in deja}
        arretes = deja + [i for i in invites if i.get("vmid") not in connus]
        self._reprise(sid, invites_arretes=arretes)          # noté avant le geste : la sortie saura quoi relancer
        self.journal(nom, f"hôte autonome : arrêt propre demandé pour {_liste_invites(invites)} (validé dans "
                          "l'aperçu du plan), jamais forcé", "avert", "maintenance")
        pilote.arreter_invites(invites)
        try:
            self.attendre("maintenance", lambda: (lambda x: x.get("connecte") and not x.get("invites"))(hv().etat()),
                          self.ctx.delais["arret_invites"])
        except EchecEtape:
            restent = [i for i in hv().etat().get("invites") or [] if isinstance(i, dict)]
            raise EchecEtape("etape.arret_invites",
                             f"arrêt propre non abouti en {int(self.ctx.delais['arret_invites'] // 60)} min : "
                             f"{_liste_invites(restent)} encore en marche ; rien n'a été forcé ni envoyé. Les invités "
                             "déjà arrêtés le restent : les relancer à la main") from None
        self.etape(sid, nom, "maintenance", "fait", f"hôte autonome : {len(arretes)} invité(s) arrêté(s) proprement "
                                                    f"({_liste_invites(arretes)})")
        return arretes

    def _reprise(self, sid: int, **valeurs) -> None:
        """Ce qu'il faut savoir pour reprendre un serveur après une pause : paquets déjà installés, empreinte du BMC
        réapprouvée."""
        with self._verrou:
            r = self.b.un("SELECT etapes FROM plan_serveurs WHERE plan_id=? AND serveur_id=?", (self.pid, sid))
            e = dj(r["etapes"], {}) or vagues.etapes_vides()
            e["_reprise"] = dict(e.get("_reprise") or {}, **valeurs)
            self.b.ecrire("UPDATE plan_serveurs SET etapes=? WHERE plan_id=? AND serveur_id=?", (j(e), self.pid, sid))

    def _retour_bmc(self, s: dict, srv: dict, nom: str) -> None:
        """BMC de nouveau joignable, certificat présenté relu sans identifiant et comparé à l'empreinte approuvée."""
        sid = s["id"]
        self.etape(sid, nom, "retour", "encours")
        figee = s["bmc"]
        cible = self.b.un("SELECT * FROM cibles WHERE id=?", (figee["id"],))
        if cible is None:
            raise EchecEtape("etape.cible_absente", "BMC supprimé")
        cible["options"] = dj(cible.get("options"), {})
        pilote = self.ctx.fabrique_bmc(srv, cible)
        vue = self.attendre("retour", lambda: pilote.empreinte_presentee(), self.ctx.delais["retour"],
                            arret_permis=False)
        if figee.get("verification", "epingle") == "epingle" and vue != figee.get("empreinte"):
            actuelle = self.b.un("SELECT empreinte FROM cibles WHERE id=?", (figee["id"],))
            if actuelle and actuelle["empreinte"] == vue:
                # nouvelle empreinte déjà approuvée par un administrateur (reprise après la pause) : identité figée
                # mise à jour pour la suite du plan (gardée pour une reprise), trace au journal
                s["bmc"] = dict(figee, empreinte=vue)
                self._reprise(sid, bmc_empreinte=vue)
                self.journal(nom, f"certificat du BMC réapprouvé (SHA-256 {vue[:16]}…) : reprise", "avert", "retour")
            else:
                self.etape(sid, nom, "retour", "encours", f"nouveau certificat présenté (SHA-256 {vue[:16]}…) : à "
                                                          "approuver dans Cibles, puis reprendre le plan")
                self.b.ecrire("UPDATE plan_serveurs SET etape='retour' WHERE plan_id=? AND serveur_id=?",
                              (self.pid, sid))
                self._reprise(sid, identite_attendue=True)
                raise _Pause()
        self.etape(sid, nom, "retour", "fait")


class _Pause(Exception):
    pass


def _liste_invites(invites: list, maxi: int = 10) -> str:
    """« VM 100 web, CT 200 dns » : invités nommés dans une étape ou un message, bornés."""
    noms = []
    for i in invites[:maxi]:
        genre = "CT" if i.get("type") == "lxc" else "VM"
        noms.append(f"{genre} {i.get('vmid')}" + (f" {i['nom']}" if i.get("nom") else ""))
    if len(invites) > maxi:
        noms.append(f"… et {len(invites) - maxi} autre(s)")
    return ", ".join(noms) or "aucun"


def _fin_tache(r: dict):
    """Valeur de fin d'attente d'une tâche : l'état final, ou None tant qu'elle tourne."""
    return r if r.get("etat") in ("fini", "echec", "programme") else None
