# SPDX-License-Identifier: AGPL-3.0-or-later
"""Plans de mise à jour : **aucune mise à jour sans la validation explicite d'un administrateur**.

Cycle (même principe que les corrections de konfora) :
1. `essai` (lecteur et plus) : essai à blanc — vagues, actions, contrôles, compatibilité ; rien n'est enregistré ;
2. `proposer` (opérateur ou administrateur) : l'aperçu complet est figé avec son **sceau** (SHA-256 de l'aperçu
   canonique) ; état `propose` ;
3. `valider` (administrateur) : renvoie le sceau de l'aperçu qu'il a sous les yeux, **retape le nom du plan**,
   se ré-authentifie (mot de passe ou TOTP, contrôlé par l'API, main.py) ; en mode « quatre yeux » le valideur doit
   être un autre compte que le demandeur ; refusé s'il reste un contrôle bloquant ; état `valide` (ou `planifie`
   avec une fenêtre) ; une proposition trop ancienne (`validite_proposition_h`) doit être refaite ;
4. `lancer` (administrateur, ré-authentification, dans le délai `validite_validation_h`) : l'aperçu est **recalculé**
   depuis l'état actuel (identités, inventaire, paquets, matrices) ; s'il n'a plus le même sceau, rien ne démarre
   (`plan.change`) ; sinon l'exécution démarre (executeur.py) ;
5. `reprendre` (administrateur, ré-authentification) : après une confirmation entre vagues ou une identité de BMC
   réapprouvée ; `arreter` (opérateur ou administrateur) : aucun nouveau serveur ne démarre ; `refuser` / `annuler`
   avant le lancement.
6. `proposer_retour` (opérateur ou administrateur) : plan de nature « retour » qui renvoie les versions d'avant un
   plan arrêté ou fini (version gardée par le BMC ou paquet de l'ancienne version au dépôt) ; il suit le même cycle.

Tout passage est inscrit au journal d'audit du socle par l'appelant (main.py)."""
from __future__ import annotations

import json
import threading

from . import textes, vagues
from ksocle.appliance import travaux
from .db import Base, dj, j, maintenant
from .vagues import ErreurPlan

ACTIFS = ("propose", "valide", "planifie", "en_cours", "pause")


def _matrices(base: Base) -> list[dict]:
    return [{"nom": m["nom"], "entrees": dj(m["entrees"], [])} for m in base.lire("SELECT nom, entrees FROM matrices")]


def _composants(base: Base, sid: int) -> list[dict]:
    return base.lire("SELECT ref, nom, famille, version, software_id, modifiable, precedente, precedente_ref "
                     "FROM composants WHERE serveur_id=? ORDER BY ref", (sid,))


def _public_serveur(s: dict) -> dict:
    return {k: s.get(k) for k in ("id", "nom", "modele", "constructeur", "serie", "groupe", "noeud",
                                  "hyperviseur_produit", "hyperviseur_version", "hyperviseur_id", "bmc_id", "actif",
                                  "dernier_inventaire")}


class Plans:
    def __init__(self, base: Base, depot, reglages, lanceur=None, viseur=None):
        """`reglages()` -> réglages de kuvago ; `lanceur(plan_id)` démarre l'exécution dans un fil (main.py) ;
        `viseur(texte, visa=None)` : signature des validations par le moteur root (appliance ; None ailleurs)."""
        self.viseur = viseur
        self.base, self.depot, self.reglages, self.lanceur = base, depot, reglages, lanceur
        self._verrou = threading.Lock()

    # ------------------------------------------------------------------ définition
    def valider_definition(self, d: dict) -> dict:
        if not isinstance(d, dict):
            raise ErreurPlan("plan.invalide", "objet attendu")
        nom = str(d.get("nom") or "").strip()
        if not vagues.NOM_PLAN.match(nom):
            raise ErreurPlan("plan.invalide", "nom : 1 à 80 caractères imprimables")
        serveurs = d.get("serveurs")
        if not isinstance(serveurs, list) or not 1 <= len(serveurs) <= 2000 or \
                not all(isinstance(x, int) and not isinstance(x, bool) for x in serveurs) or \
                len(set(serveurs)) != len(serveurs):
            raise ErreurPlan("plan.invalide", "serveurs : 1 à 2000 identifiants distincts, dans l'ordre voulu")
        paquets = d.get("paquets", [])
        if not isinstance(paquets, list) or len(paquets) > 200 or \
                not all(isinstance(x, int) and not isinstance(x, bool) for x in paquets) or \
                len(set(paquets)) != len(paquets):
            raise ErreurPlan("plan.invalide", "paquets : 200 identifiants distincts au plus")
        nature = d.get("nature", "mise_a_jour")
        if nature not in ("mise_a_jour", "retour"):
            raise ErreurPlan("plan.invalide", "nature : mise_a_jour ou retour")
        if nature == "mise_a_jour" and not paquets:
            raise ErreurPlan("plan.invalide", "au moins un paquet")
        reglages_plan = vagues.valider_reglages_plan(d.get("reglages") or {})
        fenetre = d.get("fenetre")
        if fenetre is not None:
            if not isinstance(fenetre, dict) or set(fenetre) - {"debut", "fin"}:
                raise ErreurPlan("plan.invalide", "fenetre : {debut, fin}")
            fenetre = {"debut": fenetre.get("debut"), "fin": fenetre.get("fin")}
        out = {"nom": nom, "serveurs": serveurs, "paquets": paquets, "nature": nature, "reglages": reglages_plan,
               "fenetre": fenetre}
        if nature == "retour":
            o = d.get("origine")
            if not isinstance(o, int) or isinstance(o, bool):
                raise ErreurPlan("plan.invalide", "origine : plan d'origine du retour arrière")
            out["origine"] = o
        return out

    # ------------------------------------------------------------------ aperçu
    def construire(self, definition: dict, exclure_plan: int | None = None) -> dict:
        """Aperçu canonique depuis l'état actuel de la base (rien n'est contacté)."""
        d = definition
        r = self.reglages()
        if exclure_plan is not None:
            # au lancement, l'âge de l'inventaire n'est plus contrôlé ici (il l'a été à la proposition, et la boucle
            # d'inventaire ne relit pas un serveur engagé dans un plan) : l'étape « contrôle » de l'exécution relit
            # l'inventaire en direct et compare chaque version à celle de l'aperçu avant tout envoi
            r = dict(r, inventaire_max_h=10 ** 7)
        t = maintenant()
        paquets = {}
        for pid in d["paquets"]:
            try:
                paquets[pid] = self.depot.lire(pid)
            except Exception:
                raise ErreurPlan("plan.paquet_absent", f"paquet {pid} absent du dépôt", 404) from None
        tous_paquets = self.depot.liste()
        matrices = _matrices(self.base)
        cles = {c["empreinte"] for c in self.base.lire("SELECT empreinte FROM cles")}
        occupes = {x["serveur_id"] for x in self.base.lire(
            "SELECT ps.serveur_id FROM plan_serveurs ps JOIN plans p ON p.id=ps.plan_id WHERE p.etat IN "
            f"({','.join('?' * len(ACTIFS))}) AND p.id<>?", (*ACTIFS, exclure_plan or -1))}
        origine_ps = {}
        if d["nature"] == "retour":
            for x in self.base.lire("SELECT serveur_id, versions_avant FROM plan_serveurs WHERE plan_id=?",
                                    (d["origine"],)):
                origine_ps[x["serveur_id"]] = dj(x["versions_avant"], {})
        entrees, serveurs, ctrl = [], {}, []
        for sid in d["serveurs"]:
            s = self.base.un("SELECT * FROM serveurs WHERE id=?", (sid,))
            if s is None:
                raise ErreurPlan("plan.serveur_absent", f"serveur {sid} introuvable", 404)
            serveurs[sid] = s
            bmc = self.base.un("SELECT * FROM cibles WHERE id=?", (s["bmc_id"],))
            hv = self.base.un("SELECT * FROM cibles WHERE id=?", (s["hyperviseur_id"],)) if s["hyperviseur_id"] else None
            comps = _composants(self.base, sid)
            if d["nature"] == "retour":
                actions = vagues.actions_retour(s, comps, origine_ps.get(sid, {}), tous_paquets)
                for a in actions:
                    if a["methode"] == "impossible":
                        ctrl.append(vagues._c("retour_impossible", "bloquant",
                                              f"{a['composant']} : aucun moyen de revenir à {a['version']} (version "
                                              "précédente non gardée par le BMC, paquet absent du dépôt)",
                                              f"{a['composant']}: no way back to {a['version']} (previous version "
                                              "not kept by the BMC, package missing from the repository)", s["nom"]))
                compat = []
            else:
                actions = vagues.actions_serveur(s, comps, list(paquets.values()))
                compat = vagues.compat_serveur(matrices, s, actions, paquets)
            for a in actions:
                a["cibles_envoi"] = a["cibles"] if s.get("constructeur") != "dell" else []
                if a.get("signature") == "verifiee" and a.get("signature_cle") not in cles:
                    # clé du constructeur retirée (révoquée, compromise) depuis le dépôt : plus rien de signé par elle
                    # ne part (revue 0.0.1 KV-APP-03)
                    ctrl.append(vagues._c("signature_cle", "bloquant",
                                          f"{a['fichier']} : signé par une clé qui n'est plus approuvée",
                                          f"{a['fichier']}: signed by a key that is no longer approved", s["nom"]))
            ctrl += vagues.controles_serveur(s, bmc, hv, actions, compat, d["reglages"], r, sid in occupes, t)
            entrees.append({"serveur": _public_serveur(s), "bmc": vagues.identite_cible(bmc),
                            "hyperviseur": vagues.identite_cible(hv), "actions": actions, "compat": compat})
        ordre = [e["serveur"] | {"groupe": serveurs[e["serveur"]["id"]]["groupe"]} for e in entrees if e["actions"]]
        lots = vagues.former_vagues(ordre, d["reglages"])
        ctrl += vagues.controles_plan(d["reglages"], lots, serveurs, d["fenetre"], t)
        # serveurs sans action : hors des vagues, montrés dans l'aperçu
        avec = {i for v in lots for i in v}
        entrees = [e for e in entrees if e["serveur"]["id"] in avec] + \
                  [e for e in entrees if e["serveur"]["id"] not in avec]
        return vagues.apercu(d["nom"], d["nature"], d["reglages"], d["fenetre"], entrees, lots, ctrl)

    def essai(self, definition: dict) -> dict:
        d = self.valider_definition(definition)
        ap = self.construire(d)
        return {"apercu": ap, "sceau": vagues.sceau(ap), "bloquants": len(vagues.bloquants(ap["controles"]))}

    # ------------------------------------------------------------------ cycle
    def proposer(self, definition: dict, demandeur: str) -> dict:
        d = self.valider_definition(definition)
        if d["nature"] == "retour":
            o = self.base.un("SELECT etat FROM plans WHERE id=?", (d["origine"],))
            if o is None or o["etat"] not in ("arrete", "fini"):
                raise ErreurPlan("plan.retour_origine", "retour arrière seulement depuis un plan arrêté ou fini", 409)
        # quatre yeux figés à la proposition : les couper ensuite ne permet pas au demandeur de valider son propre
        # plan (revue 0.0.1 KV-APP-02)
        d = dict(d, quatre_yeux=bool(self.reglages().get("quatre_yeux")))
        with self._verrou:
            ap = self.construire(d)
            s = vagues.sceau(ap)
            t = maintenant()
            pid = self.base.ecrire(
                "INSERT INTO plans (nom, nature, origine_id, etat, definition, apercu, sceau, demandeur, cree, modifie) "
                "VALUES (?,?,?, 'propose', ?,?,?,?,?,?)",
                (d["nom"], d["nature"], d.get("origine"), j(d), j(ap), s, demandeur, t, t))
            par_nom = {e["nom"]: e for e in ap["serveurs"]}
            for nv, v in enumerate(ap["vagues"]):
                for o, nom in enumerate(v):
                    self.base.ecrire("INSERT INTO plan_serveurs (plan_id, serveur_id, vague, ordre, etapes) VALUES "
                                     "(?,?,?,?,?)", (pid, par_nom[nom]["id"], nv, o, j(vagues.etapes_vides())))
        return self.lire(pid)

    def lire(self, pid: int) -> dict:
        p = self.base.un("SELECT * FROM plans WHERE id=?", (pid,))
        if p is None:
            raise ErreurPlan("plan.introuvable", "plan introuvable", 404)
        p["definition"] = dj(p["definition"], {})
        p["apercu"] = dj(p["apercu"], {})
        p["serveurs"] = []
        for x in self.base.lire("SELECT ps.*, s.nom FROM plan_serveurs ps JOIN serveurs s ON s.id=ps.serveur_id "
                                "WHERE plan_id=? ORDER BY vague, ordre", (pid,)):
            for k in ("etapes", "versions_avant", "versions_apres", "retour"):
                x[k] = dj(x[k], {} if k != "retour" else None)
            x["etapes"].pop("_reprise", None)
            p["serveurs"].append(x)
        p["expire"] = self._echeance(p)
        p["bloquants"] = len(vagues.bloquants(p["apercu"].get("controles") or []))
        return p

    def _echeance(self, p: dict) -> float | None:
        r = self.reglages()
        if p["etat"] == "propose":
            return p["cree"] + r["validite_proposition_h"] * 3600
        if p["etat"] in ("valide", "planifie"):
            return (p["valide_le"] or p["cree"]) + r["validite_validation_h"] * 3600
        return None

    def _etat(self, pid: int, attendus: tuple[str, ...], delai: bool = True) -> dict:
        p = self.lire(pid)
        if p["etat"] not in attendus:
            raise ErreurPlan("plan.etat", f"plan « {p['etat']} »", 409)
        if delai and p["expire"] is not None and maintenant() > p["expire"]:
            raise ErreurPlan("plan.expire", "proposition ou validation trop ancienne : proposer de nouveau", 409)
        return p

    @staticmethod
    def _a_viser(p: dict, valideur, valide_le) -> str:
        return json.dumps([p["id"], p["sceau"], p["demandeur"], valideur, valide_le])

    def _viser(self, texte: str, visa: str | None = None) -> dict:
        try:
            return self.viseur(texte, visa)
        except Exception as e:  # noqa: BLE001 - sans réponse du moteur root, rien n'est validé ni lancé
            raise ErreurPlan("plan.visa", f"moteur du système immuable : {str(e)[:200]}", 503) from None

    def _controler_visa(self, p: dict) -> None:
        """Appliance : la validation vient bien de cette machine, pas d'une base écrite machine éteinte."""
        if self.viseur is None:
            return
        if vagues.sceau(p["apercu"]) != p["sceau"] or not p["visa"] or not self._viser(self._a_viser(p, p["valideur"], p["valide_le"]), p["visa"]).get("ok"):
            self.base.ecrire("UPDATE plans SET etat='arrete', erreur_cle='plan.visa', erreur=?, modifie=? WHERE id=?",
                             ("validation non signée par cette machine : rien n'a démarré, proposer de nouveau", maintenant(),
                              p["id"]))
            raise ErreurPlan("plan.visa", "validation non signée par cette machine", 409)

    def valider(self, pid: int, valideur: str, sceau_vu, confirmation) -> dict:
        p = self._etat(pid, ("propose",))
        if not isinstance(sceau_vu, str) or sceau_vu != p["sceau"] or vagues.sceau(p["apercu"]) != p["sceau"]:
            raise ErreurPlan("plan.sceau", "l'aperçu validé n'est pas celui de la proposition : recharger l'aperçu")
        if str(confirmation or "").strip() != p["nom"]:
            raise ErreurPlan("plan.confirmation", p["nom"])
        if p["bloquants"]:
            raise ErreurPlan("plan.bloquant", f"{p['bloquants']} contrôle(s) bloquant(s) : corriger puis proposer de "
                                              "nouveau", 409)
        quatre = self.reglages()["quatre_yeux"] or p["definition"].get("quatre_yeux")
        if quatre and str(valideur).casefold() == str(p["demandeur"]).casefold():
            raise ErreurPlan("plan.quatre_yeux", "un autre administrateur doit valider", 403)
        etat = "planifie" if (p["apercu"].get("fenetre") or {}).get("debut") else "valide"
        t = maintenant()
        visa = self._viser(self._a_viser(p, valideur, t))["visa"] if self.viseur else None
        if not self.base.ecrire("UPDATE plans SET etat=?, valideur=?, valide_le=?, visa=?, modifie=? WHERE id=? AND "
                                "etat='propose'", (etat, valideur, t, visa, t, pid)):
            raise ErreurPlan("plan.etat", "plan modifié entre-temps", 409)
        return self.lire(pid)

    def lancer(self, pid: int, auteur: str, auto: bool = False) -> dict:
        with travaux.en_cours("plan"):       # refusé, plan inchangé, pendant la mise en service d'une mise à jour
            return self._lancer(pid, auteur, auto)

    def _lancer(self, pid: int, auteur: str, auto: bool) -> dict:
        p = self._etat(pid, ("valide", "planifie"))
        self._controler_visa(p)
        fen = p["apercu"].get("fenetre") or {}
        t = maintenant()
        if fen.get("debut") and t < fen["debut"]:
            raise ErreurPlan("plan.fenetre", "la fenêtre de maintenance n'est pas encore ouverte", 409)
        if fen.get("fin") and t >= fen["fin"]:
            raise ErreurPlan("plan.fenetre_passee", "la fenêtre de maintenance est passée", 409)
        with self._verrou:
            ap = self.construire(p["definition"], exclure_plan=pid)
            if vagues.sceau(ap) != p["sceau"]:
                self.base.ecrire("UPDATE plans SET etat='arrete', erreur_cle='plan.change', erreur=?, modifie=? "
                                 "WHERE id=?", ("l'état a changé depuis la validation (identité, inventaire, paquet "
                                                "ou matrice) : rien n'a démarré, proposer de nouveau", t, pid))
                raise ErreurPlan("plan.change", "l'état a changé depuis la validation : rien n'a démarré", 409)
            if not self.base.ecrire("UPDATE plans SET etat='en_cours', lance_par=?, debut=?, modifie=? WHERE id=? AND "
                                    "etat IN ('valide','planifie')", (auteur, t, t, pid)):
                raise ErreurPlan("plan.etat", "plan déjà lancé", 409)
        if self.lanceur:
            self.lanceur(pid)
        return self.lire(pid)

    def _controler_reprise(self, p: dict) -> None:
        """Avant une reprise : l'aperçu des serveurs pas encore commencés est recalculé depuis l'état actuel (matrices,
        clés, réglages, identités, serveur désactivé…) ; il doit rester celui qui a été validé et sans contrôle
        bloquant, sinon rien ne repart (revue 0.0.1 KV-ATK-03). Les serveurs déjà commencés ou finis ne sont pas
        recomparés : leurs versions ont changé, l'exécution les reprend à leur dernière étape finie."""
        restants = {x["serveur_id"] for x in p["serveurs"] if x["etat"] == "attente"}
        if not restants:
            return
        with self._verrou:
            ap = self.construire(p["definition"], exclure_plan=p["id"])
        figes = {s["id"]: s for s in p["apercu"].get("serveurs") or []}
        noms = {s["id"]: s["nom"] for s in ap["serveurs"]}
        for s in ap["serveurs"]:
            if s["id"] in restants and (s["id"] not in figes or vagues.sceau(s) != vagues.sceau(figes[s["id"]])):
                raise ErreurPlan("plan.change", f"{s['nom']} : aperçu différent de celui qui a été validé (identité, "
                                                "inventaire, paquet ou matrice) : arrêter le plan et en proposer un "
                                                "nouveau", 409)
        for c in vagues.bloquants(ap["controles"]):
            if not c.get("serveur") or c["serveur"] in {noms[i] for i in restants if i in noms}:
                if c["id"] == "serveur_occupe":
                    continue
                raise ErreurPlan("plan.change", f"{c.get('serveur') or 'plan'} : {c['fr']}", 409)

    def reprendre(self, pid: int, auteur: str) -> dict:
        with travaux.en_cours("plan"):       # refusé, plan inchangé, pendant la mise en service d'une mise à jour
            return self._reprendre(pid, auteur)

    def _reprendre(self, pid: int, auteur: str) -> dict:
        p = self._etat(pid, ("pause",), delai=False)
        self._controler_visa(p)
        self._controler_reprise(p)
        if not self.base.ecrire("UPDATE plans SET etat='en_cours', attente=NULL, arret_demande=0, modifie=? WHERE id=? "
                                "AND etat='pause'", (maintenant(), pid)):
            raise ErreurPlan("plan.etat", "plan modifié entre-temps", 409)
        self.base.ecrire("INSERT INTO journal (plan_id, t, serveur, niveau, etape, message) VALUES (?,?,?,?,?,?)",
                         (pid, maintenant(), "", "info", "", f"reprise par {auteur} ({p['attente'] or 'pause'})"))
        if self.lanceur:
            self.lanceur(pid)
        return self.lire(pid)

    def arreter(self, pid: int, auteur: str) -> dict:
        p = self._etat(pid, ("en_cours", "pause", "planifie", "valide"), delai=False)
        if p["etat"] in ("pause", "planifie", "valide"):
            self.base.ecrire("UPDATE plans SET etat='arrete', fin=?, erreur_cle='plan.arret_demande', erreur=?, "
                             "modifie=? WHERE id=?", (maintenant(), f"arrêté par {auteur}", maintenant(), pid))
        else:
            self.base.ecrire("UPDATE plans SET arret_demande=1, modifie=? WHERE id=?", (maintenant(), pid))
        return self.lire(pid)

    def refuser(self, pid: int, auteur: str, motif: str = "") -> dict:
        self._etat(pid, ("propose", "valide", "planifie"), delai=False)
        if not self.base.ecrire("UPDATE plans SET etat='refuse', valideur=?, valide_le=?, erreur=?, modifie=? WHERE "
                                "id=? AND etat IN ('propose','valide','planifie')",
                                (auteur, maintenant(), str(motif)[:500], maintenant(), pid)):
            raise ErreurPlan("plan.etat", "plan modifié entre-temps", 409)
        return self.lire(pid)

    def annuler(self, pid: int, auteur: str, admin: bool) -> dict:
        p = self._etat(pid, ("propose", "valide", "planifie"), delai=False)
        if not admin and p["demandeur"] != auteur:
            raise ErreurPlan("plan.pas_demandeur", "seul le demandeur ou un administrateur annule", 403)
        if not self.base.ecrire("UPDATE plans SET etat='annule', erreur=?, modifie=? WHERE id=? AND etat IN "
                                "('propose','valide','planifie')", (f"annulé par {auteur}", maintenant(), pid)):
            raise ErreurPlan("plan.etat", "plan modifié entre-temps", 409)
        return self.lire(pid)

    def proposer_retour(self, pid: int, demandeur: str) -> dict:
        p = self._etat(pid, ("arrete", "fini"), delai=False)
        ids = [x["serveur_id"] for x in p["serveurs"] if x["versions_avant"] and x["etat"] in ("fait", "echec")]
        if not ids:
            raise ErreurPlan("plan.rien_a_defaire", "aucun serveur de ce plan n'a reçu de paquet", 409)
        # nom dans la langue du demandeur : il devra être retapé à la validation, il ne change plus ensuite
        d = {"nom": textes.selon_requete(f"Retour arrière — {p['nom']}")[:80], "nature": "retour", "origine": pid, "serveurs": ids,
             "paquets": [], "reglages": p["definition"].get("reglages") | {"autoriser_retrogradation": True,
                                                                          "taille_pilote": 0},
             "fenetre": None}
        return self.proposer(d, demandeur)

    def journal(self, pid: int, apres: int = 0, limite: int = 500) -> list[dict]:
        return self.base.lire("SELECT * FROM journal WHERE plan_id=? AND id>? ORDER BY id LIMIT ?", (pid, apres, limite))

    # ------------------------------------------------------------------ planification
    def a_lancer(self) -> list[int]:
        """Plans planifiés dont la fenêtre est ouverte (lancés par la boucle de main.py, auteur = le valideur)."""
        t = maintenant()
        out = []
        for p in self.base.lire("SELECT id, apercu FROM plans WHERE etat='planifie'"):
            fen = (dj(p["apercu"], {}) or {}).get("fenetre") or {}
            if fen.get("debut") and fen["debut"] <= t and (not fen.get("fin") or t < fen["fin"]):
                out.append(p["id"])
        return out
