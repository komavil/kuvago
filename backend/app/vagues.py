# SPDX-License-Identifier: AGPL-3.0-or-later
"""Plans de mise à jour par vagues — fonctions pures (aucun réseau, aucun appel système).

Modèle repris de la mise à jour roulante du cluster de kstore (`kstore/majcluster.py`, même auteur, même licence) :
contrôles préalables rendus en entier (essai à blanc : tout ce qui bloque est montré), plan figé (ordre, version de
départ et version visée de chaque composant, étapes de chaque serveur), journal, arrêt net au premier échec avec
proposition de retour arrière. Étendu ici à N serveurs groupés en vagues :

- une **vague pilote** (1 serveur par défaut) puis des vagues de `taille` serveurs ;
- jamais plus de `max_par_groupe` serveurs du même groupe (cluster) dans une vague : le cluster garde sa capacité ;
- confirmation d'un administrateur après la vague pilote (défaut) ou entre chaque vague, sinon pause fixe ;
- premier échec : la vague en cours termine les serveurs déjà commencés (on n'interrompt jamais un flash), aucune
  vague suivante ne démarre, le plan passe « arrêté », le retour arrière est proposé.

L'aperçu (`apercu`) décrit exactement ce qui sera fait ; la validation par un administrateur porte sur son **sceau**
(SHA-256 de l'aperçu canonique, `sceau`), comme les corrections de konfora."""
from __future__ import annotations

import hashlib
import json
import re

from .compat import verdict as verdict_compat
from .paquets import comparer

# ordre des familles dans un serveur : contrôleur de gestion d'abord (il pilote les autres mises à jour), puis BIOS,
# puis les cartes ; ordre du constructeur suivi quand il en publie un (docs/etude-technique.md)
ORDRE_FAMILLES = ("bmc", "cpld", "bios", "stockage", "nic", "disque", "alimentation", "autre")
ETAPES = ("controle", "maintenance", "envoi", "installation", "redemarrage", "retour", "verification", "sortie",
          "sante")
LIBELLES = {
    "controle": ("Contrôle avant intervention", "Pre-flight check"),
    "maintenance": ("Mise en maintenance de l'hôte", "Host enters maintenance"),
    "envoi": ("Envoi des paquets au BMC", "Packages sent to the BMC"),
    "installation": ("Installation (tâches Redfish)", "Installation (Redfish tasks)"),
    "redemarrage": ("Redémarrage du serveur", "Server restart"),
    "retour": ("Retour du BMC (identité contrôlée)", "BMC back (identity checked)"),
    "verification": ("Versions relues", "Versions read back"),
    "sortie": ("Sortie de maintenance", "Host leaves maintenance"),
    "sante": ("Hôte de nouveau en service", "Host back in service"),
}
# état d'une étape, tel qu'écrit au journal du plan (anglais : textes_en.py)
ETATS_ETAPE = {"attente": "à venir", "encours": "en cours", "fait": "faite", "sans_objet": "sans objet",
               "echec": "en échec"}
ETATS_PLAN = ("brouillon", "propose", "valide", "planifie", "en_cours", "pause", "fini", "arrete", "annule", "refuse")
NOM_PLAN = re.compile(r"^[^\x00-\x1f]{1,80}$")

REGLAGES_PLAN = {
    "taille_pilote": (1, 0, 50),            # serveurs de la vague pilote (0 = pas de vague pilote)
    "taille_vague": (5, 1, 500),
    "max_par_groupe": (1, 1, 64),           # serveurs d'un même cluster dans une vague
    "pause_min": (10, 0, 1440),             # pause entre deux vagues quand aucune confirmation n'est demandée
}
CONFIRMATIONS = ("apres_pilote", "chaque_vague", "jamais")


class ErreurPlan(Exception):
    def __init__(self, cle: str, detail: str = "", code: int = 400):
        super().__init__(detail or cle)
        self.cle, self.detail, self.code = cle, detail, code


def valider_reglages_plan(d: dict) -> dict:
    out = {}
    for k, (defaut, mini, maxi) in REGLAGES_PLAN.items():
        v = d.get(k, defaut)
        if isinstance(v, bool) or not isinstance(v, int) or not mini <= v <= maxi:
            raise ErreurPlan("plan.invalide", f"{k} : entier de {mini} à {maxi}")
        out[k] = v
    c = d.get("confirmation", "apres_pilote")
    if c not in CONFIRMATIONS:
        raise ErreurPlan("plan.invalide", "confirmation : " + ", ".join(CONFIRMATIONS))
    out["confirmation"] = c
    for k in ("accepter_compat_inconnue", "autoriser_retrogradation", "sans_maintenance"):
        v = d.get(k, False)
        if not isinstance(v, bool):
            raise ErreurPlan("plan.invalide", f"{k} : true ou false")
        out[k] = v
    # hôte autonome (nœud Proxmox VE hors cluster, sans mode maintenance) : arrêt propre de ses VM et conteneurs en
    # marche. Absent = refus. La clé n'entre dans les réglages (donc dans l'aperçu scellé) que si elle est cochée :
    # l'aperçu d'un plan qui ne la porte pas reste celui de la 0.0.1.
    v = d.get("arreter_invites_autonome", False)
    if not isinstance(v, bool):
        raise ErreurPlan("plan.invalide", "arreter_invites_autonome : true ou false")
    if v:
        out["arreter_invites_autonome"] = True
    return out


def etat_hyperviseur(s: dict) -> dict:
    """État de l'hôte relevé au dernier inventaire (colonne `hyperviseur_etat`) : {autonome, invites}."""
    v = s.get("hyperviseur_etat")
    if isinstance(v, str):
        try:
            v = json.loads(v)
        except ValueError:
            v = None
    return v if isinstance(v, dict) else {}


# ============================================================================================== actions
def composants_vises(serveur: dict, composants: list[dict], paquet: dict) -> list[dict]:
    """Composants d'un serveur concernés par un paquet : même constructeur, modèle visé, SoftwareId visé (ou même
    famille quand le paquet n'en donne pas), modifiables."""
    if paquet["constructeur"] != serveur.get("constructeur"):
        return []
    if paquet["modeles"] and (serveur.get("modele") or "").lower() not in {m.lower() for m in paquet["modeles"]}:
        return []
    out = []
    for c in composants:
        if not c.get("modifiable"):
            continue
        if paquet["software_ids"]:
            if c.get("software_id") in paquet["software_ids"]:
                out.append(c)
        elif c.get("famille") == paquet["famille"]:
            out.append(c)
    return out


def actions_serveur(serveur: dict, composants: list[dict], paquets: list[dict], nature: str = "mise_a_jour") -> list[dict]:
    """Ce qui sera envoyé à un serveur, dans l'ordre des familles : un élément par paquet applicable (cibles =
    composants visés, version avant → après, sens)."""
    out = []
    for p in paquets:
        vises = composants_vises(serveur, composants, p)
        if not vises:
            continue
        avant = sorted({c.get("version") or "" for c in vises})
        sens = "a_jour"
        for v in avant:
            c = comparer(p["version"], v)
            if c > 0:
                sens = "mise_a_jour" if sens in ("a_jour", "mise_a_jour") else "mixte"
            elif c < 0:
                sens = "retrogradation" if sens in ("a_jour", "retrogradation") else "mixte"
        out.append({"paquet": p["id"], "fichier": p["fichier"], "sha256": p["sha256"], "taille": p["taille"],
                    "signature": p["signature"], "signature_cle": p.get("signature_cle"),
                    "famille": p["famille"], "version": p["version"], "avant": avant, "sens": sens,
                    "cibles": sorted(c["ref"] for c in vises),
                    "composants": sorted(c["nom"] for c in vises), "methode": "paquet"})
    out.sort(key=lambda a: (ORDRE_FAMILLES.index(a["famille"]), a["fichier"]))
    if nature == "mise_a_jour":
        out = [a for a in out if a["sens"] != "a_jour"]
    return out


# ============================================================================================== vagues
def former_vagues(serveurs: list[dict], reglages: dict) -> list[list[int]]:
    """Serveurs (dans l'ordre donné) → vagues d'identifiants. Vague pilote de `taille_pilote` serveurs (pris dans des
    groupes différents si possible), puis vagues de `taille_vague` ; jamais plus de `max_par_groupe` serveurs d'un
    même groupe dans une vague (un serveur sans groupe est son propre groupe)."""
    restants = list(serveurs)
    vagues: list[list[int]] = []

    def groupe(s):
        return s.get("groupe") or f"#{s['id']}"

    def prendre(taille: int) -> list[int]:
        vague, compte = [], {}
        for s in list(restants):
            if len(vague) >= taille:
                break
            g = groupe(s)
            if compte.get(g, 0) >= reglages["max_par_groupe"]:
                continue
            compte[g] = compte.get(g, 0) + 1
            vague.append(s["id"])
            restants.remove(s)
        return vague

    if reglages["taille_pilote"] and restants:
        vagues.append(prendre(reglages["taille_pilote"]))
    while restants:
        v = prendre(reglages["taille_vague"])
        if not v:                         # ne peut pas arriver (max_par_groupe ≥ 1) : garde-fou contre une boucle
            break
        vagues.append(v)
    return vagues


# ============================================================================================== contrôles
def _c(cid: str, niveau: str, fr: str, en: str, serveur: str = "") -> dict:
    """niveau : ok | avert (montré, n'empêche pas) | bloquant (empêche la validation et le lancement)."""
    return {"id": cid, "niveau": niveau, "serveur": serveur, "fr": fr, "en": en}


def identite_cible(c: dict | None) -> dict | None:
    """Ce qui désigne l'équipement réellement visé : figé dans l'aperçu scellé, comparé avant chaque geste."""
    if not c:
        return None
    pem = c.get("autorites_pem") or ""
    options = c.get("options") or {}
    if isinstance(options, str):
        options = json.loads(options)
    return {"id": c["id"], "type": c["type"], "hote": c["hote"], "port": c.get("port"),
            "verification": c.get("verification"), "empreinte": c.get("empreinte"),
            "autorites": hashlib.sha256(pem.encode()).hexdigest()[:16] if pem else None,
            # nœud d'accueil des VM, mode d'authentification… : validés avec le reste (revue 0.0.1 KV-APP-07)
            "options": {k: v for k, v in sorted(options.items()) if v not in (None, "")}}


def controles_serveur(s: dict, bmc: dict | None, hv: dict | None, actions: list[dict], compats: list[dict],
                      reglages_plan: dict, reglages: dict, occupe: bool, maintenant: float) -> list[dict]:
    n = s["nom"]
    out = []
    if not s.get("actif"):
        out.append(_c("serveur_inactif", "bloquant", "serveur désactivé", "server disabled", n))
    if occupe:
        out.append(_c("serveur_occupe", "bloquant", "déjà dans un autre plan en cours ou à valider",
                      "already in another running or pending plan", n))
    if bmc is None or not bmc.get("actif"):
        out.append(_c("bmc", "bloquant", "BMC absent ou désactivé", "BMC missing or disabled", n))
    elif bmc.get("verification", "epingle") == "epingle" and not bmc.get("empreinte"):
        out.append(_c("bmc_identite", "bloquant", "certificat du BMC non approuvé", "BMC certificate not approved", n))
    elif bmc.get("etat") == "erreur":
        out.append(_c("bmc_erreur", "bloquant", f"dernière lecture du BMC en erreur ({bmc.get('erreur_cle') or '?'})",
                      f"last BMC read failed ({bmc.get('erreur_cle') or '?'})", n))
    age_h = reglages["inventaire_max_h"]
    if not s.get("dernier_inventaire") or maintenant - s["dernier_inventaire"] > age_h * 3600:
        out.append(_c("inventaire", "bloquant", f"inventaire des micrologiciels de plus de {age_h} h : relire le "
                                                "serveur", f"firmware inventory older than {age_h} h: read the server",
                      n))
    if not actions:
        out.append(_c("rien_a_faire", "avert", "aucun paquet ne s'applique (déjà à jour ou non concerné) : serveur "
                                               "sauté", "no package applies (up to date or not targeted): server "
                                                        "skipped", n))
    for a in actions:
        if a["sens"] in ("retrogradation", "mixte") and not reglages_plan["autoriser_retrogradation"]:
            out.append(_c("retrogradation", "bloquant",
                          f"{a['fichier']} : version {a['version']} plus ancienne que {', '.join(a['avant'])} "
                          "(rétrogradation non autorisée dans ce plan)",
                          f"{a['fichier']}: version {a['version']} older than {', '.join(a['avant'])} (downgrade "
                          "not allowed in this plan)", n))
        if a["signature"] == "embarquee" and not reglages.get("accepter_signature_embarquee"):
            out.append(_c("signature", "bloquant", f"{a['fichier']} : signature embarquée seulement (réglage désactivé)",
                          f"{a['fichier']}: embedded signature only (setting disabled)", n))
        elif a["signature"] == "embarquee":
            out.append(_c("signature", "avert", f"{a['fichier']} : signature embarquée, contrôlée par le BMC",
                          f"{a['fichier']}: embedded signature, checked by the BMC", n))
    for cp in compats:
        v = cp["verdict"]
        if v == "incompatible":
            out.append(_c("compat", "bloquant", f"{cp['fichier']} : déclaré non supporté avec {s.get('hyperviseur_produit')}"
                                                f" {s.get('hyperviseur_version')} (matrice)",
                          f"{cp['fichier']}: listed as unsupported with {s.get('hyperviseur_produit')} "
                          f"{s.get('hyperviseur_version')} (matrix)", n))
        elif v == "inconnu":
            bloque = reglages["compat_inconnue"] == "bloquer" or not reglages_plan["accepter_compat_inconnue"]
            out.append(_c("compat", "bloquant" if bloque else "avert",
                          f"{cp['fichier']} : compatibilité inconnue (aucune matrice) — "
                          + ("bloqué par le réglage" if reglages["compat_inconnue"] == "bloquer" else
                             ("acceptée dans ce plan" if not bloque else "à accepter explicitement dans le plan")),
                          f"{cp['fichier']}: unknown compatibility (no matrix) — "
                          + ("blocked by the setting" if reglages["compat_inconnue"] == "bloquer" else
                             ("accepted in this plan" if not bloque else "must be accepted explicitly in the plan")),
                          n))
    if s.get("hyperviseur_id"):
        if hv is None or not hv.get("actif"):
            out.append(_c("hyperviseur", "bloquant", "hyperviseur déclaré absent ou désactivé",
                          "declared hypervisor missing or disabled", n))
        elif hv.get("verification", "epingle") == "epingle" and not hv.get("empreinte"):
            out.append(_c("hyperviseur_identite", "bloquant", "certificat de l'hyperviseur non approuvé",
                          "hypervisor certificate not approved", n))
        elif not s.get("noeud"):
            out.append(_c("noeud", "bloquant", "nom de l'hôte dans l'hyperviseur manquant",
                          "host name in the hypervisor missing", n))
        elif etat_hyperviseur(s).get("autonome"):
            out.append(controle_autonome(n, bool(etat_hyperviseur(s).get("invites")),
                                         bool(reglages_plan.get("arreter_invites_autonome"))))
    elif not reglages_plan["sans_maintenance"]:
        out.append(_c("maintenance", "bloquant", "aucun hyperviseur déclaré : la mise en maintenance est impossible "
                                                 "(cocher « serveurs sans hyperviseur » si le serveur est vide)",
                      "no hypervisor declared: maintenance is impossible (tick « servers without hypervisor » if the "
                      "server is empty)", n))
    else:
        out.append(_c("maintenance", "avert", "sans hyperviseur : aucune mise en maintenance, le serveur est "
                                              "redémarré tel quel", "no hypervisor: no maintenance, the server is "
                                                                    "restarted as is", n))
    if not any(c["niveau"] != "ok" for c in out):
        out.append(_c("serveur", "ok", "prêt", "ready", n))
    return out


def controle_autonome(n: str, invites_en_marche: bool, arret_valide: bool) -> dict:
    """Hôte autonome (nœud Proxmox VE hors cluster) : il n'a pas de mode maintenance. Selon le réglage du plan :
    arrêt propre annoncé (à valider dans l'aperçu), ou refus tant que des invités sont en marche."""
    if arret_valide:
        return _c("noeud_autonome", "avert",
                  "hôte autonome (nœud Proxmox VE hors cluster) : pas de mode maintenance. Ses VM et conteneurs en "
                  "marche au lancement seront arrêtés proprement (arrêt demandé au système invité, 10 min par "
                  "invité, jamais forcé), puis relancés après la mise à jour : interruption de service certaine",
                  "standalone host (Proxmox VE node outside a cluster): no maintenance mode. Its VMs and containers "
                  "running at launch will be shut down cleanly (shutdown requested from the guest system, 10 min per "
                  "guest, never forced), then started again after the update: service interruption is certain", n)
    if invites_en_marche:
        return _c("noeud_autonome", "bloquant",
                  "hôte autonome (nœud Proxmox VE hors cluster) : pas de mode maintenance, et des VM ou conteneurs "
                  "en marche au dernier inventaire. Les arrêter puis relire le serveur, ou cocher « Hôte autonome : "
                  "arrêt propre des VM et conteneurs » dans le plan",
                  "standalone host (Proxmox VE node outside a cluster): no maintenance mode, and VMs or containers "
                  "running at the last inventory. Shut them down then read the server again, or tick « Standalone "
                  "host: clean shutdown of VMs and containers » in the plan", n)
    return _c("noeud_autonome", "avert",
              "hôte autonome (nœud Proxmox VE hors cluster), sans VM ni conteneur en marche au dernier inventaire : "
              "maintenance sans objet, non demandée. Si un invité est en marche au lancement, le serveur est refusé "
              "et rien n'est arrêté",
              "standalone host (Proxmox VE node outside a cluster), no VM or container running at the last "
              "inventory: maintenance not applicable, not requested. If a guest is running at launch, the server is "
              "refused and nothing is shut down", n)


def controles_plan(reglages_plan: dict, vagues: list[list[int]], serveurs: dict, fenetre: dict | None,
                   maintenant: float) -> list[dict]:
    out = []
    if not vagues:
        out.append(_c("vide", "bloquant", "aucun serveur à mettre à jour", "no server to update"))
    # groupe entier dans une seule vague = cluster vidé d'un coup
    for v in vagues:
        par_groupe = {}
        for sid in v:
            g = serveurs[sid].get("groupe")
            if g:
                par_groupe.setdefault(g, []).append(sid)
        for g, ids in par_groupe.items():
            total = sum(1 for s in serveurs.values() if s.get("groupe") == g)
            if len(ids) >= total and total > 1:
                out.append(_c("groupe_entier", "bloquant", f"tous les serveurs du groupe {g} dans la même vague",
                              f"every server of group {g} in the same wave"))
    if fenetre:
        d, f = fenetre.get("debut"), fenetre.get("fin")
        ok = isinstance(d, (int, float)) and not isinstance(d, bool) and \
            (f is None or (isinstance(f, (int, float)) and f > d and f > maintenant))
        out.append(_c("fenetre", "ok" if ok else "bloquant",
                      "fenêtre de maintenance valide" if ok else "fenêtre invalide (fin avant le début ou passée)",
                      "valid maintenance window" if ok else "invalid window (end before start or already past)"))
    return out


def bloquants(controles: list[dict]) -> list[dict]:
    return [c for c in controles if c["niveau"] == "bloquant"]


# ============================================================================================== aperçu et sceau
def apercu(nom: str, nature: str, reglages_plan: dict, fenetre: dict | None, entrees: list[dict],
           vagues: list[list[int]], controles: list[dict]) -> dict:
    """Aperçu canonique (tout ce qui sera fait, rien d'horodaté) : la validation porte sur son sceau.
    `entrees` : [{serveur (dict public), bmc (identité), hyperviseur (identité), actions, compat}]."""
    par_id = {e["serveur"]["id"]: e for e in entrees}
    return {
        "nom": nom, "nature": nature, "reglages": reglages_plan, "fenetre": fenetre,
        "vagues": [[par_id[i]["serveur"]["nom"] for i in v] for v in vagues],
        "serveurs": [{"id": e["serveur"]["id"], "nom": e["serveur"]["nom"], "modele": e["serveur"].get("modele"),
                      "constructeur": e["serveur"].get("constructeur"), "serie": e["serveur"].get("serie"),
                      "groupe": e["serveur"].get("groupe"), "noeud": e["serveur"].get("noeud"),
                      "hyperviseur_produit": e["serveur"].get("hyperviseur_produit"),
                      "hyperviseur_version": e["serveur"].get("hyperviseur_version"),
                      "bmc": e["bmc"], "hyperviseur": e["hyperviseur"], "actions": e["actions"],
                      "compat": e["compat"]} for e in entrees],
        "controles": controles,
        "totaux": {"serveurs": len(entrees), "vagues": len(vagues),
                   "envois": sum(len(e["actions"]) for e in entrees)},
    }


def sceau(ap: dict) -> str:
    return hashlib.sha256(json.dumps(ap, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()


def compat_serveur(matrices: list[dict], serveur: dict, actions: list[dict], paquets: dict) -> list[dict]:
    out = []
    for a in actions:
        v = verdict_compat(matrices, serveur, paquets[a["paquet"]])
        out.append({"paquet": a["paquet"], "fichier": a["fichier"], **v})
    return out


# ============================================================================================== retour arrière
_DELL = re.compile(r"^(Installed|Previous|Available|Current)-(\d+)-[^_/]*(__[^/]*)?$")


def cle_stable(ref: str) -> str:
    """Référence d'un composant qui ne change pas avec sa version : Dell nomme l'élément d'inventaire
    « Installed-<id>-<version>[__<instance>] » (renommé à chaque mise à jour) → « …/Installed-<id>[__<instance>] » ;
    autres constructeurs : la référence telle quelle."""
    tete, _, fin = (ref or "").rpartition("/")
    m = _DELL.match(fin)
    if not m:
        return ref
    return f"{tete}/{m.group(1)}-{m.group(2)}{m.group(3) or ''}"


def par_cle_stable(versions: dict) -> dict:
    return {cle_stable(r): v for r, v in versions.items()}


def actions_retour(serveur: dict, composants: list[dict], versions_avant: dict, paquets: list[dict]) -> list[dict]:
    """Ce qu'il faut renvoyer pour revenir aux versions d'avant le plan (`versions_avant` : {ref: version}).
    Pour chaque composant changé, dans l'ordre des moyens :
    1. `precedente_bmc` : le BMC garde la version précédente et sait y revenir (Dell : élément « Previous-… » de
       FirmwareInventory, renvoyé par SimpleUpdate) ;
    2. `paquet` : un paquet de la version d'avant est au dépôt (même constructeur, famille, modèle visé) ;
    3. `impossible` : rien ne permet d'y revenir — montré, jamais tenté."""
    out = []
    avant_stable = par_cle_stable(versions_avant)
    for c in composants:
        avant = versions_avant.get(c["ref"], avant_stable.get(cle_stable(c["ref"])))
        if avant is None or comparer(avant, c.get("version") or "") == 0:
            continue
        a = {"famille": c["famille"], "composant": c["nom"], "cibles": [c["ref"]], "avant": [c.get("version") or ""],
             "version": avant, "sens": "retour"}
        if c.get("precedente") and comparer(c["precedente"], avant) == 0 and c.get("precedente_ref"):
            out.append(a | {"methode": "precedente_bmc", "image": c["precedente_ref"], "paquet": None,
                            "fichier": c["precedente_ref"].rsplit("/", 1)[-1], "sha256": None, "taille": None,
                            "signature": "bmc", "signature_cle": None})
            continue
        p = next((p for p in paquets if p["constructeur"] == serveur.get("constructeur") and
                  p["famille"] == c["famille"] and comparer(p["version"], avant) == 0 and
                  (not p["modeles"] or (serveur.get("modele") or "").lower() in {m.lower() for m in p["modeles"]}) and
                  (not p["software_ids"] or c.get("software_id") in p["software_ids"])), None)
        if p:
            out.append(a | {"methode": "paquet", "paquet": p["id"], "fichier": p["fichier"], "sha256": p["sha256"],
                            "taille": p["taille"], "signature": p["signature"],
                            "signature_cle": p.get("signature_cle")})
        else:
            out.append(a | {"methode": "impossible", "paquet": None, "fichier": "", "sha256": None, "taille": None,
                            "signature": None, "signature_cle": None})
    out.sort(key=lambda a: (ORDRE_FAMILLES.index(a["famille"]) if a["famille"] in ORDRE_FAMILLES else 99,
                            a["composant"]))
    return out


def etapes_vides() -> dict:
    return {e: {"etat": "attente", "t": None, "detail": ""} for e in ETAPES}
