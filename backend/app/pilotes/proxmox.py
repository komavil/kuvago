# SPDX-License-Identifier: AGPL-3.0-or-later
"""Pilote hyperviseur Proxmox VE : état, entrée et sortie de maintenance d'un nœud, par l'API REST /api2/json
(connecteur Proxmox copié de kartovia : jeton d'API ou ticket, lecture bornée, empreinte TLS épinglée).

Nœud d'un cluster (schéma officiel de l'API, docs/etude-technique.md § 5.2) :
- `PUT /nodes/{node}/maintenance` `maintenance-mode=enable|disable` (pve-manager 9.2.33 et plus, droit `Sys.Modify`
  sur `/`) : maintenance HA du nœud, les ressources HA partent sur les autres nœuds. Version plus ancienne (404 /
  501) : refus net « non pris en charge », la commande `ha-manager crm-command node-maintenance` demande un shell
  sur le nœud, que kuvago n'ouvre pas.
- `POST /nodes/{node}/migrateall` `target=<nœud>` (droit `VM.Migrate`) : les invités hors HA sont migrés à chaud vers
  le premier autre nœud en ligne (ordre alphabétique) ou vers le nœud de l'option de cible `cible_migration`. Un
  invité qui ne migre pas (disque local, matériel passé en direct) reste en marche : l'entrée en maintenance n'aboutit
  pas, l'étape échoue au bout du délai `maintenance` et le plan s'arrête, rien n'est forcé.
- État : `GET /nodes/{node}/status` (nœud en ligne), `GET /cluster/resources?type=vm` (invités en marche sur le
  nœud), `GET /cluster/ha/status/current` (entrée `lrm` du nœud : `status`, `maintenance-requested`,
  `maintenance-request-queued`).
Maintenance **relue** = l'entrée `lrm` du nœud dit « maintenance » ET aucun invité n'est en marche sur le nœud (la
documentation de ha-manager, « Node Maintenance » : l'état du LRM passe à « maintenance mode » dès que le LRM a pris
la demande, avant la fin des déplacements ; il faut donc aussi contrôler qu'il ne reste rien sur le nœud). Un nœud
sans invité n'est **jamais** tenu pour « en maintenance » sans que la maintenance ait été demandée et relue ; sans
entrée `lrm` (pile HA au repos), l'état rend `maintenance_illisible` et l'exécution l'écrit dans l'étape.
À la sortie, les ressources HA reviennent selon les règles HA du cluster ; les invités hors HA migrés ne reviennent
pas d'eux-mêmes (documenté dans le manuel).

Nœud autonome (hors cluster) — sources lues le 2026-12-28 :
- la maintenance de nœud appartient à la pile HA, qui demande un cluster d'au moins trois nœuds (pve-docs,
  chapitre « High Availability », « Requirements » et « Node Maintenance ») ; sur un nœud seul, la demande répond
  500 « No such cluster node » (banc du 2026-12-28) : elle n'est donc pas envoyée ;
- ce que Proxmox VE prévoit pour un nœud seul est l'arrêt de ses invités : `POST /nodes/{node}/stopall` (« Stop all
  VMs and Containers », aussi `pvenode stopall`, lancé par le service pve-guests à l'arrêt de l'hôte), dans l'ordre
  inverse de l'ordre de démarrage (pve-docs, chapitre « QEMU/KVM Virtual Machines », « Automatic Start and Shutdown
  of Virtual Machines »), puis `POST /nodes/{node}/startall` au retour ;
- détection : `GET /cluster/status` ne rend aucune entrée de type `cluster` sur un nœud seul (schéma de l'API :
  « A standalone node reports its own identifier on its node entry ») ; non relu sur un nœud réel.
Arrêt propre seulement : `stopall` est toujours appelé avec `force-stop=0` (sa valeur par défaut, 1, force l'arrêt
au bout du délai), `timeout=ARRET_INVITE_S` et la liste `vms` des invités relevés ; un invité qui ne s'arrête pas
reste en marche et l'étape échoue. Droit : `VM.PowerMgmt` sur `/` ou sur chaque `/vms/<id>`. Le redémarrage
(`startall`, `force=1`, `vms`) ne vise que les invités arrêtés par kuvago et encore à l'arrêt. L'arrêt n'est lancé
que si le plan validé le dit (réglage `arreter_invites_autonome`, executeur.py)."""
from __future__ import annotations

from urllib.parse import quote

from ..connecteurs import echeance_collecte
from ..connecteurs._commun import erreur, nettoyer
from ..connecteurs.proxmox import _NOEUD, ProxmoxVE

T = "proxmox"
DUREE = 300.0
ARRET_INVITE_S = 600                   # délai d'arrêt propre laissé à chaque invité (stopall : 0 à 7200 s)
INVITES_MAX = 2000
DROITS_MAINTENANCE = "Sys.Modify sur / et VM.Migrate"
DROITS_INVITES = "VM.PowerMgmt sur / ou sur chaque invité"


class PiloteProxmox(ProxmoxVE):
    def __init__(self, cible: dict, secret: dict | None, noeud: str):
        super().__init__(cible, secret)
        if not _NOEUD.match(noeud or ""):
            raise erreur(T, "cible_invalide", "nom de nœud Proxmox invalide")
        self.noeud = noeud

    def _ecrire(self, s, methode: str, chemin: str, data: dict, quoi: str, droits: str = DROITS_MAINTENANCE,
                version: str = "pve-manager 9.2.33 ou plus exigé"):
        entetes = {} if s.par_jeton else {"CSRFPreventionToken": s.csrf}
        r = s.requete(methode, "/api2/json" + chemin, data=data, entetes=entetes)
        if r.code == 401:
            raise erreur(T, "auth_refusee", f"{quoi} : authentification refusée")
        if r.code == 403:
            m = r.message()
            raise erreur(T, "auth_refusee", f"{quoi} : droits insuffisants ({droits})" + (f" — {m}" if m else ""))
        if r.code in (404, 501):
            raise erreur(T, "non_pris_en_charge", f"{quoi} : route absente de cette version de Proxmox VE ({version})")
        if r.code != 200:
            # le texte de Proxmox VE (champs message / errors, ligne d'état) suit le code : « No such cluster node »…
            raise erreur(T, "reponse_invalide", f"{quoi} : {r.refus()}")
        return self._donnees(r, quoi)

    @staticmethod
    def _lrm_en_maintenance(entree: dict) -> bool:
        mode = str(entree.get("mode") or "").lower()
        statut = str(entree.get("status") or "").lower()
        return mode == "maintenance" or "maintenance mode" in statut or statut.startswith("maintenance")

    def _lire(self, s) -> dict:
        n = quote(self.noeud)
        st = self._get(s, f"/nodes/{n}/status", f"état du nœud {self.noeud}", facultatif=True)
        ress = self._get(s, "/cluster/resources?type=vm", "invités du cluster", attendu=list, maxi=100_000)
        grappe = self._get(s, "/cluster/status", "état du cluster", facultatif=True, attendu=list)
        ha = self._get(s, "/cluster/ha/status/current", "état HA", facultatif=True, attendu=list) or []
        invites = []
        for r in ress:
            if not isinstance(r, dict) or r.get("node") != self.noeud or r.get("type") not in ("qemu", "lxc") \
                    or r.get("status") != "running":
                continue
            vmid = r.get("vmid")
            if isinstance(vmid, bool) or not isinstance(vmid, int) or not 1 <= vmid <= 999_999_999:
                raise erreur(T, "reponse_invalide", "invités du cluster : identifiant d'invité invalide")
            invites.append({"type": r["type"], "vmid": vmid, "nom": nettoyer(r.get("name") or "")[:64]})
        invites.sort(key=lambda i: i["vmid"])
        if len(invites) > INVITES_MAX:
            raise erreur(T, "reponse_invalide", f"plus de {INVITES_MAX} invités en marche sur le nœud")
        lrm = [h for h in ha if isinstance(h, dict) and h.get("type") == "lrm" and h.get("node") == self.noeud]
        noeuds = self._get(s, "/nodes", "nœuds", facultatif=True, attendu=list) or []
        autres = sorted(str(x.get("node")) for x in noeuds if isinstance(x, dict) and x.get("status") == "online"
                        and x.get("node") != self.noeud and _NOEUD.match(str(x.get("node") or "")))
        # nœud autonome : /cluster/status lisible et sans entrée « cluster » (illisible = inconnu = traité en cluster)
        autonome = grappe is not None and not any(isinstance(x, dict) and x.get("type") == "cluster" for x in grappe)
        return {"en_ligne": st is not None, "invites": invites, "lrm": lrm[0] if lrm else None,
                "version": str((st or {}).get("pveversion") or ""), "autres": autres, "autonome": autonome}

    def etat(self) -> dict:
        """`maintenance` : maintenance HA relue ET nœud vide (jamais déduite de l'absence d'invité) ; `autonome` :
        nœud hors cluster, sans mode maintenance ; `invites` : VM et conteneurs en marche sur le nœud
        [{type, vmid, nom}] ; `maintenance_illisible` : nœud d'un cluster sans entrée `lrm` (rien à relire)."""
        with echeance_collecte(DUREE):
            s = self._ouvrir()
            try:
                e = self._lire(s)
            finally:
                self._fermer(s)
        lrm, n = e["lrm"], len(e["invites"])
        if e["autonome"]:
            ha = "nœud autonome (hors cluster), pas de mode maintenance"
        elif lrm is None:
            ha = "HA : aucune entrée lrm"
        else:
            ha = f"HA : {nettoyer(lrm.get('status') or '')[:80]}"
            if lrm.get("maintenance-request-queued") in (True, 1):
                ha += " (demande de maintenance en file)"
        return {"maintenance": e["en_ligne"] and not e["autonome"] and n == 0 and lrm is not None
                and self._lrm_en_maintenance(lrm),
                "maintenance_illisible": not e["autonome"] and lrm is None,
                "autonome": e["autonome"], "invites": e["invites"], "connecte": e["en_ligne"],
                "produit": "proxmox", "version": e["version"], "detail": f"{n} invité(s) en marche, {ha}"}

    def entrer(self) -> None:
        with echeance_collecte(DUREE):
            s = self._ouvrir()
            try:
                n = quote(self.noeud)
                e = self._lire(s)
                if e["autonome"]:
                    raise erreur(T, "noeud_autonome", f"nœud {self.noeud} autonome (hors cluster) : Proxmox VE n'a "
                                                      "pas de mode maintenance pour un nœud seul, rien n'a été demandé")
                self._ecrire(s, "PUT", f"/nodes/{n}/maintenance", {"maintenance-mode": "enable"},
                             "maintenance HA du nœud")
                if e["invites"]:
                    cible = str(self.options.get("cible_migration") or "") or (e["autres"][0] if e["autres"] else "")
                    if not cible or not _NOEUD.match(cible) or cible == self.noeud:
                        raise erreur(T, "migration_impossible", "aucun autre nœud en ligne pour migrer les invités")
                    self._ecrire(s, "POST", f"/nodes/{n}/migrateall", {"target": cible},
                                 "migration des invités hors HA", version="route migrateall")
            finally:
                self._fermer(s)

    def sortir(self) -> None:
        with echeance_collecte(DUREE):
            s = self._ouvrir()
            try:
                self._ecrire(s, "PUT", f"/nodes/{quote(self.noeud)}/maintenance", {"maintenance-mode": "disable"},
                             "sortie de maintenance HA")
            finally:
                self._fermer(s)

    # ------------------------------------------------------------------ nœud autonome : arrêt propre, redémarrage
    @staticmethod
    def _ids(invites: list) -> list[int]:
        ids = []
        for i in invites or []:
            v = i.get("vmid") if isinstance(i, dict) else None
            if isinstance(v, bool) or not isinstance(v, int) or not 1 <= v <= 999_999_999:
                raise erreur(T, "cible_invalide", "identifiant d'invité invalide")
            ids.append(v)
        return sorted(set(ids))

    def arreter_invites(self, invites: list) -> list[dict]:
        """Arrêt **propre** des invités donnés, encore en marche sur ce nœud autonome : `stopall` avec `force-stop=0`
        (jamais d'arrêt forcé) ; rend les invités dont l'arrêt a été demandé. Refusé sur un nœud de cluster."""
        ids = set(self._ids(invites))
        with echeance_collecte(DUREE):
            s = self._ouvrir()
            try:
                e = self._lire(s)
                if not e["autonome"]:
                    raise erreur(T, "noeud_autonome", f"nœud {self.noeud} membre d'un cluster : arrêt des invités "
                                                      "refusé (maintenance HA et migration seulement)")
                vises = [i for i in e["invites"] if i["vmid"] in ids]
                if vises:
                    self._ecrire(s, "POST", f"/nodes/{quote(self.noeud)}/stopall",
                                 {"vms": ",".join(str(i["vmid"]) for i in vises), "force-stop": "0",
                                  "timeout": str(ARRET_INVITE_S)},
                                 "arrêt propre des invités", droits=DROITS_INVITES, version="route stopall")
                return vises
            finally:
                self._fermer(s)

    def demarrer_invites(self, invites: list) -> list[int]:
        """Redémarre ceux des invités donnés qui ne sont pas en marche (`startall`, `force=1`, liste `vms`) ; rend
        les identifiants demandés."""
        ids = self._ids(invites)
        with echeance_collecte(DUREE):
            s = self._ouvrir()
            try:
                e = self._lire(s)
                en_marche = {i["vmid"] for i in e["invites"]}
                a_lancer = [v for v in ids if v not in en_marche]
                if a_lancer:
                    self._ecrire(s, "POST", f"/nodes/{quote(self.noeud)}/startall",
                                 {"vms": ",".join(str(v) for v in a_lancer), "force": "1"},
                                 "redémarrage des invités", droits=DROITS_INVITES, version="route startall")
                return a_lancer
            finally:
                self._fermer(s)
