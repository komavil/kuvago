# SPDX-License-Identifier: AGPL-3.0-or-later
"""Pilote hyperviseur VMware vSphere : état, entrée et sortie du mode maintenance d'un hôte ESXi, par l'API SOAP du
vSphere Web Services SDK (connecteur vSphere copié de kartovia : session, enveloppe, fautes, PropertyCollector).

Méthodes (vSphere Web Services API, HostSystem) : `EnterMaintenanceMode_Task(timeout, evacuatePoweredOffVms)`,
`ExitMaintenanceMode_Task(timeout)` ; propriétés lues `name`, `runtime.inMaintenanceMode`,
`runtime.connectionState`, `config.product.version`, `config.product.name`, `parent` ; cluster parent :
`configurationEx` (DRS : `drsConfig.enabled`, `drsConfig.defaultVmBehavior`). Dans un cluster dont le DRS n'est pas
« fullyAutomated », l'entrée en maintenance attend que les VM en marche soient déplacées à la main : la tâche reste
en cours (délai `maintenance` de l'exécution, puis échec net) — contrôlé et signalé avant (`etat().drs`).
Sources : docs/etude-technique.md."""
from __future__ import annotations

from ..connecteurs import echeance_collecte
from ..connecteurs._commun import erreur
from ..connecteurs.vsphere import VSphere, _mo, _x

T = "vsphere"
DUREE = 300.0


class PiloteVSphere(VSphere):
    def __init__(self, cible: dict, secret: dict | None, noeud: str):
        super().__init__(cible, secret)
        self.noeud = noeud

    def _hote(self, s, sc) -> tuple[str, dict]:
        hotes = self._objets_vue(s, sc, "HostSystem", ("name", "runtime.inMaintenanceMode", "runtime.connectionState",
                                                        "config.product.version", "config.product.name", "parent",
                                                        "summary.hardware.model"), 100, 5000)
        choix = [(ref, p) for ref, p in hotes if str(p.get("name", "")).lower() == self.noeud.lower()]
        if len(choix) != 1:
            raise erreur(T, "hote_introuvable", f"hôte « {self.noeud} » introuvable (ou en double) dans vSphere")
        return choix[0]

    def etat(self) -> dict:
        with echeance_collecte(DUREE):
            s, sc = self._ouvrir()
            try:
                ref, p = self._hote(s, sc)
                drs = None
                parent = p.get("parent")
                if isinstance(parent, str) and parent.startswith("domain-c"):
                    cl = self._proprietes(s, sc, "ClusterComputeResource", ("configurationEx",), objets=[parent])
                    cfg = cl[0][1].get("configurationEx") if cl else None
                    d = cfg.get("drsConfig") if isinstance(cfg, dict) else None
                    if isinstance(d, dict):
                        drs = {"actif": str(d.get("enabled")).lower() == "true",
                               "mode": d.get("defaultVmBehavior")}
                return {"maintenance": str(p.get("runtime.inMaintenanceMode")).lower() == "true",
                        "connecte": p.get("runtime.connectionState") == "connected",
                        "produit": "esxi", "version": str(p.get("config.product.version") or ""),
                        "detail": str(p.get("runtime.connectionState") or ""), "drs": drs, "ref": ref}
            finally:
                self._fermer(s, sc)

    def _tache(self, methode: str, corps: str) -> str:
        with echeance_collecte(DUREE):
            s, sc = self._ouvrir()
            try:
                ref, _ = self._hote(s, sc)
                el = self._soap(s, f'<{methode} xmlns="urn:vim25">' + _mo("_this", "HostSystem", ref) + corps
                                + f"</{methode}>", methode)
                rv = el.find("{urn:vim25}returnval")
                return (rv.text or "").strip() if rv is not None else ""
            finally:
                self._fermer(s, sc)

    def entrer(self) -> None:
        # timeout 0 : pas de limite côté vCenter (kuvago borne l'attente) ; VM éteintes laissées en place
        self._tache("EnterMaintenanceMode_Task", "<timeout>0</timeout>"
                    "<evacuatePoweredOffVms>false</evacuatePoweredOffVms>")

    def sortir(self) -> None:
        self._tache("ExitMaintenanceMode_Task", f"<timeout>{_x('0')}</timeout>")
