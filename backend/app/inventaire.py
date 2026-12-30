# SPDX-License-Identifier: AGPL-3.0-or-later
"""Inventaire des micrologiciels : lecture d'un serveur par son BMC (FirmwareInventory, modèle, numéro de série,
service de mise à jour) et de son hôte hyperviseur (produit, version, état), rangée dans la base ; fabriques des
pilotes réels (BMC Redfish, vSphere, Proxmox VE, Hyper-V) pour l'exécution des plans."""
from __future__ import annotations

import logging

from .connecteurs import ErreurConnecteur
from .db import Base, dj, j, maintenant

log = logging.getLogger("kuvago.inventaire")


class Inventaire:
    def __init__(self, base: Base, coffre, reglages):
        self.base, self.coffre, self.reglages = base, coffre, reglages

    # ------------------------------------------------------------------ fabriques
    def _cible(self, cid: int) -> dict:
        c = self.base.un("SELECT * FROM cibles WHERE id=?", (cid,))
        if c is None:
            raise ErreurConnecteur("connecteur.cible_absente", "cible introuvable")
        c["options"] = dj(c.get("options"), {})
        return c

    def _secret(self, c: dict) -> dict:
        return (self.coffre.dechiffrer(c["secret"], f"cibles:secret:{c['id']}") or {}) if c.get("secret") else {}

    def pilote_bmc(self, serveur: dict, cible: dict | None = None):
        from .pilotes.redfish import PiloteRedfish
        c = cible or self._cible(serveur["bmc_id"])
        if isinstance(c.get("options"), str):
            c["options"] = dj(c["options"], {})
        return PiloteRedfish(c, self._secret(c), serveur, float(self.reglages()["delai_connexion_s"]))

    def pilote_hyperviseur(self, serveur: dict, cible: dict | None = None):
        c = cible or self._cible(serveur["hyperviseur_id"])
        if isinstance(c.get("options"), str):
            c["options"] = dj(c["options"], {})
        sec = self._secret(c)
        if c["type"] == "vsphere":
            from .pilotes.vsphere import PiloteVSphere
            return PiloteVSphere(c, sec, serveur["noeud"])
        if c["type"] == "proxmox":
            from .pilotes.proxmox import PiloteProxmox
            return PiloteProxmox(c, sec, serveur["noeud"])
        if c["type"] == "winrm_hyperv":
            from .pilotes.hyperv import PiloteHyperV
            return PiloteHyperV(c, sec, serveur["noeud"])
        raise ErreurConnecteur("connecteur.type_inconnu", f"type d'hyperviseur inconnu : {c['type']}")

    # ------------------------------------------------------------------ lecture
    def lire(self, sid: int) -> dict:
        """Relit un serveur : BMC (obligatoire), hyperviseur (si déclaré). Erreur rangée dans la ligne du serveur."""
        s = self.base.un("SELECT * FROM serveurs WHERE id=?", (sid,))
        if s is None:
            raise ErreurConnecteur("connecteur.serveur_absent", "serveur introuvable")
        t = maintenant()
        try:
            inv = self.pilote_bmc(s).inventaire()
        except ErreurConnecteur as e:
            self.base.ecrire("UPDATE serveurs SET etat='erreur', erreur_cle=?, erreur=? WHERE id=?",
                             (e.cle, e.detail[:500], sid))
            self.base.ecrire("UPDATE cibles SET etat='erreur', erreur_cle=?, erreur=?, derniere_lecture=? WHERE id=?",
                             (e.cle, e.detail[:500], t, s["bmc_id"]))
            raise
        self.base.ecrire("UPDATE cibles SET etat='ok', erreur_cle=NULL, erreur=NULL, derniere_lecture=? WHERE id=?",
                         (t, s["bmc_id"]))
        produit, version = s["hyperviseur_produit"], s["hyperviseur_version"]
        etat_hv = dj(s.get("hyperviseur_etat"), {}) if s["hyperviseur_id"] and s["noeud"] else {}
        avert = None
        if s["hyperviseur_id"] and s["noeud"]:
            try:
                e = self.pilote_hyperviseur(s).etat()
                produit, version = e.get("produit") or "", e.get("version") or ""
                # hôte autonome (sans mode maintenance) et invités en marche : montrés dans l'aperçu des plans
                etat_hv = {"autonome": bool(e.get("autonome")), "invites": len(e.get("invites") or [])}
                self.base.ecrire("UPDATE cibles SET etat='ok', erreur_cle=NULL, erreur=NULL, derniere_lecture=? WHERE "
                                 "id=?", (t, s["hyperviseur_id"]))
            except ErreurConnecteur as e:
                avert = e
                self.base.ecrire("UPDATE cibles SET etat='erreur', erreur_cle=?, erreur=?, derniere_lecture=? WHERE "
                                 "id=?", (e.cle, e.detail[:500], t, s["hyperviseur_id"]))
        with self.base.transaction() as c:
            c.execute("UPDATE serveurs SET systeme=?, constructeur=?, modele=?, serie=?, bmc_modele=?, maj=?, "
                      "hyperviseur_produit=?, hyperviseur_version=?, hyperviseur_etat=?, dernier_inventaire=?, etat=?, "
                      "erreur_cle=?, erreur=? WHERE id=?",
                      (inv["systeme"] or s["systeme"], inv["constructeur"], inv["modele"], inv["serie"],
                       inv["bmc_modele"], j(inv["maj"]), produit, version, j(etat_hv), t,
                       "ok" if avert is None else "erreur", avert.cle if avert else None,
                       avert.detail[:500] if avert else None, sid))
            c.execute("DELETE FROM composants WHERE serveur_id=?", (sid,))
            for k in inv["composants"]:
                c.execute("INSERT INTO composants (serveur_id, ref, nom, famille, version, software_id, modifiable, "
                          "precedente, precedente_ref, vu) VALUES (?,?,?,?,?,?,?,?,?,?)",
                          (sid, k["ref"], k["nom"], k["famille"], k["version"], k["software_id"],
                           int(k["modifiable"]), k["precedente"], k["precedente_ref"], t))
        return {"composants": len(inv["composants"]), "avertissement": avert.detail if avert else None}

    def lire_dues(self) -> int:
        h = self.reglages()["intervalle_inventaire_h"] * 3600
        t = maintenant()
        n = 0
        occupes = {x["serveur_id"] for x in self.base.lire(
            "SELECT ps.serveur_id FROM plan_serveurs ps JOIN plans p ON p.id=ps.plan_id WHERE p.etat IN "
            "('en_cours','pause')")}
        for s in self.base.lire("SELECT id, dernier_inventaire FROM serveurs WHERE actif=1"):
            if s["id"] in occupes:
                continue                                  # jamais pendant une intervention
            if s["dernier_inventaire"] is None or t - s["dernier_inventaire"] >= h:
                try:
                    self.lire(s["id"])
                except ErreurConnecteur:
                    pass
                n += 1
        return n
