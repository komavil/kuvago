# SPDX-License-Identifier: AGPL-3.0-or-later
"""Données de démonstration de kuvago : un petit parc entièrement inventé (noms génériques, adresses des plages
réservées à la documentation RFC 5737, empreintes fictives), écrit directement dans la base d'un dossier de données
jetable, et des plans joués contre des **pilotes simulés** (aucun BMC ni hyperviseur réel n'est contacté). Sert aux
captures de la documentation et à l'essai de l'interface — jamais une donnée réelle.

    .venv/bin/python tools/demo/demo.py <dossier de données jetable>

puis lancer le service sur ce dossier (voir tools/demo/captures.py). Le dossier doit être vide ou absent.

Parc : cluster vSphere de 4 hôtes Dell PowerEdge R650 (iDRAC 9), cluster Proxmox VE de 3 nœuds HPE ProLiant DL380
Gen11 (iLO 6), cluster Hyper-V de 2 nœuds Lenovo ThinkSystem SR650 V3 (XCC2), 1 serveur de sauvegarde sans
hyperviseur. Dépôt : 5 paquets (empreintes calculées, signatures « embarquées » faute de vraies clés de constructeur),
2 matrices de compatibilité. Plans : un plan fini, un plan en pause après la vague pilote, un plan proposé à valider,
un plan arrêté sur échec avec sa proposition de retour arrière."""
from __future__ import annotations

import hashlib
import json
import os
import sys
import time
from pathlib import Path

RACINE = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(RACINE / "backend"))

from app import surveillance  # noqa: E402
from app.db import Base, j, maintenant  # noqa: E402
from app.executeur import Contexte, Execution, Horloge  # noqa: E402
from app.paquets import Depot  # noqa: E402
from app.plans import Plans  # noqa: E402
from app.vagues import cle_stable  # noqa: E402

FI = "/redfish/v1/UpdateService/FirmwareInventory"


def empreinte(nom: str) -> str:
    return hashlib.sha256(f"demo-{nom}".encode()).hexdigest()


class Simule:
    """BMC simulé : applique les paquets à son inventaire en mémoire ; `echec` : famille qui échoue."""

    def __init__(self, comps, echec=None):
        self.comps = {c["ref"]: dict(c) for c in comps}
        self.echec = echec
        self.n = 0
        self.empreinte = None

    def inventaire(self):
        return {"composants": list(self.comps.values())}

    def envoyer(self, a, fichier):
        self.n += 1
        if self.echec == a["famille"]:
            return {"tache": f"/redfish/v1/TaskService/Tasks/JID_{self.n}-echec", "mode": "multipart"}
        for ref in a["cibles"]:
            c = next((x for x in self.comps.values() if cle_stable(x["ref"]) == cle_stable(ref)), None)
            if c:
                self.comps.pop(c["ref"])
                tete = c["ref"].rsplit("-", 1)[0] if "/Installed-" in c["ref"] else c["ref"]
                nref = f"{tete}-{a['version']}" if "/Installed-" in c["ref"] else c["ref"]
                self.comps[nref] = dict(c, ref=nref, version=a["version"])
        return {"tache": f"/redfish/v1/TaskService/Tasks/JID_{self.n}", "mode": "multipart"}

    def suivre(self, t):
        if t.endswith("-echec"):
            return {"etat": "echec", "message": "SUP0518: Unable to apply the update package: the package is not "
                                                "compatible with the server"}
        return {"etat": "fini", "pourcentage": 100, "message": ""}

    def redemarrer(self):
        pass

    def empreinte_presentee(self):
        return self.empreinte                     # certificat inchangé après la mise à jour


class HyperviseurSimule:
    def __init__(self):
        self.m = False

    def etat(self):
        return {"maintenance": self.m, "connecte": True}

    def entrer(self):
        self.m = True

    def sortir(self):
        self.m = False


def main(dossier: Path) -> None:
    if dossier.exists() and any(dossier.iterdir()):
        sys.exit(f"{dossier} n'est pas vide")
    dossier.mkdir(parents=True, exist_ok=True)
    os.chmod(dossier, 0o700)
    b = Base(dossier / "kuvago.sqlite")
    r = dict(surveillance.REGLAGES_DEFAUT, accepter_signature_embarquee=True)
    depot = Depot(b, dossier / "paquets", lambda: r)
    plans = Plans(b, depot, lambda: r)
    t = maintenant()

    def cible(nom, type_, hote, port, role, options=None):
        return b.ecrire("INSERT INTO cibles (nom, type, role, hote, port, verification, empreinte, options, actif, "
                        "cree, modifie, derniere_lecture, etat) VALUES (?,?,?,?,?,?,?,?,1,?,?,?, 'ok')",
                        (nom, type_, role, hote, port, "epingle", empreinte(nom), j(options or {}), t, t, t))

    vc = cible("vcenter-paris", "vsphere", "vcenter.exemple.test", 443, "hyperviseur")
    pve = cible("pve-lyon", "proxmox", "198.51.100.20", 8006, "hyperviseur")
    hv = cible("hyperv-nantes", "winrm_hyperv", "hv-cluster.exemple.test", 5986, "hyperviseur",
               {"winrm_auth": "negotiate"})

    modeles = {
        "dell": ("PowerEdge R650", "iDRAC9 7.00.00.00", [("bmc", "Integrated Dell Remote Access Controller",
                                                         "7.00.00.00", "25227"),
                                                        ("bios", "BIOS", "1.10.2", "159"),
                                                        ("stockage", "PERC H755 Front", "52.26.0-5179", "109229"),
                                                        ("nic", "Broadcom Adv. Dual 25Gb Ethernet", "22.31.6", "108255")]),
        "hpe": ("ProLiant DL380 Gen11", "iLO 6 1.59", [("bmc", "iLO 6", "1.59", "ilo"),
                                                       ("bios", "System ROM", "U54 v2.16", "rom"),
                                                       ("stockage", "HPE MR416i-o Gen11", "52.24.3-4948", "mr416"),
                                                       ("nic", "Intel E810-XXVDA2 Ethernet 25Gb", "4.40", "e810")]),
        "lenovo": ("ThinkSystem SR650 V3", "XCC2 2.40", [("bmc", "XCC Primary Firmware", "2.40", "xcc"),
                                                         ("bios", "UEFI", "ESE120K", "uefi"),
                                                         ("nic", "ThinkSystem Broadcom 57414 10/25GbE", "229.1.123.0",
                                                          "57414")]),
    }

    def serveur(nom, ip, constructeur, hv_id=None, groupe="", produit="", version=""):
        modele, bmc_modele, comps = modeles[constructeur]
        bmc = cible(f"{nom}-bmc", "redfish", ip, 443, "bmc", {"auth": "session"})
        sid = b.ecrire("INSERT INTO serveurs (nom, bmc_id, systeme, hyperviseur_id, noeud, groupe, constructeur, "
                       "modele, serie, bmc_modele, hyperviseur_produit, hyperviseur_version, maj, cree, "
                       "dernier_inventaire, etat) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?, 'ok')",
                       (nom, bmc, "/redfish/v1/Systems/System.Embedded.1", hv_id, nom if hv_id else "", groupe,
                        constructeur, modele, "DEMO" + hashlib.sha1(nom.encode()).hexdigest()[:7].upper(),
                        bmc_modele, produit, version, j({"multipart": "/redfish/v1/UpdateService/MultipartUpload",
                                                         "apply_time": ["Immediate", "OnReset"]}), t, t))
        for fam, n, v, sw in comps:
            ref = f"{FI}/Installed-{sw}-{v}" if constructeur == "dell" else f"{FI}/{sw}"
            prec = ("1.9.0", f"{FI}/Previous-159-1.9.0") if constructeur == "dell" and fam == "bios" else (None, None)
            b.ecrire("INSERT INTO composants (serveur_id, ref, nom, famille, version, software_id, modifiable, "
                     "precedente, precedente_ref, vu) VALUES (?,?,?,?,?,?,1,?,?,?)",
                     (sid, ref, n, fam, v, sw, prec[0], prec[1], t))
        return sid

    esx = [serveur(f"esx{i:02d}-paris", f"192.0.2.{10 + i}", "dell", vc, "cluster-paris", "esxi", "8.0.3")
           for i in range(1, 5)]
    pvx = [serveur(f"pve{i:02d}-lyon", f"198.51.100.{30 + i}", "hpe", pve, "pve-lyon", "proxmox", "9.1.4")
           for i in range(1, 4)]
    hvx = [serveur(f"hv{i:02d}-nantes", f"203.0.113.{40 + i}", "lenovo", hv, "hv-nantes", "hyperv", "10.0.26100")
           for i in range(1, 3)]
    sauv = serveur("sauvegarde01", "192.0.2.90", "dell")

    def paquet(constructeur, famille, version, fichier, **k):
        contenu = f"paquet de démonstration {constructeur} {famille} {version}".encode() * 2000
        sha = hashlib.sha256(contenu).hexdigest()
        tmp = depot.fichier_temporaire()
        tmp.write_bytes(contenu)
        return depot.ajouter(tmp, sha, len(contenu), {"constructeur": constructeur, "famille": famille,
                                                       "version": version, "fichier": fichier,
                                                       "sha256_attendu": sha, **k}, None, "admin")["id"]

    p_bios = paquet("dell", "bios", "1.14.1", "BIOS_R650_1.14.1.EXE", modeles=["PowerEdge R650"],
                    notes="Correctifs de sécurité du microcode")
    p_idrac = paquet("dell", "bmc", "7.10.70.00", "iDRAC-with-Lifecycle-Controller_7.10.70.00.EXE")
    p_perc = paquet("dell", "stockage", "52.30.0-6115", "PERC_H755_52.30.0-6115.EXE", software_ids=["109229"])
    p_rom = paquet("hpe", "bios", "U54 v2.30", "U54_2.30_09_15_2026.fwpkg")
    p_xcc = paquet("lenovo", "bmc", "2.70", "lnvgy_fw_xcc_esx326v-2.70_anyos_comp.uxz")

    for nom, entrees in (
            ("Dell PowerEdge / VMware ESXi 8", [
                {"constructeur": "dell", "modeles": ["PowerEdge R650"], "famille": "bios", "versions": [],
                 "version_min": "1.10.0", "version_max": "1.14.9", "hyperviseur": "esxi",
                 "hyperviseur_versions": ["8.0"], "verdict": "supporte",
                 "reference": "Guide de compatibilité VMware — serveurs, entrée PowerEdge R650", "note": ""},
                {"constructeur": "dell", "modeles": [], "famille": "stockage", "versions": ["52.30.0-6115"],
                 "version_min": None, "version_max": None, "hyperviseur": "esxi", "hyperviseur_versions": ["8.0"],
                 "verdict": "supporte", "reference": "Guide de compatibilité VMware — E/S, PERC H755", "note": ""}]),
            ("HPE ProLiant Gen11 / Proxmox VE 9", [
                {"constructeur": "hpe", "modeles": [], "famille": "bios", "versions": [], "version_min": "U54 v2.00",
                 "version_max": None, "hyperviseur": "proxmox", "hyperviseur_versions": ["9"],
                 "verdict": "supporte", "reference": "Matrice du constructeur, Debian 13", "note": ""}])):
        b.ecrire("INSERT INTO matrices (nom, source, version, sha256, entrees, importee_par, cree) VALUES "
                 "(?,?,?,?,?,?,?)", (nom, "matrice d'exemple", "2026-12", hashlib.sha256(nom.encode()).hexdigest(),
                                     json.dumps(entrees, ensure_ascii=False), "admin", t))

    bmcs: dict[int, Simule] = {}

    def jouer(pid, echecs=None):
        for s in b.lire("SELECT serveur_id FROM plan_serveurs WHERE plan_id=?", (pid,)):
            sid = s["serveur_id"]
            if sid not in bmcs:
                bmcs[sid] = Simule(b.lire("SELECT * FROM composants WHERE serveur_id=?", (sid,)))
            bmcs[sid].echec = (echecs or {}).get(sid)
        hvs: dict[int, HyperviseurSimule] = {}
        horloge = {"t": time.time()}
        def fabrique_bmc(srv, c):
            bmcs[srv["id"]].empreinte = c["empreinte"]
            return bmcs[srv["id"]]
        ctx = Contexte(base=b, depot=depot, fabrique_bmc=fabrique_bmc,
                       fabrique_hyperviseur=lambda srv, c: hvs.setdefault(srv["id"], HyperviseurSimule()),
                       horloge=Horloge(lambda: horloge["t"], lambda s: horloge.__setitem__("t", horloge["t"] + s)),
                       pas=15.0)
        return Execution(ctx, pid).derouler()

    def cycle(d, demandeur="o.martin", valideur="c.durand"):
        pl = plans.proposer(d, demandeur)
        bloq = [c for c in pl["apercu"]["controles"] if c["niveau"] == "bloquant"]
        if bloq:
            sys.exit(f"{d['nom']} : {bloq}")
        plans.valider(pl["id"], valideur, pl["sceau"], d["nom"])
        plans.lancer(pl["id"], valideur)
        return pl["id"]

    def relire(sid):
        """Inventaire relu après un plan (les composants prennent les versions du BMC simulé)."""
        if sid not in bmcs:
            return
        b.ecrire("DELETE FROM composants WHERE serveur_id=?", (sid,))
        for c in bmcs[sid].comps.values():
            prec = ("1.10.2", f"{FI}/Previous-159-1.10.2") if c["famille"] == "bios" and "/Installed-" in c["ref"] \
                else (c.get("precedente"), c.get("precedente_ref"))
            b.ecrire("INSERT INTO composants (serveur_id, ref, nom, famille, version, software_id, modifiable, "
                     "precedente, precedente_ref, vu) VALUES (?,?,?,?,?,?,1,?,?,?)",
                     (sid, c["ref"], c["nom"], c["famille"], c["version"], c["software_id"], prec[0], prec[1],
                      maintenant()))
        b.ecrire("UPDATE serveurs SET dernier_inventaire=? WHERE id=?", (maintenant(), sid))

    # 1. plan fini : iDRAC + PERC sur le cluster de Paris
    p1 = cycle({"nom": "iDRAC 7.10 et PERC — cluster Paris", "serveurs": esx, "paquets": [p_idrac, p_perc],
                "reglages": {"confirmation": "jamais", "pause_min": 5, "taille_vague": 2,
                             "accepter_compat_inconnue": True}})
    jouer(p1)
    # l'horloge simulée a avancé de toute la durée du plan : ses heures sont reculées d'autant, aucune n'est dans le futur
    ecart = b.lire("SELECT modifie FROM plans WHERE id=?", (p1,))[0]["modifie"] - maintenant() + 3600
    b.ecrire("UPDATE plans SET cree=cree-?, valide_le=valide_le-?, debut=debut-?, fin=fin-?, modifie=modifie-? WHERE id=?", (ecart,) * 5 + (p1,))
    b.ecrire("UPDATE plan_serveurs SET debut=debut-?, fin=fin-? WHERE plan_id=?", (ecart, ecart, p1))
    b.ecrire("UPDATE journal SET t=t-? WHERE plan_id=?", (ecart, p1))
    for sid in esx:
        relire(sid)
    # 2. plan arrêté sur échec : ROM HPE sur Lyon (pve02 refuse le paquet), puis proposition de retour arrière
    p2 = cycle({"nom": "ROM U54 v2.30 — Proxmox Lyon", "serveurs": pvx, "paquets": [p_rom],
                "reglages": {"confirmation": "jamais", "pause_min": 0, "taille_pilote": 1}})
    jouer(p2, {pvx[1]: "bios"})
    for sid in pvx:
        relire(sid)
    plans.proposer_retour(p2, "o.martin")
    # 3. plan en pause après la vague pilote : BIOS R650 1.14.1
    p3 = cycle({"nom": "BIOS 1.14.1 — cluster Paris", "serveurs": esx, "paquets": [p_bios],
                "reglages": {"confirmation": "apres_pilote", "taille_vague": 2}})
    jouer(p3)
    # 4. plan proposé, à valider : XCC 2.70 sur Nantes, compatibilité inconnue acceptée explicitement
    plans.proposer({"nom": "XCC 2.70 — Hyper-V Nantes", "serveurs": hvx, "paquets": [p_xcc],
                    "reglages": {"accepter_compat_inconnue": True}}, "o.martin")
    b.ecrire("UPDATE serveurs SET notes=? WHERE id=?", ("serveur de sauvegarde, vidé à la main avant une mise à jour",
                                                        sauv))
    print(f"données de démonstration écrites dans {dossier}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(Path(sys.argv[1]).resolve())
