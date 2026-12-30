# SPDX-License-Identifier: AGPL-3.0-or-later
"""Aides des tests de kuvago : base jetable, dépôt de paquets, cibles / serveurs / composants inscrits directement en
base, clé OpenPGP de test et pilotes simulés (aucun équipement réel n'est contacté)."""
from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
from pathlib import Path

from app import surveillance
from app.db import Base, j, maintenant
from app.paquets import Depot
from app.plans import Plans

EMPREINTE_BMC = "a" * 64
EMPREINTE_HV = "b" * 64


class Monde:
    """Base + dépôt + plans dans un dossier temporaire ; réglages modifiables par le test."""

    def __init__(self, dossier: Path, **reglages):
        self.dossier = dossier
        self.base = Base(dossier / "kuvago.sqlite")
        self.r = {**surveillance.REGLAGES_DEFAUT, "accepter_signature_embarquee": True, **reglages}
        self.depot = Depot(self.base, dossier / "paquets", lambda: self.r)
        self.lances: list[int] = []
        self.plans = Plans(self.base, self.depot, lambda: self.r, self.lances.append)

    # ---------------------------------------------------------------- cibles et serveurs
    def cible(self, nom: str, type_: str = "redfish", empreinte: str = EMPREINTE_BMC, **k) -> int:
        role = "bmc" if type_ == "redfish" else "hyperviseur"
        t = maintenant()
        return self.base.ecrire(
            "INSERT INTO cibles (nom, type, role, hote, port, verification, empreinte, options, actif, cree, modifie, "
            "etat) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (nom, type_, role, k.get("hote", f"{nom}.exemple.test"), k.get("port", 443), "epingle", empreinte,
             j(k.get("options", {})), 1, t, t, "ok"))

    def serveur(self, nom: str, composants: list[tuple] | None = None, hv: int | None = None, groupe: str = "",
                constructeur: str = "dell", modele: str = "PowerEdge R650", produit: str = "esxi",
                version_hv: str = "8.0.3", inventaire: float | None = None) -> int:
        bmc = self.cible(f"{nom}-bmc")
        sid = self.base.ecrire(
            "INSERT INTO serveurs (nom, bmc_id, systeme, hyperviseur_id, noeud, groupe, constructeur, modele, serie, "
            "hyperviseur_produit, hyperviseur_version, maj, cree, dernier_inventaire, etat) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (nom, bmc, "/redfish/v1/Systems/System.Embedded.1", hv, nom if hv else "", groupe, constructeur, modele,
             f"SN-{nom}", produit if hv else "", version_hv if hv else "", "{}", maintenant(),
             maintenant() if inventaire is None else inventaire, "ok"))
        for c in composants or [("bmc", "iDRAC", "7.00.00.00", "25227"), ("bios", "BIOS", "1.10.0", "159")]:
            self.composant(sid, *c)
        return sid

    def composant(self, sid: int, famille: str, nom: str, version: str, sw: str, precedente: str | None = None):
        ref = f"/redfish/v1/UpdateService/FirmwareInventory/Installed-{sw}-{version}"
        pref = f"/redfish/v1/UpdateService/FirmwareInventory/Previous-{sw}-{precedente}" if precedente else None
        self.base.ecrire("INSERT INTO composants (serveur_id, ref, nom, famille, version, software_id, modifiable, "
                         "precedente, precedente_ref, vu) VALUES (?,?,?,?,?,?,?,?,?,?)",
                         (sid, ref, nom, famille, version, sw, 1, precedente, pref, maintenant()))
        return ref

    def composants(self, sid: int) -> list[dict]:
        return self.base.lire("SELECT * FROM composants WHERE serveur_id=? ORDER BY ref", (sid,))

    # ---------------------------------------------------------------- dépôt
    def paquet(self, famille: str = "bios", version: str = "1.12.0", contenu: bytes | None = None,
               constructeur: str = "dell", **meta) -> dict:
        contenu = contenu if contenu is not None else f"paquet {famille} {version}".encode()
        sha = hashlib.sha256(contenu).hexdigest()
        tmp = self.depot.fichier_temporaire()
        tmp.write_bytes(contenu)
        return self.depot.ajouter(tmp, sha, len(contenu),
                                  {"constructeur": constructeur, "famille": famille, "version": version,
                                   "fichier": f"{famille}_{version}.EXE", "sha256_attendu": sha, **meta},
                                  None, "admin")

    def definition(self, serveurs: list[int], paquets: list[int], nom: str = "Plan essai", **reglages) -> dict:
        return {"nom": nom, "serveurs": serveurs, "paquets": paquets, "reglages": reglages}


# ============================================================================================== OpenPGP
class CleTest:
    """Clé OpenPGP Ed25519 jetable (GNUPGHOME temporaire) pour signer des fichiers de test."""

    def __init__(self, dossier: Path, uid: str = "Constructeur de test <signature@exemple.test>"):
        self.home = dossier
        self.home.mkdir(parents=True, exist_ok=True)
        os.chmod(self.home, 0o700)
        self.env = {"GNUPGHOME": str(self.home), "PATH": "/usr/bin:/bin", "LC_ALL": "C", "HOME": str(self.home)}
        self._gpg("--quick-gen-key", "--passphrase", "", uid, "ed25519", "sign", "never")
        sortie = self._gpg("--with-colons", "--fingerprint", "--list-keys").decode()
        self.empreinte = next(li.split(":")[9] for li in sortie.splitlines() if li.startswith("fpr:"))
        self.armure = self._gpg("--armor", "--export", self.empreinte).decode()

    def _gpg(self, *args) -> bytes:
        r = subprocess.run([shutil.which("gpg"), "--batch", "--pinentry-mode", "loopback", "--no-tty", *args],
                           capture_output=True, env=self.env, check=True, timeout=60)
        return r.stdout

    def signer(self, fichier: Path, armure: bool = False) -> bytes:
        sortie = fichier.with_suffix(fichier.suffix + (".asc" if armure else ".sig"))
        args = ["--passphrase", "", "--local-user", self.empreinte, "--output", str(sortie), "--detach-sign"]
        if armure:
            args.insert(0, "--armor")
        self._gpg(*args, str(fichier))
        return sortie.read_bytes()


# ============================================================================================== pilotes simulés
class FauxBMC:
    """BMC simulé : inventaire en mémoire, envoi → tâche qui finit au premier suivi ; le paquet met à jour la version
    du composant (Dell : élément renommé Installed-<id>-<nouvelle version>, ancienne gardée en Previous-…)."""

    def __init__(self, composants: list[dict], echec: str | None = None, empreinte: str = EMPREINTE_BMC,
                 programme: bool = False):
        self.comps = {c["ref"]: dict(c) for c in composants}
        self.echec, self.empreinte, self.programme = echec, empreinte, programme
        self.envois: list[dict] = []
        self.taches: dict[str, dict] = {}
        self.resets = 0
        self.en_attente: list[dict] = []
        self.empreinte_apres_bmc: str | None = None

    def inventaire(self) -> dict:
        return {"composants": list(self.comps.values())}

    def _appliquer(self, a: dict) -> None:
        from app.vagues import cle_stable
        for ref in a["cibles"]:
            c = next((x for x in self.comps.values() if cle_stable(x["ref"]) == cle_stable(ref)), None)
            if c is None:
                continue
            tete = c["ref"].rsplit("-", 1)[0]
            neuf = dict(c, ref=f"{tete}-{a['version']}", version=a["version"])
            self.comps.pop(c["ref"], None)
            self.comps[neuf["ref"]] = neuf

    def envoyer(self, action: dict, fichier):
        if fichier is not None:
            assert Path(fichier).is_file()
        self.envois.append(dict(action))
        tid = f"/redfish/v1/TaskService/Tasks/JID_{len(self.envois)}"
        if self.echec and self.echec == action["famille"]:
            self.taches[tid] = {"etat": "echec", "message": "Unable to apply the package"}
        elif self.programme and action["famille"] != "bmc":
            self.taches[tid] = {"etat": "programme", "message": "Scheduled"}
            self.en_attente.append(action)
        else:
            self.taches[tid] = {"etat": "fini", "message": ""}
            self._appliquer(action)
            if action["famille"] == "bmc" and self.empreinte_apres_bmc:
                self.empreinte = self.empreinte_apres_bmc
        return {"tache": tid, "mode": "multipart", "programme": False}

    def suivre(self, tache: str) -> dict:
        return self.taches[tache]

    def redemarrer(self) -> None:
        self.resets += 1
        for a in self.en_attente:
            self._appliquer(a)
        self.en_attente = []

    def empreinte_presentee(self):
        return self.empreinte


class FauxHV:
    def __init__(self, evacue: bool = True):
        self.maintenance, self.connecte, self.evacue = False, True, evacue
        self.gestes: list[str] = []

    def etat(self) -> dict:
        return {"maintenance": self.maintenance, "connecte": self.connecte, "produit": "esxi", "version": "8.0.3"}

    def entrer(self) -> None:
        self.gestes.append("entrer")
        self.maintenance = self.evacue

    def sortir(self) -> None:
        self.gestes.append("sortir")
        self.maintenance = False


class FauxHVAutonome:
    """Hôte sans mode maintenance (nœud Proxmox VE hors cluster) : `invites` en marche, arrêt propre et relance
    notés dans `gestes` ; `sourds` = invités qui n'obéissent pas à l'arrêt propre."""

    def __init__(self, invites: list[dict] | None = None, sourds: tuple = ()):
        self.invites = [dict(i) for i in invites or []]
        self.sourds, self.connecte = set(sourds), True
        self.gestes: list[tuple] = []

    def etat(self) -> dict:
        return {"maintenance": False, "maintenance_illisible": False, "autonome": True, "connecte": self.connecte,
                "invites": [dict(i) for i in self.invites], "produit": "proxmox", "version": "pve-manager/9.3.1"}

    def entrer(self) -> None:
        self.gestes.append(("entrer",))
        raise AssertionError("maintenance HA demandée à un hôte autonome")

    def sortir(self) -> None:
        self.gestes.append(("sortir",))
        raise AssertionError("sortie de maintenance HA demandée à un hôte autonome")

    def arreter_invites(self, invites: list) -> list:
        ids = [i["vmid"] for i in invites]
        self.gestes.append(("arreter", ids))
        self.arretes = [i for i in self.invites if i["vmid"] in ids and i["vmid"] not in self.sourds]
        self.invites = [i for i in self.invites if i not in self.arretes]
        return self.arretes

    def demarrer_invites(self, invites: list) -> list:
        en_marche = {i["vmid"] for i in self.invites}
        a_lancer = [dict(i) for i in invites if i["vmid"] not in en_marche]
        self.gestes.append(("demarrer", [i["vmid"] for i in a_lancer]))
        self.invites += a_lancer
        return [i["vmid"] for i in a_lancer]


class HorlogeTest:
    """Temps simulé : dormir() avance le temps sans attendre."""

    def __init__(self):
        self.t = maintenant()

    def maintenant(self) -> float:
        return self.t

    def dormir(self, s: float) -> None:
        self.t += max(s, 1.0)
