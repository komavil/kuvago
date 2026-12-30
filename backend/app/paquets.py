# SPDX-License-Identifier: AGPL-3.0-or-later
"""Dépôt des paquets de micrologiciels (<données>/paquets/<sha256>).

Un paquet n'entre au dépôt que si :
1. son empreinte SHA-256, calculée pendant la réception, est **égale** à l'empreinte publiée par le constructeur et
   saisie par l'administrateur (`sha256_attendu`) ;
2. sa signature est contrôlée : signature détachée OpenPGP vérifiée par `gpgv` contre une clé du constructeur
   approuvée (`signature.py`) — état « verifiee » ; ou, quand le constructeur ne publie que des paquets à signature
   embarquée (vérifiée par le BMC au moment du flash), état « embarquee », **refusé tant que le réglage
   `accepter_signature_embarquee` n'est pas activé** par un administrateur.

Avant chaque envoi à un BMC, le fichier est relu et son empreinte recalculée (`controler`) : un fichier modifié sur
le disque n'est jamais envoyé. Les noms de fichiers reçus ne servent jamais de chemin."""
from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path

from . import signature
from .db import Base, dj, j, maintenant

CONSTRUCTEURS = ("dell", "hpe", "lenovo", "autre")
FAMILLES = ("bmc", "bios", "nic", "stockage", "disque", "cpld", "alimentation", "autre")
TAILLE_MAX = 4 * 1024 ** 3                 # un paquet (les plus gros paquets de BIOS / cartes font quelques Go)
VERSION_RE = re.compile(r"^[0-9A-Za-z][0-9A-Za-z.\-_+ ()]{0,63}$")
SHA_RE = re.compile(r"^[0-9a-f]{64}$")
NOM_RE = re.compile(r"^[^\x00-\x1f/\\]{1,200}$")


class ErreurPaquet(Exception):
    def __init__(self, cle: str, detail: str = "", code: int = 400):
        super().__init__(detail or cle)
        self.cle, self.detail, self.code = cle, detail, code


def normaliser_sha(v) -> str:
    h = str(v or "").strip().lower().replace(":", "").replace(" ", "")
    if not SHA_RE.match(h):
        raise ErreurPaquet("paquet.sha_attendu", "empreinte SHA-256 publiée par le constructeur : 64 caractères "
                                                  "hexadécimaux")
    return h


def _liste_textes(v, quoi: str, maxi: int = 50) -> list[str]:
    if v in (None, ""):
        return []
    if isinstance(v, str):
        v = [x.strip() for x in v.split(",")]
    if not isinstance(v, list) or len(v) > maxi:
        raise ErreurPaquet("paquet.invalide", f"{quoi} : liste de {maxi} éléments au plus")
    out = []
    for x in v:
        if not isinstance(x, str) or not x.strip():
            continue
        x = x.strip()
        if len(x) > 120 or any(ord(c) < 32 for c in x):
            raise ErreurPaquet("paquet.invalide", f"{quoi} : 120 caractères imprimables au plus")
        out.append(x)
    return sorted(set(out))


def valider_meta(d: dict) -> dict:
    constructeur = d.get("constructeur")
    if constructeur not in CONSTRUCTEURS:
        raise ErreurPaquet("paquet.invalide", "constructeur : " + ", ".join(CONSTRUCTEURS))
    famille = d.get("famille")
    if famille not in FAMILLES:
        raise ErreurPaquet("paquet.invalide", "composant : " + ", ".join(FAMILLES))
    version = str(d.get("version") or "").strip()
    if not VERSION_RE.match(version):
        raise ErreurPaquet("paquet.invalide", "version : 1 à 64 caractères (chiffres, lettres, . - _ + parenthèses)")
    nom = str(d.get("fichier") or "").strip()
    if not NOM_RE.match(nom):
        raise ErreurPaquet("paquet.invalide", "nom du fichier : 1 à 200 caractères, sans / ni \\")
    notes = str(d.get("notes") or "")[:2000]
    return {"constructeur": constructeur, "famille": famille, "version": version, "fichier": nom,
            "sha256_attendu": normaliser_sha(d.get("sha256_attendu")),
            "modeles": _liste_textes(d.get("modeles"), "modèles"),
            "software_ids": _liste_textes(d.get("software_ids"), "identifiants de composant (SoftwareId)"),
            "notes": "".join(c for c in notes if c.isprintable() or c == "\n")}


class Depot:
    def __init__(self, base: Base, dossier: Path, reglages):
        self.base, self.dossier, self.reglages = base, Path(dossier), reglages
        self.dossier.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.dossier, 0o700)
        except OSError:
            pass
        self.reception = self.dossier / ".reception"
        self.reception.mkdir(exist_ok=True)

    # ------------------------------------------------------------------ réception
    def fichier_temporaire(self) -> Path:
        import secrets
        return self.reception / f"{secrets.token_hex(16)}.part"

    def chemin(self, sha: str) -> Path:
        return self.dossier / normaliser_sha(sha)

    def ajouter(self, temporaire: Path, sha_calcule: str, taille: int, meta: dict, sig: bytes | None,
                auteur: str) -> dict:
        """Range un fichier reçu (déjà écrit dans `temporaire`, empreinte calculée pendant la réception)."""
        try:
            m = valider_meta(meta)
            if taille <= 0:
                raise ErreurPaquet("paquet.vide", "fichier vide")
            if taille > TAILLE_MAX:
                raise ErreurPaquet("paquet.trop_gros", f"{TAILLE_MAX >> 30} Gio au plus", 413)
            if sha_calcule != m["sha256_attendu"]:
                raise ErreurPaquet("paquet.empreinte_differente",
                                   f"SHA-256 du fichier reçu {sha_calcule} ≠ empreinte publiée {m['sha256_attendu']} : "
                                   "fichier refusé")
            existant = self.base.un("SELECT id FROM paquets WHERE sha256=?", (sha_calcule,))
            if existant:
                dest = self.chemin(sha_calcule)
                if dest.exists():
                    raise ErreurPaquet("paquet.existe", "ce fichier est déjà au dépôt", 409)
                # fichier absent (restauration d'une sauvegarde, qui ne contient pas les fichiers) : même empreinte
                # SHA-256 que celle enregistrée, donc même contenu ; il reprend sa place, la fiche ne change pas
                os.replace(temporaire, dest)
                os.chmod(dest, 0o400)
                return self.lire(existant["id"])
            if sig:
                cles = self.base.lire("SELECT empreinte, armure FROM cles WHERE constructeur=?", (m["constructeur"],))
                try:
                    v = signature.verifier(temporaire, sig, cles)
                except signature.ErreurSignature as e:
                    raise ErreurPaquet(e.cle, e.detail, 422) from None
                etat, cle_sig, detail = "verifiee", v["empreinte"], "signature détachée OpenPGP vérifiée par gpgv"
            else:
                if not self.reglages().get("accepter_signature_embarquee"):
                    raise ErreurPaquet("paquet.signature_requise",
                                       "signature détachée exigée (réglage « accepter la signature embarquée » "
                                       "désactivé)", 422)
                etat, cle_sig, detail = "embarquee", None, ("signature embarquée du constructeur, contrôlée par le BMC "
                                                            "au moment du flash ; empreinte SHA-256 vérifiée")
            dest = self.chemin(sha_calcule)
            os.replace(temporaire, dest)
            os.chmod(dest, 0o400)
        finally:
            try:
                temporaire.unlink()
            except OSError:
                pass
        pid = self.base.ecrire(
            "INSERT INTO paquets (fichier, taille, sha256, sha256_attendu, constructeur, famille, version, modeles, "
            "software_ids, signature, signature_cle, signature_detail, notes, depose_par, cree) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (m["fichier"], taille, sha_calcule, m["sha256_attendu"], m["constructeur"], m["famille"], m["version"],
             j(m["modeles"]), j(m["software_ids"]), etat, cle_sig, detail, m["notes"], auteur, maintenant()))
        return self.lire(pid)

    def nettoyer_orphelins(self) -> int:
        """Fichiers du dépôt sans fiche (restauration d'une sauvegarde plus ancienne, arrêt pendant un rangement) :
        effacés au démarrage."""
        connus = {r["sha256"] for r in self.base.lire("SELECT sha256 FROM paquets")}
        n = 0
        for f in self.dossier.iterdir():
            if f.is_file() and SHA_RE.match(f.name) and f.name not in connus:
                try:
                    os.chmod(f, 0o600)
                    f.unlink()
                    n += 1
                except OSError:
                    pass
        return n

    # ------------------------------------------------------------------ lecture
    def lire(self, pid: int) -> dict:
        p = self.base.un("SELECT * FROM paquets WHERE id=?", (pid,))
        if p is None:
            raise ErreurPaquet("paquet.introuvable", "paquet introuvable", 404)
        p["modeles"] = dj(p["modeles"], [])
        p["software_ids"] = dj(p["software_ids"], [])
        return p

    def liste(self) -> list[dict]:
        out = []
        for p in self.base.lire("SELECT id FROM paquets ORDER BY constructeur, famille, version"):
            out.append(self.lire(p["id"]))
        return out

    def controler(self, pid: int) -> dict:
        """Relit le fichier et recalcule son empreinte : jamais d'envoi d'un fichier modifié sur le disque."""
        p = self.lire(pid)
        f = self.chemin(p["sha256"])
        h = hashlib.sha256()
        n = 0
        try:
            with open(f, "rb") as fh:
                for bloc in iter(lambda: fh.read(1 << 20), b""):
                    h.update(bloc)
                    n += len(bloc)
        except OSError:
            raise ErreurPaquet("paquet.fichier_absent", f"fichier du paquet {p['fichier']} absent du dépôt", 409) \
                from None
        if h.hexdigest() != p["sha256"] or n != p["taille"]:
            raise ErreurPaquet("paquet.altere", f"le fichier du paquet {p['fichier']} a changé sur le disque : envoi "
                                                "refusé", 409)
        if p["signature"] == "verifiee" and not self.base.un("SELECT 1 FROM cles WHERE empreinte=?",
                                                              (p["signature_cle"],)):
            raise ErreurPaquet("paquet.signature_requise", f"{p['fichier']} : la clé qui l'a signé n'est plus "
                                                           "approuvée (retirée depuis le dépôt)", 409)
        if p["signature"] == "embarquee" and not self.reglages().get("accepter_signature_embarquee"):
            raise ErreurPaquet("paquet.signature_requise", f"{p['fichier']} : signature embarquée seulement, réglage "
                                                           "désactivé depuis le dépôt", 409)
        return p

    def supprimer(self, pid: int) -> dict:
        p = self.lire(pid)
        for pl in self.base.lire("SELECT definition, apercu FROM plans WHERE etat IN ('propose','valide','planifie',"
                                 "'en_cours','pause')"):
            d, ap = dj(pl["definition"], {}) or {}, dj(pl["apercu"], {}) or {}
            utilises = set(d.get("paquets") or []) | {a.get("paquet") for s_ in ap.get("serveurs") or []
                                                      for a in s_.get("actions") or []}
            if pid in utilises:
                raise ErreurPaquet("paquet.utilise", "paquet utilisé par un plan en cours ou à valider", 409)
        self.base.ecrire("DELETE FROM paquets WHERE id=?", (pid,))
        try:
            f = self.chemin(p["sha256"])
            os.chmod(f, 0o600)
            f.unlink()
        except OSError:
            pass
        return p


def cle_version(v: str) -> tuple:
    """Comparaison de versions de micrologiciels : morceaux numériques comparés comme des nombres, le reste comme du
    texte (« 2.19.1 » < « 2.20.0 », « 7.10.30.00 » > « 7.00.60.00 », « U46 v2.80 » < « U46 v3.10 »)."""
    out = []
    for m in re.findall(r"\d+|[A-Za-z]+", v or ""):
        out.append((0, int(m), "") if m.isdigit() else (1, 0, m.lower()))
    while out and out[-1] == (0, 0, ""):            # zéros de fin sans effet : « 7.00.00.00 » = « 7.0 »
        out.pop()
    return tuple(out)


def comparer(a: str, b: str) -> int:
    ka, kb = cle_version(a), cle_version(b)
    return (ka > kb) - (ka < kb)
