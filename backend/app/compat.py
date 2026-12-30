# SPDX-License-Identifier: AGPL-3.0-or-later
"""Contrôle de compatibilité micrologiciel ↔ hyperviseur.

Les listes de compatibilité des éditeurs (Broadcom Compatibility Guide pour VMware ESXi / vSAN, Windows Server
Catalog pour Hyper-V, notes de version et noyau pour Proxmox VE) n'ont pas d'API ouverte à une appli hors ligne et
leur contenu n'est pas à recopier (docs/etude-technique.md). kuvago lit donc des **matrices importées par
l'administrateur** (fichier JSON « kuvago-matrice » qu'il remplit depuis ces sources, chaque entrée citant sa
référence), et rend pour chaque couple (serveur, paquet) un verdict :

- `incompatible` : une entrée « non_supporte » correspond → le plan est bloqué ;
- `compatible` : au moins une entrée « supporte » correspond, aucune « non_supporte » ;
- `inconnu` : aucune entrée → selon le réglage `compat_inconnue` : bloqué (« bloquer ») ou permis seulement si
  l'auteur du plan l'accepte explicitement (« avertir », défaut) — l'acceptation fait partie de l'aperçu scellé ;
- `sans_objet` : serveur sans hyperviseur déclaré.

Format (version 1) :
    {"format": "kuvago-matrice", "version": 1, "nom": "…", "source": "…", "edition": "…",
     "entrees": [{"constructeur": "dell", "modeles": ["PowerEdge R650"], "famille": "bios",
                  "versions": ["1.12.1"] | "version_min": "1.10.0", "version_max": "1.12.9",
                  "hyperviseur": "esxi" | "proxmox" | "hyperv", "hyperviseur_versions": ["8.0.3", "8.0"],
                  "verdict": "supporte" | "non_supporte", "reference": "https://…", "note": "…"}]}
Une version d'hyperviseur « 8.0 » couvre « 8.0.3 » (préfixe par morceaux)."""
from __future__ import annotations

import hashlib
import json

from .paquets import CONSTRUCTEURS, FAMILLES, comparer

HYPERVISEURS = ("esxi", "proxmox", "hyperv")
VERDICTS = ("supporte", "non_supporte")
LIMITE_FICHIER = 8 * 1024 * 1024
LIMITE_ENTREES = 20000


class ErreurMatrice(Exception):
    def __init__(self, cle: str, detail: str = ""):
        super().__init__(detail or cle)
        self.cle, self.detail = cle, detail


def _texte(v, quoi: str, maxi: int = 200, vide: bool = False) -> str:
    if v is None and vide:
        return ""
    if not isinstance(v, str) or (not v.strip() and not vide) or len(v) > maxi or any(ord(c) < 32 for c in v):
        raise ErreurMatrice("matrice.invalide", f"{quoi} : texte de {maxi} caractères imprimables au plus")
    return v.strip()


def _textes(v, quoi: str, maxi: int = 100) -> list[str]:
    if v is None:
        return []
    if not isinstance(v, list) or len(v) > maxi:
        raise ErreurMatrice("matrice.invalide", f"{quoi} : liste de {maxi} éléments au plus")
    return [_texte(x, quoi, 120) for x in v]


def lire_matrice(brut: bytes) -> dict:
    """Fichier importé → matrice contrôlée {nom, source, edition, entrees, sha256} ; ErreurMatrice lisible sinon."""
    if len(brut) > LIMITE_FICHIER:
        raise ErreurMatrice("matrice.trop_gros", f"{LIMITE_FICHIER >> 20} Mio au plus")
    try:
        d = json.loads(brut.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise ErreurMatrice("matrice.invalide", "JSON UTF-8 attendu") from None
    if not isinstance(d, dict) or d.get("format") != "kuvago-matrice" or d.get("version") != 1:
        raise ErreurMatrice("matrice.invalide", "format « kuvago-matrice », version 1 attendus")
    entrees = d.get("entrees")
    if not isinstance(entrees, list) or not entrees or len(entrees) > LIMITE_ENTREES:
        raise ErreurMatrice("matrice.invalide", f"entrees : 1 à {LIMITE_ENTREES} éléments")
    sortie = []
    for i, e in enumerate(entrees):
        q = f"entrée {i + 1}"
        if not isinstance(e, dict):
            raise ErreurMatrice("matrice.invalide", f"{q} : objet attendu")
        inconnues = set(e) - {"constructeur", "modeles", "famille", "versions", "version_min", "version_max",
                              "hyperviseur", "hyperviseur_versions", "verdict", "reference", "note"}
        if inconnues:
            raise ErreurMatrice("matrice.invalide", f"{q} : champ inconnu {sorted(inconnues)[0][:40]}")
        if e.get("constructeur") not in CONSTRUCTEURS:
            raise ErreurMatrice("matrice.invalide", f"{q} : constructeur parmi {', '.join(CONSTRUCTEURS)}")
        if e.get("famille") not in FAMILLES:
            raise ErreurMatrice("matrice.invalide", f"{q} : famille parmi {', '.join(FAMILLES)}")
        if e.get("hyperviseur") not in HYPERVISEURS:
            raise ErreurMatrice("matrice.invalide", f"{q} : hyperviseur parmi {', '.join(HYPERVISEURS)}")
        if e.get("verdict") not in VERDICTS:
            raise ErreurMatrice("matrice.invalide", f"{q} : verdict « supporte » ou « non_supporte »")
        versions = _textes(e.get("versions"), f"{q} versions")
        vmin = _texte(e["version_min"], f"{q} version_min", 64) if e.get("version_min") is not None else None
        vmax = _texte(e["version_max"], f"{q} version_max", 64) if e.get("version_max") is not None else None
        if not versions and vmin is None and vmax is None:
            raise ErreurMatrice("matrice.invalide", f"{q} : versions, ou version_min / version_max")
        hv = _textes(e.get("hyperviseur_versions"), f"{q} hyperviseur_versions")
        if not hv:
            raise ErreurMatrice("matrice.invalide", f"{q} : hyperviseur_versions requis")
        sortie.append({"constructeur": e["constructeur"], "modeles": _textes(e.get("modeles"), f"{q} modeles"),
                       "famille": e["famille"], "versions": versions, "version_min": vmin, "version_max": vmax,
                       "hyperviseur": e["hyperviseur"], "hyperviseur_versions": hv, "verdict": e["verdict"],
                       "reference": _texte(e.get("reference"), f"{q} reference", 500),
                       "note": _texte(e.get("note"), f"{q} note", 500, vide=True)})
    return {"nom": _texte(d.get("nom"), "nom", 120), "source": _texte(d.get("source"), "source", 500),
            "edition": _texte(d.get("edition"), "edition", 64, vide=True), "entrees": sortie,
            "sha256": hashlib.sha256(brut).hexdigest()}


def _morceaux(v: str) -> list[str]:
    import re
    return re.findall(r"\d+|[A-Za-z]+", (v or "").lower())


def version_couvre(motif: str, version: str) -> bool:
    """« 8.0 » couvre « 8.0.3 » et « 8.0 » ; « 8.0.3 » ne couvre pas « 8.0.2 »."""
    m, v = _morceaux(motif), _morceaux(version)
    return bool(m) and v[:len(m)] == m


def _version_dans(e: dict, version: str) -> bool:
    if e["versions"]:
        return any(comparer(x, version) == 0 for x in e["versions"])
    if e["version_min"] is not None and comparer(version, e["version_min"]) < 0:
        return False
    if e["version_max"] is not None and comparer(version, e["version_max"]) > 0:
        return False
    return True


def _modele(e: dict, modele: str) -> bool:
    return not e["modeles"] or any(m.lower() == (modele or "").lower() for m in e["modeles"])


def verdict(matrices: list[dict], serveur: dict, paquet: dict) -> dict:
    """→ {verdict, references: [{matrice, reference, note, verdict}]} pour un couple (serveur, paquet)."""
    produit = serveur.get("hyperviseur_produit") or ""
    version_hv = serveur.get("hyperviseur_version") or ""
    if not produit:
        return {"verdict": "sans_objet", "references": []}
    trouve = []
    for m in matrices:
        for e in m["entrees"]:
            if e["constructeur"] != paquet["constructeur"] or e["famille"] != paquet["famille"]:
                continue
            if e["hyperviseur"] != produit or not _modele(e, serveur.get("modele")):
                continue
            if not _version_dans(e, paquet["version"]):
                continue
            if not any(version_couvre(h, version_hv) for h in e["hyperviseur_versions"]):
                continue
            trouve.append({"matrice": m["nom"], "reference": e["reference"], "note": e["note"],
                           "verdict": e["verdict"]})
    if any(t["verdict"] == "non_supporte" for t in trouve):
        v = "incompatible"
    elif trouve:
        v = "compatible"
    else:
        v = "inconnu"
    return {"verdict": v, "references": trouve[:20]}
