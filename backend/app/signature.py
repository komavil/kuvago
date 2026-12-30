# SPDX-License-Identifier: AGPL-3.0-or-later
"""Signatures OpenPGP des paquets de micrologiciels : clés publiques des constructeurs approuvées par
l'administrateur (empreinte affichée, comparée à celle publiée par le constructeur), signature détachée vérifiée par
`gpgv` (GnuPG) contre ces clés seulement.

- Une clé importée est lue par `gpg --show-keys` dans un dossier GnuPG jetable : une seule clé primaire par
  fichier, empreinte relevée ; rien n'est ajouté à un trousseau du système.
- Vérification : trousseau jetable fabriqué à partir des seules clés approuvées du constructeur du paquet
  (`gpg --dearmor`), puis `gpgv --status-fd` ; la signature n'est acceptée que si la ligne `VALIDSIG` porte
  l'empreinte de la clé primaire d'une de ces clés. `gpgv` ne consulte ni serveur de clés ni réseau.
- Délai borné, environnement réduit (pas d'agent, pas de dossier personnel), sortie bornée.

La signature embarquée dans le paquet (Dell Update Package, composant HPE signé, paquet Lenovo) est en plus
contrôlée par le BMC lui-même au moment du flash ; voir docs/etude-technique.md."""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

LIMITE_CLE = 64 * 1024
LIMITE_SIGNATURE = 64 * 1024
DELAI = 60
DEBIT_MINIMAL = 10 << 20        # paquets jusqu'à 4 Gio : gpgv relit tout le fichier, disque lent compris
EMPREINTE = re.compile(r"^[0-9A-F]{40}([0-9A-F]{24})?$")


class ErreurSignature(Exception):
    def __init__(self, cle: str, detail: str = ""):
        super().__init__(detail or cle)
        self.cle, self.detail = cle, detail


def _binaire(nom: str) -> str:
    b = shutil.which(nom, path="/usr/bin:/bin")          # jamais un gpg pris dans le PATH du service
    if not b:
        raise ErreurSignature("signature.outil_absent", f"{nom} absent de l'installation (paquet gpgv / gnupg)")
    return b


def _env(dossier: str) -> dict:
    return {"PATH": "/usr/bin:/bin", "GNUPGHOME": dossier, "LC_ALL": "C", "HOME": dossier}


def _lancer(args: list[str], dossier: str, entree: bytes | None = None, delai: float = DELAI) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(args, input=entree, capture_output=True, timeout=delai, env=_env(dossier),
                              cwd=dossier, check=False)
    except subprocess.TimeoutExpired:
        raise ErreurSignature("signature.delai", f"{Path(args[0]).name} : plus de {int(delai)} s") from None
    except OSError as e:
        # binaire présent mais non exécutable (ExecPaths du service, droits) : refus clair, jamais une erreur 500
        # (revue 0.0.1 S2-01)
        raise ErreurSignature("signature.outil_absent", f"{Path(args[0]).name} non exécutable : "
                                                        f"{e.strerror or type(e).__name__}") from None


def normaliser_empreinte(e: str) -> str:
    v = (e or "").replace(" ", "").replace(":", "").upper()
    if not EMPREINTE.match(v):
        raise ErreurSignature("signature.empreinte", "empreinte OpenPGP de 40 (v4) ou 64 (v5/v6) caractères "
                                                     "hexadécimaux attendue")
    return v


def lire_cle(armure: str) -> dict:
    """Clé publique (armure ASCII) → {empreinte, uid, algo, creee} ; une seule clé primaire, publique."""
    if not isinstance(armure, str) or not armure.strip() or len(armure.encode()) > LIMITE_CLE:
        raise ErreurSignature("signature.cle_invalide", f"clé publique en armure ASCII de {LIMITE_CLE // 1024} Kio "
                                                         "au plus attendue")
    if "-----BEGIN PGP PUBLIC KEY BLOCK-----" not in armure or "PRIVATE KEY" in armure:
        raise ErreurSignature("signature.cle_invalide", "bloc « BEGIN PGP PUBLIC KEY BLOCK » attendu (jamais une clé "
                                                         "privée)")
    gpg = _binaire("gpg")
    with tempfile.TemporaryDirectory(prefix="kuvago-gpg-") as d:
        os.chmod(d, 0o700)
        r = _lancer([gpg, "--batch", "--no-tty", "--no-options", "--no-auto-key-locate", "--with-colons",
                     "--fixed-list-mode", "--with-fingerprint", "--show-keys"], d, armure.encode())
    if r.returncode != 0:
        raise ErreurSignature("signature.cle_invalide", "clé publique illisible par GnuPG")
    return analyser_colonnes(r.stdout.decode("utf-8", "replace"))


def analyser_colonnes(sortie: str) -> dict:
    """Sortie `--with-colons` de `gpg --show-keys` → description de l'unique clé primaire."""
    pubs, fprs, uids = [], [], []
    courant = None
    for ligne in sortie.splitlines()[:5000]:
        c = ligne.split(":")
        if c[0] == "pub":
            pubs.append(c)
            courant = "pub"
        elif c[0] == "sub":
            courant = "sub"
        elif c[0] == "fpr" and courant == "pub" and len(c) > 9:
            fprs.append(c[9])
            courant = None
        elif c[0] == "uid" and len(c) > 9 and len(uids) < 5:
            uids.append("".join(ch for ch in c[9] if ch.isprintable())[:200])
    if len(pubs) != 1 or len(fprs) != 1:
        raise ErreurSignature("signature.cle_invalide", "une et une seule clé primaire attendue par fichier")
    p = pubs[0]
    if len(p) > 1 and p[1] in ("r", "e"):
        raise ErreurSignature("signature.cle_invalide", "clé révoquée ou expirée")
    return {"empreinte": normaliser_empreinte(fprs[0]), "uid": uids[0] if uids else "",
            "algo": p[3] if len(p) > 3 else "", "creee": p[5] if len(p) > 5 else ""}


def verifier(fichier: Path, signature: bytes, cles: list[dict]) -> dict:
    """Vérifie la signature détachée `signature` (binaire ou armure) de `fichier` contre les clés `cles`
    ([{empreinte, armure}], déjà approuvées). → {empreinte} de la clé primaire qui a signé ; ErreurSignature sinon."""
    if not cles:
        raise ErreurSignature("signature.aucune_cle", "aucune clé approuvée pour ce constructeur")
    if not signature or len(signature) > LIMITE_SIGNATURE:
        raise ErreurSignature("signature.invalide", f"signature détachée de 1 octet à {LIMITE_SIGNATURE // 1024} Kio")
    gpg, gpgv = _binaire("gpg"), _binaire("gpgv")
    permises = {normaliser_empreinte(c["empreinte"]) for c in cles}
    with tempfile.TemporaryDirectory(prefix="kuvago-gpgv-") as d:
        os.chmod(d, 0o700)
        trousseau = Path(d) / "constructeur.gpg"
        with open(trousseau, "wb") as t:
            for c in cles:
                r = _lancer([gpg, "--batch", "--no-tty", "--no-options", "--dearmor"], d, c["armure"].encode())
                if r.returncode != 0 or not r.stdout:
                    raise ErreurSignature("signature.cle_invalide", "clé approuvée illisible")
                t.write(r.stdout)
        sig = Path(d) / "paquet.sig"
        sig.write_bytes(signature)
        r = _lancer([gpgv, "--status-fd", "1", "--keyring", str(trousseau), str(sig), str(fichier)], d,
                    delai=DELAI + fichier.stat().st_size / DEBIT_MINIMAL)
    etat = r.stdout.decode("utf-8", "replace")[:20000]
    for ligne in etat.splitlines():
        m = ligne.split()
        if len(m) >= 3 and m[0] == "[GNUPG:]" and m[1] == "VALIDSIG":
            primaire = m[-1] if len(m) >= 12 else m[2]
            try:
                primaire = normaliser_empreinte(primaire)
            except ErreurSignature:
                continue
            if r.returncode == 0 and primaire in permises:
                return {"empreinte": primaire}
    if "[GNUPG:] BADSIG" in etat:
        raise ErreurSignature("signature.mauvaise", "signature invalide : le fichier a été modifié ou n'est pas "
                                                    "celui qui a été signé")
    if "[GNUPG:] NO_PUBKEY" in etat or "[GNUPG:] ERRSIG" in etat:
        raise ErreurSignature("signature.cle_inconnue", "signé par une clé qui n'est pas approuvée pour ce "
                                                        "constructeur")
    if "[GNUPG:] EXPKEYSIG" in etat or "[GNUPG:] REVKEYSIG" in etat:
        raise ErreurSignature("signature.cle_perimee", "signé par une clé expirée ou révoquée")
    raise ErreurSignature("signature.invalide", "signature non vérifiée")
