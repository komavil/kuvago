# SPDX-License-Identifier: AGPL-3.0-or-later
"""Coffre des secrets de kuvago : identifiants des cibles (mots de passe, jetons d'API, clés SSH privées).
Chiffrement AES-256-GCM, une clé maîtresse de 32 octets par instance.

Clé maîtresse, par ordre de priorité :
1. `KUVAGO_CLE_MAITRE_FILE` : fichier fourni par l'exploitant (secret Docker, ou fichier gardé par root sur
   l'appliance et passé au service) — 32 octets bruts ou 64 caractères hexadécimaux ;
2. `<données>/secrets/cle-maitre` : créé au premier démarrage (0600, dossier 0700).

Chaque valeur chiffrée est liée à son usage par les données associées (AAD = « table:colonne:identifiant ») : une
valeur recopiée dans une autre ligne ou une autre colonne ne se déchiffre pas. La sauvegarde de l'application (.kbak,
chiffrée par sa phrase de passe) emporte la clé maîtresse : une restauration retrouve tous les secrets."""
from __future__ import annotations

import json
import os
import secrets
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ENTETE = b"KL1"


class ErreurCoffre(Exception):
    pass


def _lire_cle(chemin: Path) -> bytes:
    brut = chemin.read_bytes()
    if len(brut) == 32:
        return brut
    t = brut.strip()
    if len(t) == 64:
        try:
            return bytes.fromhex(t.decode())
        except ValueError:
            pass
    raise ErreurCoffre(f"{chemin} : clé maîtresse invalide (32 octets ou 64 caractères hexadécimaux)")


def cle_maitresse(donnees: Path, env=os.environ) -> bytes:
    fourni = env.get("KUVAGO_CLE_MAITRE_FILE", "").strip()
    if fourni:
        return _lire_cle(Path(fourni))
    d = donnees / "secrets"
    d.mkdir(parents=True, exist_ok=True)
    os.chmod(d, 0o700)
    f = d / "cle-maitre"
    if not f.exists():
        fd = os.open(f, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(fd, secrets.token_bytes(32))
        finally:
            os.close(fd)
    return _lire_cle(f)


class Coffre:
    def __init__(self, cle: bytes):
        if len(cle) != 32:
            raise ErreurCoffre("clé maîtresse de 32 octets attendue")
        self._a = AESGCM(cle)

    def chiffrer(self, valeur, lien: str) -> bytes:
        """valeur : dict / str / bytes → blob (en-tête + nonce + texte chiffré)."""
        if isinstance(valeur, bytes):
            brut, t = valeur, b"b"
        elif isinstance(valeur, str):
            brut, t = valeur.encode(), b"s"
        else:
            brut, t = json.dumps(valeur).encode(), b"j"
        n = secrets.token_bytes(12)
        return ENTETE + t + n + self._a.encrypt(n, brut, lien.encode())

    def dechiffrer(self, blob: bytes | None, lien: str):
        if not blob:
            return None
        if not blob.startswith(ENTETE) or len(blob) < 4 + 12 + 16:
            raise ErreurCoffre("valeur chiffrée illisible")
        t, n, c = blob[3:4], blob[4:16], blob[16:]
        try:
            brut = self._a.decrypt(n, c, lien.encode())
        except InvalidTag:
            raise ErreurCoffre("valeur chiffrée altérée, ou clé maîtresse différente") from None
        if t == b"b":
            return brut
        if t == b"s":
            return brut.decode()
        return json.loads(brut)


TEMOIN = "kuvago-temoin-v1"


def verifier_temoin(coffre: Coffre, base) -> None:
    """Contrôle au démarrage : la clé maîtresse est celle qui a chiffré ce coffre (valeur témoin dans la table meta).
    Une clé différente (restauration sans la clé, KUVAGO_CLE_MAITRE_FILE changé ou absent) arrête le service avec un
    message clair au lieu d'erreurs 500 sur chaque secret (revue 0.0.1 S-08)."""
    r = base.un("SELECT valeur FROM meta WHERE cle='coffre_temoin'")
    if r is None:
        base.ecrire("INSERT OR IGNORE INTO meta (cle, valeur) VALUES ('coffre_temoin', ?)",
                    (coffre.chiffrer(TEMOIN, "meta:coffre_temoin").hex(),))
        return
    try:
        ok = coffre.dechiffrer(bytes.fromhex(r["valeur"]), "meta:coffre_temoin") == TEMOIN
    except (ErreurCoffre, ValueError):
        ok = False
    if not ok:
        raise ErreurCoffre("la clé maîtresse ne correspond pas à ce coffre : restaurer la clé d'origine "
                           "(<données>/secrets/cle-maitre, ou le fichier de KUVAGO_CLE_MAITRE_FILE)")
