# SPDX-License-Identifier: AGPL-3.0-or-later
"""Revue de sécurité 0.0.1, partie système : disque de données jamais rempli par les réceptions de paquets (S2-02),
gpg / gpgv non exécutables ou pris dans le PATH → refus clair, jamais une erreur 500 (S2-01)."""
from pathlib import Path
import shutil
import subprocess
from collections import namedtuple

import pytest
from app import signature

from test_api import client  # noqa: F401  (fixture)

Usage = namedtuple("Usage", "total used free")


def _flux(n_morceaux: int, taille: int = 1024):
    for _ in range(n_morceaux):
        yield b"x" * taille


def test_envoi_sans_content_length_refuse_quand_le_disque_est_plein(client, monkeypatch):  # noqa: F811
    monkeypatch.setattr(shutil, "disk_usage", lambda p: Usage(10 << 30, 0, (1 << 30) + 100))
    r = client.post("/api/v1/uploads", content=_flux(4))          # flux sans Content-Length (chunked)
    assert r.status_code == 507, r.text
    assert list(client.main.depot.reception.glob("*.part")) == []


def test_envoi_annonce_trop_gros_pour_la_place_refuse(client, monkeypatch):  # noqa: F811
    monkeypatch.setattr(shutil, "disk_usage", lambda p: Usage(10 << 30, 0, (1 << 30) + 10))
    r = client.post("/api/v1/uploads", content=b"y" * 100)
    assert r.status_code == 507


def test_receptions_en_attente_plafonnees(client):  # noqa: F811
    for i in range(client.main.RECEPTIONS_MAX):
        assert client.post("/api/v1/uploads", content=b"z%d" % i).status_code == 200
    r = client.post("/api/v1/uploads", content=b"de trop")
    assert r.status_code == 429 and r.json()["key"] == "paquet.receptions"


def test_fichier_recu_prive(client):  # noqa: F811
    import os
    assert client.post("/api/v1/uploads", content=b"prive").status_code == 200
    (f,) = client.main.depot.reception.glob("*.part")
    assert oct(os.stat(f).st_mode & 0o777) == "0o600"


def test_gpg_non_executable_refus_clair(monkeypatch):
    def refuse(*a, **k):
        raise PermissionError(13, "Permission denied")
    monkeypatch.setattr(subprocess, "run", refuse)
    with pytest.raises(signature.ErreurSignature) as e:
        signature._lancer(["/usr/bin/gpgv", "--version"], "/")
    assert e.value.cle == "signature.outil_absent"


def test_gpg_jamais_pris_dans_le_path_du_service(tmp_path, monkeypatch):
    faux = tmp_path / "gpg"
    faux.write_text("#!/bin/sh\nexit 0\n")
    faux.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}:/usr/bin:/bin")
    b = signature._binaire("gpg")
    assert b.startswith(("/usr/bin/", "/bin/")) and str(tmp_path) not in b


def test_delai_de_signature_suit_la_taille(tmp_path, monkeypatch):
    """gpgv relit tout le paquet (jusqu'à 4 Gio) : son délai grandit avec la taille, un disque lent ne fait pas
    refuser un paquet bien signé."""
    from app import signature
    gros = tmp_path / "gros.bin"
    with open(gros, "wb") as f:
        f.truncate(4 << 30)                             # fichier creux : aucune place prise
    delais = {}

    def lancer(args, dossier, entree=None, delai=signature.DELAI):
        import subprocess
        delais[Path(args[0]).name] = delai
        return subprocess.CompletedProcess(args, 0, b"cle", b"")

    monkeypatch.setattr(signature, "_lancer", lancer)
    monkeypatch.setattr(signature, "_binaire", lambda nom: f"/usr/bin/{nom}")
    with pytest.raises(signature.ErreurSignature):      # rien de signé dans cette sortie : refusé
        signature.verifier(gros, b"sig", [{"empreinte": "A" * 40, "armure": "x"}])
    assert delais["gpg"] == signature.DELAI and delais["gpgv"] > 400
