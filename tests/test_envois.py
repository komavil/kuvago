# SPDX-License-Identifier: AGPL-3.0-or-later
"""Taille des envois : ksocle coupe tout corps au-delà de la limite commune ; les routes qui reçoivent un fichier sont
déclarées dans `socle.envois`. De vrais envois plus grands que cette limite passent, le reste rend 413."""
import hashlib
import http.client
import importlib
import json
import os
import socket
import ssl
import subprocess
import sys
import time
from pathlib import Path

import pytest

from outils import feuille, pem, pem_cle
from test_api import H, client as _client

MIO = 1 << 20


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("KUVAGO_REAUTH_PASSERELLE", "1")          # preuve d'identité portée par la passerelle du test
    yield from _client.__wrapped__(tmp_path, monkeypatch)


def test_connexion_bornee(client):
    r = client.post("/api/v1/auth/login", content=b"x" * (3 * MIO), headers={"Accept-Language": "fr"})
    assert r.status_code == 413 and r.json()["key"] == "corps.trop_grand"


def test_sauvegarde_de_plus_de_1_mio_restauree(client, tmp_path, monkeypatch):
    """Sauvegarde de 4 Mio créée, téléchargée, renvoyée, appliquée, puis relue au démarrage suivant."""
    sv, donnees = client.main.socle.sauvegarde, client.main.DONNEES
    gros = os.urandom(4 * MIO)                                    # ne se compresse pas
    (donnees / "essai.bin").write_bytes(gros)
    phrase = "phrase-de-sauvegarde-2027"
    nom = client.post("/api/v1/appbackup/create", json={"passphrase": phrase}).json()["nom"]
    kbak = client.get(f"/api/v1/appbackup/files/{nom}").content
    assert len(kbak) > 4 * MIO
    (donnees / "essai.bin").write_bytes(b"change depuis")
    r = client.post("/api/v1/appbackup/restore/upload", content=kbak)
    assert r.status_code == 200 and r.json()["taille"] == len(kbak), r.text
    rid = r.json()["id"]
    assert client.post("/api/v1/appbackup/restore/preview", json={"id": rid, "passphrase": phrase}).status_code == 200
    monkeypatch.setattr(sv, "quitter", lambda *a: None)
    r = client.post("/api/v1/appbackup/restore/apply", json={"id": rid})
    assert r.status_code == 200, r.text
    importlib.reload(client.main)
    assert (donnees / "essai.bin").read_bytes() == gros


def test_matrice_de_plus_de_1_mio(client):
    m = {"format": "kuvago-matrice", "version": 1, "nom": "Grande", "source": "essai", "entrees": [
        {"constructeur": "dell", "famille": "bios", "versions": [f"1.{i}.0"], "hyperviseur": "esxi",
         "hyperviseur_versions": ["8.0"], "verdict": "supporte", "reference": "x" * 120} for i in range(9000)]}
    brut = json.dumps(m).encode()
    assert 2 * MIO < len(brut) < 8 * MIO
    r = client.post("/api/v1/matrices", content=brut)
    assert r.status_code == 200 and r.json()["entrees"] == 9000, r.text
    r = client.post("/api/v1/matrices", content=b" " * (8 * MIO + 1))
    assert r.status_code == 413 and r.json()["key"] == "matrice.trop_gros"


def _memoire(pid: int, champ: str) -> int:
    ligne = next(x for x in Path(f"/proc/{pid}/status").read_text().splitlines() if x.startswith(champ))
    return int(ligne.split()[1]) >> 10


def test_paquet_de_400_mio_sans_tout_garder_en_memoire(tmp_path):
    """Service réel, en HTTPS, lancé comme sur l'appliance (ksocle.serveur) : mémoire du processus mesurée."""
    c, k = feuille("localhost")
    (tmp_path / "c.pem").write_text(pem(c))
    (tmp_path / "k.pem").write_text(pem_cle(k))
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    env = {**os.environ, "KUVAGO_DONNEES": str(tmp_path / "donnees"), "KUVAGO_CLE_PASSERELLE": H["X-Kuvago-Cle"],
           "KUVAGO_DEPOT_MAJ": "", "PYTHONDONTWRITEBYTECODE": "1"}
    journal = open(tmp_path / "journal", "wb")
    p = subprocess.Popen([sys.executable, "-m", "app._vendor.ksocle.serveur", "app.main:app", "--host", "127.0.0.1", "--port",
                          str(port), "--ssl-certfile", str(tmp_path / "c.pem"), "--ssl-keyfile", str(tmp_path / "k.pem")],
                         cwd=Path(__file__).resolve().parents[1] / "backend", env=env, stdin=subprocess.DEVNULL,
                         stdout=journal, stderr=journal)
    try:
        tls = ssl._create_unverified_context()
        for _ in range(120):
            try:
                x = http.client.HTTPSConnection("127.0.0.1", port, timeout=60, context=tls)
                x.request("GET", "/api/v1/health")
                assert x.getresponse().read()
                break
            except OSError:
                assert p.poll() is None, (tmp_path / "journal").read_text()
                time.sleep(0.5)
        avant, bloc, h, n = _memoire(p.pid, "VmRSS"), os.urandom(MIO), hashlib.sha256(), 400

        def flux():
            for _ in range(n):
                h.update(bloc)
                yield bloc
        x = http.client.HTTPSConnection("127.0.0.1", port, timeout=120, context=tls)
        x.request("POST", "/api/v1/uploads", body=flux(), headers={**H, "Content-Length": str(n * MIO)})
        r = x.getresponse()
        corps = json.loads(r.read())
        assert r.status == 200, corps
        assert corps["taille"] == n * MIO and corps["sha256"] == h.hexdigest()
        pris = _memoire(p.pid, "VmHWM") - avant
        print(f"mémoire prise pendant l'envoi : {pris} Mio")
        assert pris < 100
    finally:
        p.terminate()
        p.wait(30)
        journal.close()
