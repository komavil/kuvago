# SPDX-License-Identifier: AGPL-3.0-or-later
"""Chaîne des dépendances (revue 0.0.1, constats hérités de konfora) : KF-SYS-05 — image Docker installée depuis
un verrou complet à empreintes (requirements.lock, --require-hashes) ; KF-SYS-04 — la CI rejoue la suite sur les
paquets Python de Debian 13 que l'appliance embarque, et pip-audit est bloquant ; gitleaks et images de la CI
épinglés."""
import re
from pathlib import Path

import pytest

RACINE = Path(__file__).resolve().parents[1]


def _entrees(texte: str) -> dict[str, tuple[str, int]]:
    """Fichier de pip -> {nom normalisé: (version, nombre d'empreintes)}."""
    out, courant = {}, None
    for ligne in texte.splitlines():
        s = ligne.split("#", 1)[0].strip()
        m = re.match(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]*\])?==([^\s\\;]+)", s)
        if m:
            courant = re.sub(r"[-_.]+", "-", m.group(1)).lower()
            out[courant] = (m.group(2), 0)
        if courant and "--hash=sha256:" in s:
            v, n = out[courant]
            out[courant] = (v, n + s.count("--hash=sha256:"))
    return out


def test_verrou_complet_et_a_empreintes():
    voulu = _entrees((RACINE / "requirements.txt").read_text())
    verrou = _entrees((RACINE / "requirements.lock").read_text())
    assert voulu, "requirements.txt vide ?"
    for nom, (v, _) in voulu.items():
        assert nom in verrou and verrou[nom][0] == v, f"{nom}=={v} absent du verrou : régénérer requirements.lock"
    for nom, (v, n) in verrou.items():
        assert n >= 1, f"{nom}=={v} sans empreinte"
        assert re.fullmatch(r"[0-9][0-9A-Za-z.+!-]*", v), f"{nom} : version non exacte {v}"
    assert {"starlette", "pydantic-core", "anyio", "h11", "httpcore", "cffi", "pynacl"} <= set(verrou)


def test_dockerfile_installe_le_verrou_avec_empreintes():
    d = (RACINE / "Dockerfile").read_text()
    assert re.search(r"pip install [^\n]*--require-hashes[^\n]*--no-deps[^\n]*-r /tmp/requirements\.lock", d)
    assert "COPY requirements.lock" in d and "requirements.txt" not in d.split("FROM", 1)[1].split("pip check")[0]
    assert re.search(r"^FROM [^\s]+@sha256:[0-9a-f]{64}$", d, re.M)


def test_ci_debian13_pip_audit_et_gitleaks():
    if not (RACINE / ".gitlab-ci.yml").exists():
        pytest.skip("copie publique : intégration GitLab non publiée")
    ci = (RACINE / ".gitlab-ci.yml").read_text()
    for job in ("pytest:", "pytest-debian13:", "pip-audit:", "secret-scan:"):
        assert re.search(rf"^{job}", ci, re.M), job
    images = re.findall(r"^\s*image:\s*(\S+)", ci, re.M)
    assert images and all(re.search(r"@sha256:[0-9a-f]{64}$", i) for i in images), images
    assert "debian:trixie" in " ".join(images)
    # chaque paquet Python Debian de l'image de l'appli, et ceux que le service prend dans le socle, sont installés par
    # le job Debian 13
    build = (RACINE / "appliance" / "build-appli.sh").read_text()
    paquets = re.search(r'^PAQUETS="([^"]+)"', build, re.M).group(1).replace("\\\n", "").split()
    python = {p for p in paquets if p.startswith("python3-")}
    releve = (RACINE / "appliance/tests/donnees/socle-0.0.1.txt").read_text()
    socle = set(re.search(r"^paquets: (.*)$", releve, re.M).group(1).split()) & {
        "python3-fastapi", "python3-uvicorn", "python3-yaml", "python3-qrcode", "python3-pydantic"}
    assert "python3-fastapi" in socle
    python |= socle
    job = ci.split("pytest-debian13:", 1)[1].split("\npip-audit:", 1)[0]
    assert python and python <= set(re.findall(r"python3-[a-z0-9-]+", job)), python - set(re.findall(r"python3-[a-z0-9-]+", job))
    assert "tools/ci/tests-debian13.sh" in job
    assert re.search(r"pip-audit -r requirements\.lock --require-hashes", ci)
    assert re.search(r"gitleaks_8\.\d+\.\d+_linux_x64\.tar\.gz", ci) and re.search(r'echo "[0-9a-f]{64}  /tmp/gl\.tar\.gz" \| sha256sum -c', ci)
    assert "gitleaks git ." in ci and "gitleaks dir ." in ci


def test_script_debian13_lit_les_roues_de_l_appliance():
    s = (RACINE / "tools" / "ci" / "tests-debian13.sh").read_text()
    assert "appliance/build-appli.sh" in s and "sha256sum -c" in s and "--system-site-packages" in s
    build = (RACINE / "appliance" / "build-appli.sh").read_text()
    bloc = re.search(r"^WHEELS_LISTE=.*?^EOF$", build, re.M | re.S).group(0)
    roues = [l.split() for l in bloc.splitlines() if ".whl " in l]
    assert len(roues) >= 4 and all(re.fullmatch(r"[0-9a-f]{64}", r[1]) and r[2].startswith("https://") for r in roues)
