#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Suite de tests sur les paquets Python de Debian 13 que l'appliance embarque (KF-SYS-04) : python3-fastapi,
# python3-uvicorn, python3-httpx, python3-jwt, python3-ldap3, python3-qrcode, python3-yaml, python3-zstandard,
# python3-paramiko, python3-pydantic, python3-requests (ceux du socle et la liste PAQUETS de appliance/build-appli.sh), plus les roues figées de
# l'appliance (cryptography, cffi, smbprotocol, pyspnego, pypsrp : liste WHEELS_LISTE du même script, empreintes SHA-256
# vérifiées), placées comme dans l'appliance devant les paquets Debian.
#
#   CI (.gitlab-ci.yml, job « pytest-debian13 ») : image debian:trixie épinglée, paquets installés par apt.
#   Poste Debian 13 : mêmes paquets installés, puis   sh tools/ci/tests-debian13.sh [options de pytest]
#   VENV=<dossier> : environnement réutilisé s'il existe déjà (créé sinon, avec --system-site-packages).
set -eu
RACINE=$(cd "$(dirname "$0")/../.." && pwd)
VENV=${VENV:-$RACINE/.venv-debian13}
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT

[ -x "$VENV/bin/python" ] || python3 -m venv --system-site-packages "$VENV"

# roues figées de l'appliance : une seule source, appliance/build-appli.sh
sed -n '/^WHEELS_LISTE=/,/^EOF/p' "$RACINE/appliance/build-appli.sh" | grep -E "^[^ ]*(-none-any|_$(uname -m))\.whl " > "$T/roues"
[ -s "$T/roues" ] || { echo "liste des roues introuvable dans appliance/build-appli.sh" >&2; exit 1; }
while read -r f h u; do
  curl -fsSL --proto '=https' --tlsv1.2 -o "$T/$f" "$u"
  echo "$h  $T/$f" | sha256sum -c - >/dev/null || { echo "empreinte fausse : $f" >&2; exit 1; }
done < "$T/roues"
"$VENV/bin/python" -m pip install -q --no-deps --no-index --force-reinstall "$T"/*.whl

# versions réellement vues par la suite (journal de la CI)
"$VENV/bin/python" - <<'PY'
import importlib.metadata as m
for p in ("fastapi", "starlette", "uvicorn", "httpx", "PyJWT", "ldap3", "qrcode", "PyYAML", "zstandard", "paramiko",
          "pydantic", "requests", "urllib3", "cryptography", "cffi", "smbprotocol", "pyspnego", "pypsrp", "pytest"):
    try:
        print(f"{p} {m.version(p)}")
    except m.PackageNotFoundError:
        raise SystemExit(f"{p} absent : installer le paquet Debian correspondant")
PY

cd "$RACINE"
exec "$VENV/bin/python" -m pytest -p no:cacheprovider "$@"
