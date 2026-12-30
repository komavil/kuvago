# SPDX-License-Identifier: AGPL-3.0-or-later
"""Section Ports v2 (composant Ports commun) : tests communs de ksocle (ksocle.ports.essais) appliqués aux données
de kuvago (tools/docs/ports_data.py) — fichiers générés à jour, liens reliés, étiquettes, polices >= 12 px, textes
dans leur boîte en FR et EN (Chromium via Playwright, sauté sans Playwright), tableau à 3 colonnes.

Lancer : python3 -m pytest tools/docs/test_ports_schemas.py
"""
import sys
from pathlib import Path

ICI = Path(__file__).resolve().parent
sys.path.insert(0, str(ICI))
sys.path.insert(0, str(ICI.parents[1] / 'backend'))
import app  # noqa: F401  (ksocle figé dans backend/app/_vendor)
from ksocle.ports.essais import installer
from ports_data import DONNEES

installer(globals(), DONNEES, ICI.parents[1])
