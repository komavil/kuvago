#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Génère la page Ports de kuvago à partir de tools/docs/ports_data.py :
docs/images/ports-*-{fr,en}.svg, docs/ports.md, docs/ports.en.md, docs/ports.html et le module de l'interface
backend/app/static/ports-data.js (page Infrastructure › Ports, affichée par le composant commun ports-view.js de ksocle,
servi sous /ports-view.js).

Usage : python3 tools/docs/schema-ports.py
"""
import sys
from pathlib import Path

ICI = Path(__file__).resolve().parent
RACINE = ICI.parents[1]
sys.path.insert(0, str(ICI))
sys.path.insert(0, str(RACINE / 'backend'))
import app  # noqa: F401  (place app/_vendor, donc ksocle, dans sys.path)
from ksocle.ports import schema as ports_schema
from ports_data import DONNEES

if __name__ == '__main__':
    for p in ports_schema.generer(DONNEES, RACINE, ui_js=RACINE / 'backend' / 'app' / 'static' / 'ports-data.js'):
        print(p.relative_to(RACINE))
