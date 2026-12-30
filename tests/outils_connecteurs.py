# SPDX-License-Identifier: AGPL-3.0-or-later
"""Aides communes aux tests des connecteurs d'API (serveurs locaux jetables uniquement, 127.0.0.1)."""
from __future__ import annotations

import json

from outils import empreinte, feuille


def cible(serveur, cert, **options) -> dict:
    """Cible épinglée sur le certificat du serveur de test."""
    return {"hote": "127.0.0.1", "port": serveur.port, "verification": "epingle", "empreinte": empreinte(cert),
            "options": options}


def cible_autre_empreinte(serveur) -> dict:
    autre, _ = feuille("autre")
    return {"hote": "127.0.0.1", "port": serveur.port, "verification": "epingle", "empreinte": empreinte(autre)}


def corps_json(requete: dict):
    return json.loads(requete["corps"].decode() or "null")


def toutes_les_entetes(serveur) -> str:
    """Toutes les requêtes reçues, en texte (pour vérifier qu'aucun secret n'a fuité ailleurs qu'à l'endroit prévu)."""
    return "\n".join(f"{r['methode']} {r['chemin']} {r['entetes']} {r['corps']!r}" for r in serveur.recues)
