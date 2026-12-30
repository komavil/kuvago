# SPDX-License-Identifier: AGPL-3.0-or-later
"""kuvago : mises à jour de micrologiciels en masse par Redfish (BIOS, BMC iDRAC / iLO / XCC, cartes), par vagues,
avec contrôle de compatibilité, mise en maintenance de l'hôte (ESXi, Proxmox VE HA, Hyper-V) et retour arrière ;
aucune mise à jour sans la validation explicite d'un administrateur."""
import os as _os
import sys as _sys

_VENDOR = _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), '_vendor')
if _VENDOR not in _sys.path:
    _sys.path.insert(0, _VENDOR)       # ksocle figé (docs/ksocle.md) : prioritaire sur toute copie installée
