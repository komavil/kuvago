# SPDX-License-Identifier: AGPL-3.0-or-later
"""Pilote hyperviseur Microsoft Hyper-V (cluster de basculement) : état, mise en pause avec drainage et reprise d'un
nœud, par WinRM HTTPS (connecteur copié de kartovia). Scripts PowerShell **fixes** ci-dessous ; le nom du nœud passe
en paramètre PowerShell (`-Noeud`), jamais dans le texte du script.

Cmdlets (module FailoverClusters, Microsoft Learn) : `Get-ClusterNode -Name` (State : Up | Down | Paused | Joining ;
DrainStatus : NotInitiated | InProgress | Completed | Failed), `Suspend-ClusterNode -Name -Drain` (rôles déplacés
vers les autres nœuds avant la pause), `Resume-ClusterNode -Name -Failback Immediate` (rôles ramenés). Un hôte
Hyper-V sans cluster n'a pas de mode maintenance : il est refusé (déclarer le serveur sans hyperviseur et vider
l'hôte à la main). Sources : docs/etude-technique.md."""
from __future__ import annotations

import json
import re

from ..connecteurs import echeance_collecte
from ..connecteurs._commun import erreur
from ..connecteurs.winrm_hyperv import WinRMHyperV

T = "winrm_hyperv"
NOEUD = re.compile(r"^[A-Za-z0-9][A-Za-z0-9\-]{0,62}$")
DUREE = 600.0

SCRIPT_ETAT = r"""param([Parameter(Mandatory=$true)][string]$Noeud)
$ErrorActionPreference = 'Stop'
Import-Module FailoverClusters
$n = Get-ClusterNode -Name $Noeud
[pscustomobject]@{
  etat = [string]$n.State; drainage = [string]$n.DrainStatus; cluster = [string]$n.Cluster;
  version = ('{0}.{1}.{2}' -f $n.MajorVersion, $n.MinorVersion, $n.BuildNumber)
} | ConvertTo-Json -Compress
"""

SCRIPT_ENTRER = r"""param([Parameter(Mandatory=$true)][string]$Noeud)
$ErrorActionPreference = 'Stop'
Import-Module FailoverClusters
Suspend-ClusterNode -Name $Noeud -Drain | Out-Null
'{"ok":true}'
"""

SCRIPT_SORTIR = r"""param([Parameter(Mandatory=$true)][string]$Noeud)
$ErrorActionPreference = 'Stop'
Import-Module FailoverClusters
Resume-ClusterNode -Name $Noeud -Failback Immediate | Out-Null
'{"ok":true}'
"""


class PiloteHyperV(WinRMHyperV):
    def __init__(self, cible: dict, secret: dict | None, noeud: str):
        super().__init__(cible, secret)
        if not NOEUD.match(noeud or ""):
            raise erreur(T, "cible_invalide", "nom de nœud : lettres, chiffres et tirets (nom NetBIOS du nœud)")
        self.noeud = noeud

    def _json(self, script: str) -> dict:
        with echeance_collecte(DUREE):
            sortie = self.lancer(script, {"Noeud": self.noeud}, DUREE - 30)
        texte = "".join(x for x in sortie if isinstance(x, str)).strip()
        try:
            d = json.loads(texte)
        except ValueError:
            raise erreur(T, "reponse_invalide", "sortie du script : JSON attendu") from None
        if not isinstance(d, dict):
            raise erreur(T, "reponse_invalide", "sortie du script : objet attendu")
        return d

    def etat(self) -> dict:
        d = self._json(SCRIPT_ETAT)
        etat, drain = str(d.get("etat") or ""), str(d.get("drainage") or "")
        if drain == "Failed":
            raise erreur(T, "drainage", f"drainage du nœud {self.noeud} en échec (rôles non déplacés)")
        return {"maintenance": etat == "Paused" and drain == "Completed", "connecte": etat in ("Up", "Paused"),
                "produit": "hyperv", "version": str(d.get("version") or "")[:40],
                "detail": f"{etat} / {drain}"[:80]}

    def entrer(self) -> None:
        self._json(SCRIPT_ENTRER)

    def sortir(self) -> None:
        self._json(SCRIPT_SORTIR)
