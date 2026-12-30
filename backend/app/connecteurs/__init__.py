# SPDX-License-Identifier: AGPL-3.0-or-later
"""Connecteurs : relever l'inventaire d'une cible (hyperviseur, BMC, switch, système) **en lecture seule**, sous forme
d'objets typés (hôtes, VM, clusters, datastores, réseaux, interfaces, ports de switch…) et de liens entre eux.

Contrat commun (chaque module de ce paquet fournit une ou plusieurs classes dérivées de `Connecteur`, enregistrées
dans TYPES par le décorateur `enregistrer` ; `charger()` importe tous les modules du paquet) :

    c = TYPES[type](cible, secret)
    r = c.collecter() -> Releve(objets=[Objet…], liens=[Lien…], avertissements=[…])

Aucun connecteur n'écrit sur sa cible : pas d'action, pas de correction, jamais de méthode d'API qui modifie
quelque chose (seules exceptions : ouvrir / fermer la session d'API, ce qui ne change pas la configuration).

`cible` : dict de la table des cibles (hote, port, verification, empreinte, autorites_pem, cle_hote, moteur_snmp,
options…) ; `secret` : dict déchiffré des identifiants, jamais journalisé.
Toute connexion TLS passe par `transport.client(cible, …)` (empreinte épinglée ou autorité vérifiée) ; toute connexion
SSH par `ssh.Connexion(cible, secret)` (clé d'hôte approuvée contrôlée avant l'authentification) ; SNMP v3 par
`snmp.Client` (identifiant de moteur approuvé contrôlé avant toute requête authentifiée).

Objet : `type` (TYPES_OBJETS), `ref` (identifiant stable sur la cible), `nom`, `attributs` (inventaire : comparés
d'une collecte à l'autre, l'historique garde leurs différences) et `mesures` (valeurs qui bougent sans cesse :
espace libre, état d'alimentation, nombre d'adresses MAC vues… gardées, affichées, jamais comptées comme
changement). Clés d'attributs communes, lues par la corrélation entre cibles (`inventaire.correler`) :
`macs` (liste d'adresses MAC normalisées aa:bb:cc:dd:ee:ff), `ips`, `serie` (numéro de série), `uuid` (UUID
matériel / SMBIOS), `lldp` (voisin vu par cette interface : {chassis, port, systeme, source}).

Lien : `source` et `dest` = (type, ref) d'objets du même relevé ; `type` dans TYPES_LIENS ; `attributs` facultatifs."""
from __future__ import annotations

import contextlib
import importlib
import json
import pkgutil
import re
import threading
import time
from dataclasses import dataclass, field

LIMITE_TEXTE = 4096
LIMITE_LISTE = 2000
LIMITE_ATTRIBUTS = 300
LIMITE_OBJET = 256 * 1024              # attributs + mesures d'un objet, en JSON
PROFONDEUR = 5
LIMITE_OBJETS = 50_000                 # objets d'un relevé
LIMITE_LIENS = 200_000

# Types d'objets (correspondance NetBox dans docs/etude-technique.md § Modèle).
TYPES_OBJETS = {
    "hote": ("Hôte de virtualisation", "Virtualization host"),
    "serveur": ("Serveur physique", "Physical server"),
    "bmc": ("Contrôleur de gestion (BMC)", "Management controller (BMC)"),
    "vm": ("Machine virtuelle", "Virtual machine"),
    "conteneur": ("Conteneur système (LXC)", "System container (LXC)"),
    "cluster": ("Cluster", "Cluster"),
    "datastore": ("Stockage (datastore)", "Datastore / storage"),
    "reseau": ("Réseau virtuel", "Virtual network"),
    "commutateur_virtuel": ("Commutateur virtuel", "Virtual switch"),
    "interface": ("Interface réseau", "Network interface"),
    "switch": ("Switch", "Switch"),
    "port_switch": ("Port de switch", "Switch port"),
    "vlan": ("VLAN", "VLAN"),
    "baie": ("Baie de stockage", "Storage array"),
    "volume": ("Volume de baie", "Array volume"),
    "disque": ("Disque physique", "Physical drive"),
    "site": ("Site", "Site"),
}

# Types de liens : (source → dest) ; libellés FR / EN.
TYPES_LIENS = {
    "heberge_par": ("hébergée par", "hosted on"),           # vm / conteneur → hote
    "membre_de": ("membre de", "member of"),               # hote → cluster ; port_switch → vlan
    "stocke_sur": ("stockée sur", "stored on"),            # vm → datastore
    "monte": ("monte", "mounts"),                          # hote → datastore
    "connecte_a": ("connectée à", "connected to"),         # vm / interface → reseau
    "interface_de": ("interface de", "interface of"),      # interface → hote / serveur / bmc ; port_switch → switch
    "porte": ("porté par", "carried by"),                  # reseau → commutateur_virtuel ; commutateur_virtuel → hote
    "remonte_par": ("remonte par", "uplinked through"),    # commutateur_virtuel → interface
    "gere": ("gère", "manages"),                           # bmc → serveur
    "contient": ("contient", "contains"),                  # baie → volume / disque ; serveur → disque
    "vlan": ("transporte le VLAN", "carries VLAN"),        # reseau / port_switch → vlan
    # liens déduits par la corrélation entre cibles (inventaire.correler), jamais par un connecteur :
    "cable": ("câblé à", "cabled to"),                     # interface ↔ port_switch (LLDP / CDP) ou déclaré
    "mac_vue_sur": ("adresse MAC vue sur", "MAC seen on"), # interface / vm → port_switch (table MAC)
    "meme_materiel": ("même matériel que", "same hardware as"),   # serveur (BMC) ↔ hote (numéro de série / UUID)
}
LIENS_DEDUITS = ("cable", "mac_vue_sur", "meme_materiel")


class ErreurConnecteur(Exception):
    """Erreur lisible (affichée telle quelle) : `cle` = identifiant stable pour l'interface (FR/EN)."""

    def __init__(self, cle: str, detail: str):
        super().__init__(detail)
        self.cle, self.detail = cle, detail


# Échéance de la collecte en cours (thread courant) : une collecte entière ne dépasse jamais DUREE_COLLECTE, même
# si l'équipement répond goutte à goutte requête après requête. Posée par l'inventaire autour de collecter() ; lue
# par les transports HTTP (_commun.Session), SSH (ssh.Connexion.executer) et SNMP (snmp.Client).
DUREE_COLLECTE = 600.0
_ECHEANCE = threading.local()


@contextlib.contextmanager
def echeance_collecte(duree: float = DUREE_COLLECTE):
    """Échéance de la collecte ; à l'échéance, les sockets TLS ouvertes pendant la collecte sont coupées
    (transport.Coupure) : une lecture bloquée par un équipement qui répond goutte à goutte se termine (revue 0.2.0
    KL2-ATK-01 / KL2-SYS-06)."""
    from .. import transport

    _ECHEANCE.t = time.monotonic() + duree
    coupure = transport.Coupure()
    minuterie = threading.Timer(duree, coupure.couper)
    minuterie.daemon = True
    transport.poser_coupure(coupure)
    minuterie.start()
    try:
        yield
    finally:
        minuterie.cancel()
        transport.poser_coupure(None)
        coupure.fermer()
        _ECHEANCE.t = None


def temps_restant(defaut: float, type_: str = "collecte") -> float:
    """Durée encore permise pour une opération (au plus `defaut`) ; ErreurConnecteur si l'échéance est passée."""
    t = getattr(_ECHEANCE, "t", None)
    if t is None:
        return defaut
    reste = t - time.monotonic()
    if reste <= 0:
        raise ErreurConnecteur(f"connecteur.{type_}.delai",
                               f"collecte trop longue (plus de {DUREE_COLLECTE:g} s au total) : abandonnée")
    return min(defaut, reste)


@dataclass
class Objet:
    type: str
    ref: str
    nom: str
    attributs: dict = field(default_factory=dict)
    mesures: dict = field(default_factory=dict)


@dataclass
class Lien:
    source: tuple[str, str]
    type: str
    dest: tuple[str, str]
    attributs: dict = field(default_factory=dict)


@dataclass
class Releve:
    objets: list[Objet] = field(default_factory=list)
    liens: list[Lien] = field(default_factory=list)
    avertissements: list[str] = field(default_factory=list)

    def ajouter(self, o: Objet) -> Objet:
        self.objets.append(o)
        return o

    def lier(self, source: Objet | tuple, type_: str, dest: Objet | tuple, **attributs) -> None:
        s = (source.type, source.ref) if isinstance(source, Objet) else tuple(source)
        d = (dest.type, dest.ref) if isinstance(dest, Objet) else tuple(dest)
        self.liens.append(Lien(s, type_, d, attributs))


_MAC = re.compile(r"^[0-9a-f]{12}$")


def normaliser_mac(v) -> str | None:
    """« 00:50:56:AA:BB:CC », « 0050.56aa.bbcc », « 00-50-56-aa-bb-cc », 6 octets bruts → « 00:50:56:aa:bb:cc » ;
    None si ce n'est pas une adresse MAC (ou si c'est l'adresse nulle / de diffusion)."""
    if isinstance(v, (bytes, bytearray)):
        h = bytes(v).hex() if len(v) == 6 else ""
    elif isinstance(v, str):
        h = re.sub(r"[\s:.\-]", "", v.strip().lower())
        if h.startswith("0x"):
            h = h[2:]
    else:
        return None
    if not _MAC.match(h) or h in ("000000000000", "ffffffffffff"):
        return None
    return ":".join(h[i:i + 2] for i in range(0, 12, 2))


def _valeur(v, profondeur: int, quoi: str):
    if v is None or isinstance(v, bool):
        return v
    if isinstance(v, int):
        if not -(2**63) <= v < 2**63:
            raise ValueError(f"{quoi} : entier hors bornes")
        return v
    if isinstance(v, float):
        if v != v or v in (float("inf"), float("-inf")):
            raise ValueError(f"{quoi} : nombre invalide")
        return v
    if isinstance(v, str):
        if len(v) > LIMITE_TEXTE:
            raise ValueError(f"{quoi} : texte de {LIMITE_TEXTE} caractères au plus")
        return v
    if profondeur >= PROFONDEUR:
        raise ValueError(f"{quoi} : imbrication de {PROFONDEUR} niveaux au plus")
    if isinstance(v, (list, tuple)):
        if len(v) > LIMITE_LISTE:
            raise ValueError(f"{quoi} : liste de {LIMITE_LISTE} éléments au plus")
        return [_valeur(x, profondeur + 1, quoi) for x in v]
    if isinstance(v, dict):
        if len(v) > LIMITE_ATTRIBUTS:
            raise ValueError(f"{quoi} : {LIMITE_ATTRIBUTS} clés au plus")
        return {_cle(k, quoi): _valeur(x, profondeur + 1, quoi) for k, x in v.items()}
    raise ValueError(f"{quoi} : valeur non prise en charge")


def _cle(k, quoi: str) -> str:
    if not isinstance(k, str) or not 1 <= len(k) <= 120 or any(ord(c) < 32 for c in k):
        raise ValueError(f"{quoi} : clé de 1 à 120 caractères imprimables attendue")
    return k


def verifier_objet(o: Objet) -> Objet:
    """Forme d'un objet relevé ou importé : ValueError lisible si elle ne convient pas."""
    if o.type not in TYPES_OBJETS:
        raise ValueError(f"type d'objet inconnu : {str(o.type)[:40]}")
    if not isinstance(o.ref, str) or not 1 <= len(o.ref) <= 400 or any(ord(c) < 32 for c in o.ref):
        raise ValueError("référence d'objet : 1 à 400 caractères imprimables")
    if not isinstance(o.nom, str) or not 1 <= len(o.nom) <= 400:
        raise ValueError(f"nom de l'objet {o.ref[:60]} : 1 à 400 caractères")
    o.nom = "".join(c if c.isprintable() else " " for c in o.nom)
    if not isinstance(o.attributs, dict) or not isinstance(o.mesures, dict):
        raise ValueError("attributs et mesures : objets attendus")
    o.attributs = _valeur(o.attributs, 0, f"attributs de {o.ref[:60]}")
    o.mesures = _valeur(o.mesures, 0, f"mesures de {o.ref[:60]}")
    if len(json.dumps([o.attributs, o.mesures], ensure_ascii=False)) > LIMITE_OBJET:
        raise ValueError(f"objet {o.ref[:60]} : plus de {LIMITE_OBJET // 1024} Kio")
    if "macs" in o.attributs:
        if not isinstance(o.attributs["macs"], list):
            raise ValueError("attribut macs : liste attendue")
        o.attributs["macs"] = sorted({m for m in (normaliser_mac(x) for x in o.attributs["macs"]) if m})
    return o


def verifier_releve(r: Releve) -> Releve:
    if len(r.objets) > LIMITE_OBJETS:
        raise ValueError(f"relevé : {LIMITE_OBJETS} objets au plus")
    if len(r.liens) > LIMITE_LIENS:
        raise ValueError(f"relevé : {LIMITE_LIENS} liens au plus")
    vus: dict[tuple[str, str], Objet] = {}
    for o in r.objets:
        verifier_objet(o)
        vus[(o.type, o.ref)] = o                 # un objet relevé deux fois : le dernier gagne
    r.objets = list(vus.values())
    liens, cles = [], set()
    for li in r.liens:
        if li.type not in TYPES_LIENS or li.type in LIENS_DEDUITS:
            raise ValueError(f"type de lien refusé : {str(li.type)[:40]}")
        s, d = tuple(li.source), tuple(li.dest)
        if s not in vus or d not in vus:
            continue                             # lien vers un objet non relevé (droits partiels) : ignoré
        k = (s, li.type, d)
        if k in cles or s == d:
            continue
        cles.add(k)
        li.source, li.dest = s, d
        li.attributs = _valeur(li.attributs or {}, 0, "attributs de lien")
        liens.append(li)
    r.liens = liens
    r.avertissements = [str(a)[:300] for a in r.avertissements[:50]]
    return r


class Connecteur:
    type = ""
    libelle = ""
    plateformes: tuple[str, ...] = ()
    port_defaut: int | None = 443
    transport = "tls"                # tls | ssh | snmp | aucun (import de fichier)

    def __init__(self, cible: dict, secret: dict | None = None):
        self.cible = cible
        self.secret = secret or {}

    @property
    def options(self) -> dict:
        o = self.cible.get("options")
        return o if isinstance(o, dict) else {}

    @property
    def base(self) -> str:
        port = int(self.cible.get("port") or self.port_defaut)
        hote = self.cible["hote"]
        if ":" in hote and not hote.startswith("["):
            hote = f"[{hote}]"
        return f"https://{hote}:{port}"

    def collecter(self) -> Releve:
        raise NotImplementedError


TYPES: dict[str, type[Connecteur]] = {}


def enregistrer(cls: type[Connecteur]) -> type[Connecteur]:
    TYPES[cls.type] = cls
    return cls


def charger() -> dict[str, type[Connecteur]]:
    """Importe tous les modules du paquet (chacun enregistre ses types) ; les modules « _… » sont des outils."""
    for m in pkgutil.iter_modules(__path__):
        if not m.name.startswith("_"):
            importlib.import_module(f"{__name__}.{m.name}")
    return TYPES
