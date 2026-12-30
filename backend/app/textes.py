# SPDX-License-Identifier: AGPL-3.0-or-later
"""Version anglaise des messages rédigés en français par les moteurs (erreurs des connecteurs, états, journaux) et
rangés tels quels en base : ils sont traduits à la lecture, selon la langue de la requête.

Le catalogue (textes_en.CATALOGUE) donne le français et l'anglais ; « {} » note une valeur variable, reprise dans
l'ordre et traduite à son tour quand c'est un message connu (« ouverture de session : délai dépassé »). Une phrase
absente du catalogue reste entière en français, jamais traduite à moitié ; tests/test_textes.py relève tous les
messages du code et refuse ceux qui n'ont pas d'anglais. Les textes saisis par l'utilisateur ne passent pas ici :
`reponse` ne lit que les champs écrits par les moteurs."""
from __future__ import annotations

import re
from functools import lru_cache

from .textes_en import CATALOGUE

_EXACTS = {fr.strip(): en.strip() for fr, en in CATALOGUE if "{}" not in fr}


def _motif(fr: str) -> re.Pattern:
    return re.compile("(.*?)".join(re.escape(m) for m in fr.split("{}")), re.S)


# le gabarit au plus long texte fixe d'abord (« {} : délai dépassé » avant « {} : {} »), puis au moins de valeurs
_MOTIFS = [(_motif(fr), en) for fr, en in sorted(((f, e) for f, e in CATALOGUE if "{}" in f),
                                                 key=lambda x: (-len(re.sub(r"\s|\{\}", "", x[0])), x[0].count("{}")))]


# versions relues d'un serveur (étape « vérification ») : « bmc 7.10, stockage 52.30 » ; les autres familles sont des sigles
_FAMILLES = {"stockage": "storage", "disque": "drive", "alimentation": "power supply", "autre": "other"}
_VERSIONS = re.compile(r"(?:bmc|cpld|bios|nic|stockage|disque|alimentation|autre) \S+(?:, (?:bmc|cpld|bios|nic|stockage|disque|alimentation|autre) \S+)*")


@lru_cache(maxsize=4096)
def anglais(texte: str) -> str | None:
    """Version anglaise d'un message, None s'il n'est pas au catalogue."""
    if texte in _EXACTS:
        return _EXACTS[texte]
    if _VERSIONS.fullmatch(texte):
        return ", ".join(" ".join((_FAMILLES.get(f, f), v)) for f, v in (x.split(" ", 1) for x in texte.split(", ")))
    for motif, en in _MOTIFS:
        m = motif.fullmatch(texte)
        if m:
            valeurs = iter(m.groups())
            return re.sub(r"\{\}", lambda _: _valeur(next(valeurs)), en)
    return None


def _valeur(v: str) -> str:
    net = v.strip()
    en = anglais(net) if net else None
    return v if en is None else v.replace(net, en, 1)


def traduire(texte, langue: str):
    """`texte` dans la langue voulue ; inchangé en français, si ce n'est pas un texte ou s'il est inconnu."""
    if langue != "en" or not isinstance(texte, str) or not texte:
        return texte
    return _valeur(texte)


def selon_requete(texte):
    from ksocle.admin.routes import LANGUE
    return traduire(texte, LANGUE.get())


def reponse(objet, champs: frozenset, saisi=lambda d: False):
    """Réponse de l'API avec les `champs` écrits par les moteurs dans la langue de la requête. `saisi(d)` dit qu'un
    dictionnaire porte à la place un texte saisi par quelqu'un (motif de refus…) : laissé tel quel."""
    from ksocle.admin.routes import LANGUE
    return _parcourir(objet, champs, saisi) if LANGUE.get() == "en" else objet


def _parcourir(o, champs, saisi):
    if isinstance(o, dict):
        garde = saisi(o)
        return {k: _champ(v, champs, saisi) if k in champs and not garde else _parcourir(v, champs, saisi)
                for k, v in o.items()}
    if isinstance(o, list):
        return [_parcourir(x, champs, saisi) for x in o]
    return o


def _champ(v, champs, saisi):
    if isinstance(v, str):
        return _valeur(v)
    if isinstance(v, list):
        return [_valeur(x) if isinstance(x, str) else _parcourir(x, champs, saisi) for x in v]
    return _parcourir(v, champs, saisi)
