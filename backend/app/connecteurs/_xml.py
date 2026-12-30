# SPDX-License-Identifier: AGPL-3.0-or-later
"""Analyse XML sûre des réponses d'équipements (SOAP vSphere, `virsh dumpxml`) — copie figée de la fonction
`analyser_xml` du connecteur vSphere de konfora (commit ac90145, même auteur, même licence), rendue commune.

UTF-8 strict exigé (un document UTF-16 / 32 ferait passer une DTD sous le contrôle des octets), toute déclaration
DOCTYPE ou ENTITY refusée avant analyse (pas d'entité externe, pas de « milliard de rires » ; defusedxml n'est pas
installé), nombre d'éléments borné."""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET

from ._commun import erreur, nettoyer

ELEMENTS_MAX = 400_000
_DANGEREUX = re.compile(rb"<!\s*(DOCTYPE|ENTITY)", re.IGNORECASE)


def analyser_xml(type_: str, corps: bytes) -> ET.Element:
    try:
        texte = corps.decode("utf-8")
    except UnicodeDecodeError:
        raise erreur(type_, "reponse_invalide", "réponse XML refusée : UTF-8 attendu") from None
    entete = re.match(r'\s*<\?xml[^>]*encoding\s*=\s*["\']([^"\']+)', texte)
    if "\x00" in texte or texte.startswith("\ufeff") or (entete and entete.group(1).lower().replace("_", "-")
                                                             not in ("utf-8", "utf8")):
        raise erreur(type_, "reponse_invalide", "réponse XML refusée : UTF-8 attendu")
    if _DANGEREUX.search(corps):
        raise erreur(type_, "reponse_invalide", "réponse XML refusée : déclaration DOCTYPE ou ENTITY")
    try:
        racine = ET.fromstring(corps)
    except ET.ParseError as e:
        raise erreur(type_, "reponse_invalide", f"réponse XML illisible ({nettoyer(e)})") from None
    for n, _ in enumerate(racine.iter(), 1):
        if n > ELEMENTS_MAX:
            raise erreur(type_, "reponse_invalide", "réponse XML trop volumineuse (éléments)")
    return racine


def local(tag) -> str:
    return tag.rsplit("}", 1)[-1] if isinstance(tag, str) else ""
