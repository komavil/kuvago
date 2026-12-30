# SPDX-License-Identifier: AGPL-3.0-or-later
"""Réglages de kuvago (section `settings` du fichier de configuration unique) et problèmes remontés à la page
Alertes du socle (e-mail à chaque nouveau problème, rapport du jour). Structure reprise de kartovia.

Problèmes groupés : un pour les cibles en erreur, un pour les identités refusées, un par plan arrêté ou en pause."""
from __future__ import annotations

from .db import Base, maintenant

REGLAGES_DEFAUT = {
    "intervalle_inventaire_h": 24,       # relecture automatique de l'inventaire des micrologiciels
    "inventaire_max_h": 24,              # un plan exige un inventaire plus récent que ce délai
    "delai_connexion_s": 15,             # délai des connexions aux équipements
    "validite_proposition_h": 72,        # une proposition plus ancienne doit être refaite
    "validite_validation_h": 168,        # un plan validé doit être lancé dans ce délai
    "quatre_yeux": False,                # le valideur doit être un autre administrateur que le demandeur
    "compat_inconnue": "avertir",        # avertir (acceptation explicite dans le plan) | bloquer
    "accepter_signature_embarquee": False,   # paquets sans signature détachée (contrôlés par le BMC) admis
    "conservation_jours": 400,           # plans terminés et leur journal
}

SCHEMA_REGLAGES = {
    "type": "object", "additionalProperties": False,
    "properties": {
        "intervalle_inventaire_h": {"type": "integer", "minimum": 1, "maximum": 720},
        "inventaire_max_h": {"type": "integer", "minimum": 1, "maximum": 720},
        "delai_connexion_s": {"type": "integer", "minimum": 2, "maximum": 120},
        "validite_proposition_h": {"type": "integer", "minimum": 1, "maximum": 720},
        "validite_validation_h": {"type": "integer", "minimum": 1, "maximum": 2160},
        "quatre_yeux": {"type": "boolean"},
        "compat_inconnue": {"type": "string", "enum": ["avertir", "bloquer"]},
        "accepter_signature_embarquee": {"type": "boolean"},
        "conservation_jours": {"type": "integer", "minimum": 30, "maximum": 3650},
    },
}

TITRES = {
    "cibles_erreur": ("{n} cible(s) injoignable(s) ou en erreur : {liste}",
                      "{n} target(s) unreachable or failing: {liste}"),
    "identite": ("{n} cible(s) présentent un certificat non approuvé (connexion refusée) : {liste}",
                 "{n} target(s) present an unapproved certificate (connection refused): {liste}"),
    "plans_arretes": ("{n} plan(s) arrêté(s) sur un échec (retour arrière proposé) : {liste}",
                      "{n} plan(s) stopped on a failure (rollback offered): {liste}"),
    "plans_pause": ("{n} plan(s) en attente d'un administrateur : {liste}",
                    "{n} plan(s) waiting for an administrator: {liste}"),
    "a_valider": ("{n} plan(s) proposé(s) à valider : {liste}", "{n} proposed plan(s) to approve: {liste}"),
    "identite_bmc": ("Plan {plan} : certificat d'un BMC changé après sa mise à jour, à réapprouver",
                     "Plan {plan}: a BMC certificate changed after its update, to be approved again"),
    "plan_arrete": ("Plan {plan} arrêté sur un échec", "Plan {plan} stopped on a failure"),
}

IDENTITE = ("empreinte_differente", "certificat_refuse")


def valider_reglages(d: dict) -> dict:
    """Contrôle côté serveur (types et bornes du schéma) ; ValueError avec un message lisible."""
    if not isinstance(d, dict):
        raise ValueError("réglages : objet attendu")
    r = dict(REGLAGES_DEFAUT)
    for k, v in d.items():
        if k not in REGLAGES_DEFAUT:
            raise ValueError(f"réglage inconnu : {k}")
        p = SCHEMA_REGLAGES["properties"][k]
        if p["type"] == "boolean":
            if not isinstance(v, bool):
                raise ValueError(f"{k} : true ou false")
        elif p["type"] == "string":
            if v not in p["enum"]:
                raise ValueError(f"{k} : {' ou '.join(p['enum'])}")
        elif not isinstance(v, int) or isinstance(v, bool) or not p["minimum"] <= v <= p["maximum"]:
            raise ValueError(f"{k} : entier de {p['minimum']} à {p['maximum']}")
        r[k] = v
    return r


def _liste(noms: list[str], n: int = 5) -> str:
    return ", ".join(noms[:n]) + (f" (+{len(noms) - n})" if len(noms) > n else "")


def problemes(base: Base, reglages: dict) -> list[dict]:
    p = []
    err = base.lire("SELECT nom, erreur_cle FROM cibles WHERE actif=1 AND etat='erreur' ORDER BY nom")
    ident = [c["nom"] for c in err if (c["erreur_cle"] or "").endswith(IDENTITE)]
    autres = [c["nom"] for c in err if c["nom"] not in ident]
    if ident:
        p.append({"cle": "identite", "niveau": "danger", "code": "identite",
                  "params": {"n": len(ident), "liste": _liste(ident)}})
    if autres:
        p.append({"cle": "cibles_erreur", "niveau": "warn", "code": "cibles_erreur",
                  "params": {"n": len(autres), "liste": _liste(autres)}})
    t = maintenant()
    arretes = [x["nom"] for x in base.lire("SELECT nom FROM plans WHERE etat='arrete' AND erreur_cle='plan.echec_serveur' "
                                           "AND fin>? ORDER BY id DESC", (t - 7 * 86400,))]
    if arretes:
        p.append({"cle": "plans_arretes", "niveau": "danger", "code": "plans_arretes",
                  "params": {"n": len(arretes), "liste": _liste(arretes)}})
    pause = [x["nom"] for x in base.lire("SELECT nom FROM plans WHERE etat='pause' ORDER BY id")]
    if pause:
        p.append({"cle": "plans_pause", "niveau": "warn", "code": "plans_pause",
                  "params": {"n": len(pause), "liste": _liste(pause)}})
    av = [x["nom"] for x in base.lire("SELECT nom FROM plans WHERE etat='propose' ORDER BY id")]
    if av:
        p.append({"cle": "a_valider", "niveau": "info", "code": "a_valider",
                  "params": {"n": len(av), "liste": _liste(av)}})
    return p


def totaux(base: Base) -> dict:
    un = lambda sql, a=(): base.un(sql, a)["n"]  # noqa: E731
    return {
        "serveurs": un("SELECT count(*) AS n FROM serveurs WHERE actif=1"),
        "composants": un("SELECT count(*) AS n FROM composants"),
        "paquets": un("SELECT count(*) AS n FROM paquets"),
        "cibles": un("SELECT count(*) AS n FROM cibles WHERE actif=1"),
        "plans_actifs": un("SELECT count(*) AS n FROM plans WHERE etat IN ('en_cours','pause')"),
        "a_valider": un("SELECT count(*) AS n FROM plans WHERE etat='propose'"),
        "matrices": un("SELECT count(*) AS n FROM matrices"),
    }


def rapport(base: Base, reglages: dict, langue: str) -> tuple[str, str]:
    ps = problemes(base, reglages)
    tot = totaux(base)
    if langue == "en":
        titre = f"kuvago — daily report: {tot['serveurs']} server(s), {tot['plans_actifs']} running plan(s), " \
                f"{len(ps)} problem(s)"
        lignes = [TITRES[p["code"]][1].format(**p["params"]) for p in ps] or ["Nothing to report."]
    else:
        titre = f"kuvago — rapport du jour : {tot['serveurs']} serveur(s), {tot['plans_actifs']} plan(s) en cours, " \
                f"{len(ps)} problème(s)"
        lignes = [TITRES[p["code"]][0].format(**p["params"]) for p in ps] or ["Rien à signaler."]
    return titre, "\n".join(f"- {x}" for x in lignes) + "\n"
