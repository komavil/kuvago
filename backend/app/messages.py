# SPDX-License-Identifier: AGPL-3.0-or-later
"""Messages d'erreur FR/EN propres à kuvago, ajoutés à la table du socle (ksocle.admin.messages.MESSAGES) : l'API
répond `{"detail": <message dans la langue de la requête>, "key": <clé stable>}`, jamais une trace brute.

Les erreurs des moteurs (connecteur, pilote, paquet, signature, matrice, plan, étape) portent une clé précise
(`paquet.empreinte_differente`, `plan.change`…) et un détail technique ; une clé sans message propre est rattachée
à sa famille (préfixe avant le premier point), le détail est ajouté au message."""
from __future__ import annotations

from ksocle.admin.messages import MESSAGES, Refus

from .textes import traduire

PROPRES: dict[str, tuple[str, str]] = {
    "kv.introuvable": ("{quoi} introuvable", "{quoi} not found"),
    "kv.invalide": ("Valeur invalide : {detail}", "Invalid value: {detail}"),
    "kv.existe": ("{quoi} existe déjà", "{quoi} already exists"),
    "kv.utilise": ("Encore utilisé : {detail}", "Still in use: {detail}"),
    "kv.trop_gros": ("Contenu trop gros ({max})", "Content too large ({max})"),
    "kv.en_cours": ("Opération déjà en cours : {detail}", "Operation already in progress: {detail}"),
    "kv.identite_requise": ("Cible sans identité approuvée : relever puis approuver le certificat TLS de "
                            "l'équipement", "Target without an approved identity: read then approve the device TLS "
                                            "certificate"),
    # plans
    "plan.humain_requis": ("Geste réservé à une personne : un jeton d'API ne valide, ne lance ni ne reprend un plan",
                           "A person is required: an API token cannot approve, launch or resume a plan"),
    "plan.passerelle": ("Un plan ne se valide, ne se lance ni ne se reprend par la passerelle d'authentification : "
                        "se connecter avec un compte local, AD ou OIDC",
                        "A plan cannot be approved, launched or resumed through the authentication gateway: "
                        "sign in with a local, AD or OIDC account"),
    "plan.sceau": ("Le sceau ne correspond pas à l'aperçu affiché : rouvrir le plan et relire l'aperçu",
                   "The seal does not match the displayed preview: reopen the plan and read the preview again"),
    "plan.confirmation": ("Nom du plan mal retapé : il doit être recopié à l'identique",
                          "Plan name not typed correctly: it must be typed exactly"),
    "plan.quatre_yeux": ("Quatre yeux : le demandeur ne valide pas son propre plan",
                         "Four eyes: the requester cannot approve their own plan"),
    "plan.change": ("L'infrastructure ou le dépôt a changé depuis la validation : le plan est arrêté, en proposer un "
                    "nouveau ({detail})", "The infrastructure or the repository changed since approval: the plan is "
                                          "stopped, propose a new one ({detail})"),
    "plan.visa": ("La validation du plan n'est pas reconnue par cette machine : rien n'a démarré, proposer un nouveau plan "
                  "({detail})", "The plan approval is not recognised by this machine: nothing was started, propose a new "
                                "plan ({detail})"),
    "plan.bloquant": ("Plan bloqué par un contrôle : {detail}", "Plan blocked by a check: {detail}"),
    "plan.expire": ("Proposition ou validation expirée : {detail}", "Proposal or approval expired: {detail}"),
    "plan.etat": ("Action impossible dans l'état actuel du plan : {detail}",
                  "Action not possible in the plan's current state: {detail}"),
    "plan": ("Plan : {detail}", "Plan: {detail}"),
    "etape": ("Étape du plan : {detail}", "Plan step: {detail}"),
    # dépôt
    "paquet.empreinte_differente": ("Empreinte SHA-256 du fichier différente de celle publiée par le constructeur : "
                                    "fichier refusé ({detail})", "File SHA-256 differs from the hash published by "
                                                                 "the vendor: file refused ({detail})"),
    "paquet.signature_requise": ("Signature vérifiée exigée : {detail}", "Verified signature required: {detail}"),
    "paquet.altere": ("Paquet modifié sur le disque depuis son dépôt : {detail}",
                      "Package changed on disk since it was added: {detail}"),
    "paquet.trop_gros": ("Fichier trop gros ({max})", "File too large ({max})"),
    "paquet": ("Paquet : {detail}", "Package: {detail}"),
    "signature.mauvaise": ("Signature OpenPGP fausse : le fichier ne correspond pas à la signature",
                           "Bad OpenPGP signature: the file does not match the signature"),
    "signature.cle_inconnue": ("Signature faite par une clé non approuvée : {detail}",
                               "Signature made by a key that is not approved: {detail}"),
    "signature.empreinte_differente": ("Empreinte saisie différente de celle de la clé : {detail}",
                                       "Typed fingerprint differs from the key's: {detail}"),
    "signature": ("Signature : {detail}", "Signature: {detail}"),
    "matrice": ("Matrice de compatibilité : {detail}", "Compatibility matrix: {detail}"),
    "matrice.trop_gros": ("Fichier trop gros ({max})", "File too large ({max})"),
    # familles des moteurs
    "connecteur": ("Équipement : {detail}", "Device: {detail}"),
    "reglages": ("Réglages : {detail}", "Settings: {detail}"),
    "reglages.affaibli": ("Réglage de sécurité affaibli refusé ici : le changer dans Réglages, avec "
                          "ré-authentification ({detail})", "Weakened security setting refused here: change it in "
                                                            "Settings, with re-authentication ({detail})"),
    "coffre": ("Coffre des secrets : {detail}", "Secret store: {detail}"),
    "certificat": ("Certificat illisible : {detail}", "Unreadable certificate: {detail}"),
}

QUOI = {
    "cible": ("Cible", "Target"), "serveur": ("Serveur", "Server"), "paquet": ("Paquet", "Package"),
    "cle": ("Clé", "Key"), "matrice": ("Matrice", "Matrix"), "plan": ("Plan", "Plan"), "port": ("Port", "Port"),
}


def installer() -> None:
    MESSAGES.update(PROPRES)


# champs des réponses écrits en français par les moteurs, traduits selon la langue de la requête (textes.py)
CHAMPS_MOTEUR = frozenset({"erreur", "detail", "message"})


def texte_saisi(d: dict) -> bool:
    """Motif saisi par le valideur : jamais traduit."""
    return d.get("etat") == "refuse"


class RefusMoteur(Refus):
    """Refus dont le détail vient d'un moteur, en français : traduit avec le message (textes.py)."""

    def corps(self, langue: str) -> dict:
        r = Refus(self.code, self.cle, **{k: traduire(v, langue) for k, v in self.params.items()})
        r.extra = self.extra
        return r.corps(langue)


def refus(code: int, cle: str, detail: str = "", **params) -> Refus:
    """Refus lisible : clé exacte si elle a un message, sinon sa famille (préfixe avant le premier point)."""
    famille = cle if cle in MESSAGES else cle.split(".", 1)[0]
    if famille not in MESSAGES:
        famille = "kv.invalide"
    if famille == "kv.introuvable" and "quoi" not in params:
        params["quoi"] = detail or "?"
    if famille == "kv.existe" and "quoi" not in params:
        params["quoi"] = detail or "?"
    params.setdefault("max", detail or "?")      # messages « trop gros » levés par un moteur : la borne est le détail
    r = RefusMoteur(code, famille, detail=detail, **params)
    r.extra = {"key": cle}
    return r


def introuvable(quoi: str) -> Refus:
    fr, en = QUOI.get(quoi, (quoi, quoi))
    from ksocle.admin.routes import LANGUE
    return Refus(404, "kv.introuvable", quoi=en if LANGUE.get() == "en" else fr)
