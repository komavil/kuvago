# SPDX-License-Identifier: AGPL-3.0-or-later
"""kuvago — API FastAPI + interface : mises à jour de micrologiciels en masse (BIOS, BMC iDRAC / iLO / XCC, cartes)
par Redfish, par vagues, avec contrôle de compatibilité, mise en maintenance de l'hôte hyperviseur (VMware ESXi,
Proxmox VE, Hyper-V) et retour arrière.

Administration commune : ksocle (copie figée dans app/_vendor) — premier démarrage, Accès & sécurité, Système,
Mises à jour, Sécurité, Configuration (fichier unique : section `settings`), Alertes, Journal d'audit, Sauvegarde de
l'application (.kbak), Ports, À propos. Tables du socle dans <données>/socle.sqlite, celles de kuvago dans
<données>/kuvago.sqlite, paquets dans <données>/paquets/.

API : /api/v1/* ; sans identité : 401 (public : /api/v1/health). Rôles : reader (consultation, essai à blanc) ⊂
operator (+ relire un serveur, proposer un plan ou un retour arrière, arrêter un plan) ⊂ admin (cibles et
identifiants, serveurs, dépôt, clés, matrices, réglages ; **valider, lancer, reprendre** un plan, après
ré-authentification).

Aucun geste sur un équipement hors de l'exécution d'un plan validé, sauf les lectures (inventaire, état de l'hôte,
certificat présenté)."""
from __future__ import annotations

import asyncio
import base64
import dataclasses
import functools
import hashlib
import inspect
import ipaddress
import json
import logging
import os
import re
import secrets as secrets_mod
import threading
import time
from contextlib import asynccontextmanager
from pathlib import Path

import ksocle
from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from ksocle.admin import Appli, Socle, restauration_au_demarrage, assainir_au_demarrage
from ksocle.admin import scelles
from ksocle.admin.messages import Refus
from ksocle.admin.routes import lire_ports_js
from ksocle.cache import installer_cache

from . import compat, identite, messages, signature, surveillance, textes, vagues
from ksocle.appliance import sante as sante_service
from ksocle.appliance import travaux
from .coffre import Coffre, ErreurCoffre, cle_maitresse, verifier_temoin
from .connecteurs import ErreurConnecteur, charger
from .connecteurs.proxmox import _NOEUD as NOEUD_PROXMOX
from .db import Base, chemin, dj, j, maintenant
from .executeur import Contexte, Execution
from .inventaire import Inventaire
from .paquets import TAILLE_MAX, Depot, ErreurPaquet
from .pilotes.hyperv import NOEUD as NOEUD_HYPERV
from .plans import Plans
from .transport import normaliser_empreinte
from .vagues import ErreurPlan

VERSION = "0.0.1-alpha"
HERE = Path(__file__).resolve().parent
STATIC = HERE / "static"
MAX_CORPS = 2 * 1024 * 1024

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
log = logging.getLogger("kuvago")
messages.installer()

HOTE_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")
NOEUD_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9._-]{0,251}[A-Za-z0-9])?$")
NOEUDS = {"winrm_hyperv": NOEUD_HYPERV, "proxmox": NOEUD_PROXMOX}      # nom court exigé par le pilote
TYPES_CIBLES = {"redfish": ("bmc", 443), "vsphere": ("hyperviseur", 443), "proxmox": ("hyperviseur", 8006),
                "winrm_hyperv": ("hyperviseur", 5986)}
CHAMPS_IDENTIFIANTS = ("utilisateur", "mot_de_passe", "jeton_id", "jeton")


def secrets_en_fichiers(noms: tuple[str, ...], env=os.environ) -> None:
    """Secrets Docker : <NOM>_FILE lu au démarrage quand <NOM> est vide (4 Kio au plus, absent = erreur)."""
    for nom in noms:
        f = env.get(f"{nom}_FILE", "").strip()
        if not f or env.get(nom, "").strip():
            continue
        with open(f, "rb") as h:
            v = h.read(4097)
        if len(v) > 4096:
            raise RuntimeError(f"{nom}_FILE : fichier de plus de 4 Kio")
        env[nom] = v.decode().strip()


secrets_en_fichiers(("KUVAGO_CLE_PASSERELLE",))


def donnees() -> Path:
    return Path(os.environ.get("KUVAGO_DONNEES") or "/data")


# ---------------------------------------------------------------------------------------------- assemblage
DONNEES = donnees()
DONNEES.mkdir(parents=True, exist_ok=True)
os.environ["KUVAGO_DONNEES"] = str(DONNEES)
os.environ.setdefault("KUVAGO_DEPOT_MAJ", "komavil/kuvago")
# les fichiers des paquets (plusieurs Go) ne sont pas dans les sauvegardes .kbak : la base garde leurs empreintes ;
# un fichier absent après une restauration se redépose (même empreinte) depuis la page Dépôt
# (clé de signature des sessions : exclue par ksocle >= 0.5.2 lui-même, régénérée à la restauration ; revue 0.0.1
# KV-ATK-06)
EXCLUS_SAUVEGARDE = ("paquets/*",)
RESTAURE = restauration_au_demarrage(DONNEES, EXCLUS_SAUVEGARDE)  # restauration en attente : avant les bases
assainir_au_demarrage("kuvago", DONNEES / "socle.sqlite")     # appliance : base écrite machine éteinte, avant de l'ouvrir
base = Base(chemin(DONNEES))


def plans_apres_restauration() -> int:
    """Une sauvegarde restaurée n'emporte aucune validation : ses plans à valider, validés ou planifiés sont annulés,
    ses plans en cours ou en pause arrêtés (un .kbak fabriqué ou ancien ne lance jamais rien seul ; revue 0.0.1
    KV-APP-05)."""
    t = maintenant()
    n = base.ecrire("UPDATE plans SET etat='annule', erreur='sauvegarde restaurée : proposer de nouveau', modifie=? "
                    "WHERE etat IN ('propose','valide','planifie')", (t,))
    n += base.ecrire("UPDATE plans SET etat='arrete', erreur_cle='plan.restauration', erreur='sauvegarde restaurée "
                     "pendant le plan', fin=?, modifie=? WHERE etat IN ('en_cours','pause')", (t, t))
    return n


if RESTAURE is not None:
    plans_apres_restauration()
coffre = Coffre(cle_maitresse(DONNEES))
verifier_temoin(coffre, base)
TYPES = charger()
appli = Appli.depuis_env("kuvago", VERSION, base=DONNEES / "socle.sqlite")
appli.confirmer_acces = True             # identité redemandée pour ouvrir un accès, changer ou lire une sauvegarde
appli.corps_max = MAX_CORPS
socle = Socle(appli, surveillance.TITRES)
# paquet (TAILLE_MAX) et matrice (compat.LIMITE_FICHIER) : ces deux routes comptent elles-mêmes
socle.envois |= {"/api/v1/uploads": None, "/api/v1/matrices": None}


def reglages() -> dict:
    v = socle.stock.reglage("kuvago_reglages") or {}
    try:
        return surveillance.valider_reglages(v)
    except ValueError:
        return dict(surveillance.REGLAGES_DEFAUT)


def _ecrire_reglages(v: dict) -> None:
    socle.stock.poser("kuvago_reglages", surveillance.valider_reglages(v))


def _affaiblit(avant: dict, nouveaux: dict) -> bool:
    """Réglage de sécurité affaibli : quatre yeux coupés, paquets à signature embarquée admis, compatibilité inconnue
    plus bloquée."""
    return bool((avant.get("quatre_yeux") and not nouveaux.get("quatre_yeux")) or
                (not avant.get("accepter_signature_embarquee") and nouveaux.get("accepter_signature_embarquee")) or
                (avant.get("compat_inconnue") == "bloquer" and nouveaux.get("compat_inconnue") != "bloquer"))


def _ecrire_reglages_config(v: dict) -> None:
    """Section « settings » du fichier de configuration du socle (import, retour à une révision) : un réglage de
    sécurité affaibli y est refusé — il passe seulement par PUT /api/v1/settings, avec la ré-authentification de
    kuvago (jeton d'API refusé, OIDC / AD / compte local). Revue 0.0.1 KV-APP-01 : Config.appliquer / defaire ne
    ré-authentifient que les comptes locaux, un jeton d'API administrateur coupait les quatre yeux."""
    if isinstance(v, dict) and _affaiblit(reglages(), v):
        raise messages.refus(403, "reglages.affaibli", "réglage de sécurité affaibli : le changer dans Réglages "
                                                       "(ré-authentification), pas par le fichier de configuration")
    _ecrire_reglages(v)


depot = Depot(base, DONNEES / "paquets", reglages)
inventaire = Inventaire(base, coffre, reglages)
_executions: dict[int, threading.Thread] = {}
_relances: set[int] = set()
_verrou_exec = threading.Lock()


def _alerter(cle: str, params: dict) -> None:
    log.warning("alerte %s %s", cle, params)
    try:
        socle.alertes.tour()                     # problème enregistré et e-mail envoyé tout de suite
    except Exception:  # noqa: BLE001 - l'alerte repart au tour suivant de la boucle du socle
        log.exception("alerte %s non envoyée", cle)


def contexte_execution() -> Contexte:
    return Contexte(base=base, depot=depot, fabrique_bmc=inventaire.pilote_bmc,
                    fabrique_hyperviseur=inventaire.pilote_hyperviseur, alerter=_alerter)


def lancer_execution(pid: int) -> None:
    """Un fil par plan en cours ; jamais deux fils pour le même plan. Demande reçue pendant que le fil d'avant finit
    (reprise juste après une pause) : ce fil refait un déroulé avant de s'arrêter (revue 0.0.1 KV-APP-10)."""
    with _verrou_exec:
        if pid in _executions:
            _relances.add(pid)
            return

        # ouvert ici, avant le retour à l'appelant : aucun instant où le plan est « en cours » sans être annoncé
        fermer = travaux.ouvrir("plan")

        def run():
            try:
                while True:
                    try:
                        Execution(dataclasses.replace(contexte_execution(), avance=fermer.avance), pid).derouler()
                    except Exception:  # noqa: BLE001
                        log.exception("exécution du plan %s", pid)
                        base.ecrire("UPDATE plans SET etat='arrete', erreur_cle='plan.erreur', erreur=?, fin=? WHERE "
                                    "id=? AND etat='en_cours'",
                                    ("erreur inattendue de l'exécution", maintenant(), pid))
                    with _verrou_exec:
                        if pid not in _relances:
                            _executions.pop(pid, None)
                            return
                        _relances.discard(pid)
            finally:
                with _verrou_exec:                          # même après une erreur de la base
                    if _executions.get(pid) is threading.current_thread():
                        _executions.pop(pid)
                        _relances.discard(pid)
                fermer()                                    # le redémarrage de l'appliance l'attendait
        t = threading.Thread(target=run, name=f"kuvago-plan-{pid}", daemon=True)
        _executions[pid] = t
        try:
            t.start()
        except BaseException:
            _executions.pop(pid, None)
            fermer()
            raise


def _viseur():
    """Appliance : validations signées par le moteur root (kuvago_socle, action plan_viser) ; None ailleurs."""
    chemin = scelles.socket_moteur("kuvago")
    return (lambda texte, visa=None: scelles.appeler(chemin, "plan_viser", texte=texte, visa=visa)) if chemin else None


plans = Plans(base, depot, reglages, lancer_execution, _viseur())

socle.config.section("settings", reglages, _ecrire_reglages_config, surveillance.SCHEMA_REGLAGES)
socle.alertes.verifier = lambda: surveillance.problemes(base, reglages())
socle.alertes.rapport_texte = lambda langue: surveillance.rapport(base, reglages(), langue)
socle.ports = lambda: lire_ports_js(STATIC / "ports-data.js")
socle.publiques |= {"/api/v1/health"}
socle.regles += [
    (("POST",), "/api/v1/inventory", "operator"),     # relire un serveur (BMC + hôte), lecture seule
    (("POST",), "/api/v1/proposals", "operator"),     # essai à blanc, proposer un plan ou un retour arrière, annuler
    (("POST",), "/api/v1/plans-stop", "operator"),    # arrêter un plan (aucun nouveau serveur ne démarre)
]


def _decrire(racine: Path) -> list:
    """Aperçu d'une sauvegarde (.kbak) : contenu de kuvago.sqlite (les fichiers des paquets ne sont pas sauvegardés :
    ils se retéléchargent chez le constructeur, leurs empreintes sont dans la base)."""
    import sqlite3
    f = racine / "kuvago.sqlite"
    if not f.is_file():
        return []
    c = sqlite3.connect(f"file:{f}?mode=ro", uri=True)
    try:
        return [(fr, en, c.execute(f"SELECT count(*) FROM {t}").fetchone()[0])
                for t, fr, en in (("cibles", "Cibles", "Targets"), ("serveurs", "Serveurs", "Servers"),
                                  ("paquets", "Paquets (empreintes)", "Packages (hashes)"),
                                  ("cles", "Clés de signature", "Signing keys"), ("matrices", "Matrices", "Matrices"),
                                  ("plans", "Plans", "Plans"))]
    except sqlite3.Error:
        return []
    finally:
        c.close()


socle.sauvegarde.decrire = _decrire
socle.sauvegarde.exclure += list(EXCLUS_SAUVEGARDE)
depot.nettoyer_orphelins()


def _durcissement() -> list[dict]:
    return [{"id": "kuvago_coffre", "etat": "ok", "titre_fr": "Identifiants chiffrés", "titre_en": "Encrypted credentials",
             "detail_fr": "mots de passe et jetons des BMC et des hyperviseurs : AES-256-GCM",
             "detail_en": "BMC and hypervisor passwords and tokens: AES-256-GCM"},
            {"id": "kuvago_identite", "etat": "ok", "titre_fr": "Connexions aux équipements vérifiées",
             "titre_en": "Verified device connections",
             "detail_fr": "certificat approuvé avant tout envoi d'identifiant, recontrôlé après le redémarrage d'un BMC",
             "detail_en": "approved certificate before any credential is sent, checked again after a BMC restart"},
            {"id": "kuvago_validation", "etat": "ok", "titre_fr": "Aucune mise à jour sans validation",
             "titre_en": "No update without approval",
             "detail_fr": "aperçu scellé, nom du plan retapé, ré-authentification d'un administrateur",
             "detail_en": "sealed preview, plan name typed again, administrator re-authentication"},
            {"id": "kuvago_paquets", "etat": "ok" if not reglages()["accepter_signature_embarquee"] else "warn",
             "titre_fr": "Paquets vérifiés", "titre_en": "Verified packages",
             "detail_fr": "SHA-256 égale à l'empreinte publiée, signature OpenPGP vérifiée"
                          + ("" if not reglages()["accepter_signature_embarquee"]
                             else " ; paquets à signature embarquée seule admis (réglage)"),
             "detail_en": "SHA-256 equal to the published hash, OpenPGP signature verified"
                          + ("" if not reglages()["accepter_signature_embarquee"]
                             else "; embedded-signature-only packages allowed (setting)")}]


socle.securite.durcissement = _durcissement


# ---------------------------------------------------------------------------------------------- tâches de fond
def tour() -> None:
    if travaux.en_pause():               # mise à jour en train d'être mise en service : au tour suivant
        return
    for pid in plans.a_lancer():
        p = base.un("SELECT valideur FROM plans WHERE id=?", (pid,))
        try:
            plans.lancer(pid, (p or {}).get("valideur") or "planification", auto=True)
        except ErreurPlan as e:
            log.warning("plan %s planifié non lancé : %s", pid, e.detail)
    inventaire.lire_dues()
    depot_nettoyer()


async def boucle():
    await asyncio.sleep(30)
    while True:
        try:
            await asyncio.to_thread(tour)
        except Exception:
            log.exception("tour de fond en échec")
        await asyncio.sleep(60)


def reprendre_au_demarrage() -> None:
    """Service redémarré pendant un plan : le plan passe en pause « redémarrage » ; un administrateur le reprend
    (chaque serveur repart de sa dernière étape finie, les paquets déjà installés ne sont pas renvoyés)."""
    for p in base.lire("SELECT id FROM plans WHERE etat='en_cours'"):
        base.ecrire("UPDATE plans SET etat='pause', attente='redemarrage', modifie=? WHERE id=?", (maintenant(), p["id"]))
        base.ecrire("INSERT INTO journal (plan_id, t, serveur, niveau, etape, message) VALUES (?,?,?,?,?,?)",
                    (p["id"], maintenant(), "", "avert", "", "service kuvago redémarré pendant le plan : pause, à "
                                                             "reprendre par un administrateur"))


@asynccontextmanager
async def lifespan(_app):
    socle.demarre = time.time()
    # ici et pas à l'import : kuvago-ctl importe ce module pendant que le service tourne
    travaux.demarrer(DONNEES, "kuvago")
    reprendre_au_demarrage()
    log.info("kuvago %s : %d connecteur(s)", VERSION, len(TYPES))
    app.state.taches = taches = [asyncio.create_task(x) for x in (
        sante_service.relancee(socle.maj.boucle), socle.alertes.boucle(), socle.sauvegarde.boucle(), sante_service.relancee(socle.securite.boucle), sante_service.relancee(socle.coupure.boucle), boucle())]
    yield
    for t in taches:
        t.cancel()


travaux.suivre_sauvegarde(socle.sauvegarde)
app = FastAPI(title="kuvago", version=VERSION, docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
socle.installer(app)

from ksocle.appliance.page import installer as installer_immuable  # noqa: E402

immuable = installer_immuable(app, socle, "kuvago")
installer_cache(app, prefixes=("/api/",), pages=(), valeur="no-store")
installer_cache(app, prefixes=("/",), pages=())


# Gestes d'administration réservés à une personne : depuis ksocle 0.5.2 le garde du socle refuse les jetons d'API sur
# l'accès (comptes, rôles, jetons, OIDC / AD), la sauvegarde de l'application, l'import et l'export avec secrets de la
# configuration, les réglages de sécurité, des alertes et des mises à jour (revue 0.0.1 KV-ATK-01, KV-ATK-06) ;
# kuvago y ajoute l'administration de son système immuable.
socle.humains.append((("POST", "PUT", "PATCH", "DELETE"), "/api/v1/immuable", False))


@app.middleware("http")
async def hsts(request: Request, suite):
    rep = await suite(request)
    if request.url.scheme == "https":
        rep.headers.setdefault("Strict-Transport-Security", "max-age=31536000")
    return rep


def route(methode: str, *chemins: str):
    def deco(f):
        if inspect.iscoroutinefunction(f):
            @functools.wraps(f)
            async def servi(*a, **k):
                return textes.reponse(await f(*a, **k), messages.CHAMPS_MOTEUR, messages.texte_saisi)
        else:
            @functools.wraps(f)
            def servi(*a, **k):
                return textes.reponse(f(*a, **k), messages.CHAMPS_MOTEUR, messages.texte_saisi)
        for c in chemins:
            app.add_api_route(c, servi, methods=[methode])
        return f
    return deco


def ident(request: Request):
    return request.state.identite


def _ip(request: Request) -> str:
    return request.client.host if request.client else ""


def audit_journal(request: Request, action: str, objet: str = "", detail=None, resultat: str = "ok") -> None:
    i = ident(request)
    socle.audit.ecrire(i.utilisateur if i else "?", i.methode if i else "", action, objet, detail, resultat,
                       _ip(request))


async def lire_borne(request: Request, maxi: int, cle: str, taille: str) -> bytes:
    lg = request.headers.get("content-length", "")
    if lg.isdigit() and int(lg) > maxi:
        raise messages.refus(413, cle, max=taille)
    morceaux, n = [], 0
    async for m in request.stream():
        n += len(m)
        if n > maxi:
            raise messages.refus(413, cle, max=taille)
        morceaux.append(m)
    return b"".join(morceaux)


async def corps(request: Request) -> dict:
    brut = await lire_borne(request, MAX_CORPS, "kv.trop_gros", "2 Mio")
    if not brut:
        return {}
    try:
        d = json.loads(brut)
    except (ValueError, RecursionError):
        raise messages.refus(400, "kv.invalide", "JSON illisible") from None
    if not isinstance(d, dict):
        raise messages.refus(400, "kv.invalide", "objet JSON attendu")
    return d


def th(f, *a, **k):
    return asyncio.to_thread(f, *a, **k)


def _err(e: Exception, code: int = 422):
    cle = getattr(e, "cle", "kv.invalide")
    return messages.refus(code, cle, getattr(e, "detail", str(e)))


def _entier(v, quoi: str, mini: int, maxi: int) -> int:
    try:
        n = int(v)
    except (TypeError, ValueError):
        raise messages.refus(400, "kv.invalide", f"{quoi} : entier") from None
    if isinstance(v, bool) or not mini <= n <= maxi:
        raise messages.refus(400, "kv.invalide", f"{quoi} : {mini} à {maxi}")
    return n


def _reauth(request: Request, valeur) -> None:
    """Ré-authentification avant un geste sensible (valider, lancer, reprendre un plan ; couper les quatre yeux ;
    accepter les paquets à signature embarquée) : jeton d'API refusé (une personne exigée, message propre aux plans),
    puis celle du socle (ksocle >= 0.5.2, `Acces.reauth`) : compte local par mot de passe ou code TOTP, compte AD par
    liaison LDAP, OIDC par nouvelle connexion chez le fournisseur, passerelle refusée sauf
    KUVAGO_REAUTH_PASSERELLE=1 (ce réglage ne vaut jamais pour un plan : `_refuser_passerelle_plan`) ; essais freinés
    et comptés."""
    i = ident(request)
    if i.methode == "jeton":
        raise messages.refus(403, "plan.humain_requis")
    socle.acces.reauth(i, valeur, request.cookies, _ip(request))


def _refuser_passerelle_plan(request: Request) -> None:
    """Valider, lancer ou reprendre un plan par la passerelle d'authentification : TOUJOURS refusé (403
    plan.passerelle), même avec KUVAGO_REAUTH_PASSERELLE=1. La passerelle ne sait pas redonner une preuve d'identité
    et un Remote-User mal filtré rendrait les quatre yeux falsifiables ; ces gestes exigent une session locale, AD ou
    OIDC ré-authentifiée (décision du 2026-12-28, KV-ATK-02)."""
    if ident(request).methode == "passerelle":
        raise messages.refus(403, "plan.passerelle")


# ---------------------------------------------------------------------------------------------- santé
@route("GET", "/api/v1/health")
def sante():
    return sante_service.reponse({"version": VERSION, "appli": "kuvago"},
                                 [lambda: base.un("SELECT count(*) AS n FROM cibles"), lambda: socle.stock.reglage("oidc")],
                                 getattr(app.state, "taches", ()), garde=socle.garde)


@route("GET", "/api/v1/types")
def types():
    return {"cibles": [{"id": k, "role": r, "port": p, "libelle": TYPES[k].libelle} for k, (r, p) in
                       TYPES_CIBLES.items()],
            "familles": list(vagues.ORDRE_FAMILLES), "constructeurs": ["dell", "hpe", "lenovo", "autre"],
            "etapes": {k: {"fr": fr, "en": en} for k, (fr, en) in vagues.LIBELLES.items()},
            "hyperviseurs": list(compat.HYPERVISEURS), "confirmations": list(vagues.CONFIRMATIONS),
            "reglages_plan": {k: {"defaut": d, "min": a, "max": b} for k, (d, a, b) in vagues.REGLAGES_PLAN.items()},
            "taille_max_paquet": TAILLE_MAX}


# ---------------------------------------------------------------------------------------------- tableau de bord
@route("GET", "/api/v1/dashboard")
def tableau():
    tot = surveillance.totaux(base)
    par_constructeur = base.lire("SELECT constructeur, count(*) AS n FROM serveurs WHERE actif=1 GROUP BY constructeur")
    familles = base.lire("SELECT famille, count(*) AS n FROM composants GROUP BY famille")
    retard = _a_mettre_a_jour()
    return {"totaux": tot, "constructeurs": par_constructeur, "familles": familles, "en_retard": retard,
            "plans": base.lire("SELECT id, nom, nature, etat, vague_courante, attente, demandeur, debut, fin, modifie "
                               "FROM plans ORDER BY modifie DESC LIMIT 10"),
            "problemes": surveillance.problemes(base, reglages())}


def _a_mettre_a_jour() -> list[dict]:
    """Composants dont une version plus récente est au dépôt (même constructeur, famille, modèle visé)."""
    from .paquets import comparer
    paquets = depot.liste()
    out = []
    for s in base.lire("SELECT * FROM serveurs WHERE actif=1"):
        comps = base.lire("SELECT * FROM composants WHERE serveur_id=?", (s["id"],))
        for p in paquets:
            for c in vagues.composants_vises(s, comps, p):
                if comparer(p["version"], c["version"]) > 0:
                    out.append({"serveur": s["nom"], "serveur_id": s["id"], "composant": c["nom"],
                                "famille": c["famille"], "actuelle": c["version"], "disponible": p["version"],
                                "paquet": p["id"]})
    return out[:500]


# ---------------------------------------------------------------------------------------------- cibles
def _cible_publique(c: dict) -> dict:
    d = {k: v for k, v in c.items() if k != "secret"}
    d["options"] = dj(c.get("options"), {})
    d["identifiants"] = bool(c.get("secret"))
    return d


def _valider_hote(h: str) -> str:
    h = (h or "").strip()
    try:
        return str(ipaddress.ip_address(h.strip("[]")))
    except ValueError:
        pass
    if not HOTE_RE.match(h) or ".." in h:
        raise messages.refus(400, "kv.invalide", "nom d'hôte ou adresse IP invalide")
    return h.lower()


def _valider_cible(d: dict, ancienne: dict | None = None) -> dict:
    a = ancienne or {}
    nom = str(d.get("nom", a.get("nom", ""))).strip()
    if not 1 <= len(nom) <= 80 or any(ord(ch) < 32 for ch in nom):
        raise messages.refus(400, "kv.invalide", "nom : 1 à 80 caractères")
    typ = d.get("type", a.get("type", ""))
    if typ not in TYPES_CIBLES:
        raise messages.refus(400, "kv.invalide", f"type : {', '.join(TYPES_CIBLES)}")
    hote = _valider_hote(d.get("hote", a.get("hote", "")))
    port = d.get("port", a.get("port"))
    port = None if port in ("", None) else _entier(port, "port", 1, 65535)
    verification = d.get("verification", a.get("verification", "epingle"))
    if verification not in ("epingle", "autorite"):
        raise messages.refus(400, "kv.invalide", "vérification : epingle ou autorite")
    autorites_pem = d.get("autorites_pem", a.get("autorites_pem")) or None
    if autorites_pem is not None:
        if not isinstance(autorites_pem, str) or len(autorites_pem) > 200_000 or \
                "-----BEGIN CERTIFICATE-----" not in autorites_pem:
            raise messages.refus(400, "kv.invalide", "autorites_pem : certificats PEM")
        try:
            import ssl
            ssl.create_default_context(cadata=autorites_pem)
        except (ssl.SSLError, ValueError):
            raise messages.refus(400, "certificat", "autorités PEM illisibles") from None
    options = d.get("options", dj(a.get("options"), {})) or {}
    if not isinstance(options, dict) or len(json.dumps(options)) > 4000 or \
            not all(isinstance(k, str) and (v is None or isinstance(v, (str, int, bool))) for k, v in options.items()):
        raise messages.refus(400, "kv.invalide", "options : objet simple de 4 Ko au plus")
    if typ == "redfish" and options.get("auth") not in (None, "", "session", "basic"):
        raise messages.refus(400, "kv.invalide", "auth : session ou basic")
    if typ == "winrm_hyperv" and options.get("winrm_auth") not in (None, "", "negotiate", "ntlm", "kerberos"):
        raise messages.refus(400, "kv.invalide", "winrm_auth : negotiate, ntlm ou kerberos")
    if typ == "winrm_hyperv" and options.get("winrm_auth") == "kerberos":
        from .connecteurs.winrm_hyperv import kerberos_disponible
        if not kerberos_disponible():
            raise messages.refus(400, "kv.invalide", "winrm_auth : Kerberos non disponible sur ce système")
    return {"nom": nom, "type": typ, "role": TYPES_CIBLES[typ][0], "hote": hote, "port": port,
            "verification": verification, "autorites_pem": autorites_pem, "options": j(options),
            "actif": int(bool(d.get("actif", a.get("actif", True))))}


def _identifiants(d: dict) -> dict | None:
    v = d.get("identifiants")
    if v is None:
        return None
    if not isinstance(v, dict):
        raise messages.refus(400, "kv.invalide", "identifiants : objet")
    propres = {k: str(v[k]) for k in CHAMPS_IDENTIFIANTS if v.get(k)}
    if any(len(x) > 1024 for x in propres.values()):
        raise messages.refus(400, "kv.invalide", "identifiant trop long")
    return propres


def _identite(v: dict, d: dict, ancienne: dict | None = None) -> dict:
    """Empreinte TLS approuvée exigée en mode « epingle » ; changer d'hôte ou de port sans la redonner la redemande."""
    a = ancienne or {}
    meme = (v["hote"], v["port"]) == (a.get("hote"), a.get("port"))
    v["empreinte"] = None
    if v["verification"] == "epingle":
        try:
            v["empreinte"] = normaliser_empreinte(str(d.get("empreinte") or (a.get("empreinte") if meme else "")))
        except ValueError:
            raise messages.refus(400, "kv.identite_requise") from None
    return v


def _cible_engagee(cid: int) -> bool:
    return base.un("SELECT 1 FROM plan_serveurs ps JOIN plans p ON p.id=ps.plan_id JOIN serveurs s ON "
                   "s.id=ps.serveur_id WHERE (s.bmc_id=? OR s.hyperviseur_id=?) AND p.etat IN ('en_cours','pause')",
                   (cid, cid)) is not None


@route("GET", "/api/v1/targets")
def liste_cibles():
    return [_cible_publique(c) for c in base.lire("SELECT * FROM cibles ORDER BY role, nom")]


@route("GET", "/api/v1/targets/{cid}")
def une_cible(cid: int):
    c = base.un("SELECT * FROM cibles WHERE id=?", (cid,))
    if c is None:
        raise messages.introuvable("cible")
    return _cible_publique(c)


@route("POST", "/api/v1/targets/read-identity")
async def relever_identite(request: Request):
    """Certificat TLS présenté par une cible (avant de l'approuver) — aucun identifiant envoyé."""
    d = await corps(request)
    v = _valider_cible({**d, "nom": d.get("nom") or "relevé"})
    quoi = {"type": v["type"], "hote": v["hote"], "port": v["port"]}
    try:
        r = await th(identite.relever_tls, v["hote"], int(v["port"] or TYPES_CIBLES[v["type"]][1]),
                     float(reglages()["delai_connexion_s"]))
    except ErreurConnecteur as e:
        audit_journal(request, "target.read_identity", v["hote"], quoi | {"erreur": e.cle}, "echec")
        raise _err(e, 502) from None
    audit_journal(request, "target.read_identity", v["hote"], quoi)
    return r


@route("POST", "/api/v1/targets")
async def creer_cible(request: Request):
    d = await corps(request)
    v = _identite(_valider_cible(d), d)
    if base.un("SELECT 1 FROM cibles WHERE nom=?", (v["nom"],)):
        raise messages.refus(409, "kv.existe", quoi=v["nom"])
    ids = _identifiants(d)
    t = maintenant()
    cols = list(v) + ["cree", "modifie"]
    with base.transaction() as cx:
        cid = cx.execute(f"INSERT INTO cibles ({','.join(cols)}) VALUES ({','.join('?' * len(cols))})",
                         (*v.values(), t, t)).lastrowid
        if ids:
            cx.execute("UPDATE cibles SET secret=? WHERE id=?", (coffre.chiffrer(ids, f"cibles:secret:{cid}"), cid))
    audit_journal(request, "target.create", v["nom"], {"type": v["type"], "hote": v["hote"], "port": v["port"]})
    return une_cible(cid)


@route("PUT", "/api/v1/targets/{cid}")
async def modifier_cible(cid: int, request: Request):
    a = base.un("SELECT * FROM cibles WHERE id=?", (cid,))
    if a is None:
        raise messages.introuvable("cible")
    d = await corps(request)
    if "type" in d and d["type"] != a["type"]:
        raise messages.refus(400, "kv.invalide", "le type d'une cible ne change pas (en créer une autre)")
    v = _identite(_valider_cible(d, a), d, a)
    # cible d'un serveur engagé dans un plan en cours ou en pause : seule l'empreinte change (certificat du BMC
    # réapprouvé après sa mise à jour) ; repointer ou désactiver la cible laisserait un hôte en maintenance
    # (revue 0.0.1 KV-APP-06)
    if _cible_engagee(cid) and any(v[k] != a[k] for k in ("hote", "port", "verification", "autorites_pem", "options",
                                                           "actif")):
        raise messages.refus(409, "kv.en_cours", "cible d'un serveur dans un plan en cours : seule l'empreinte change")
    if v["nom"] != a["nom"] and base.un("SELECT 1 FROM cibles WHERE nom=? AND id<>?", (v["nom"], cid)):
        raise messages.refus(409, "kv.existe", quoi=v["nom"])
    ids = _identifiants(d)
    # identifiants liés à l'équipement approuvé : changer d'hôte, de port ou de confiance les efface, sauf s'ils sont
    # redonnés dans la même requête (repris de kartovia, revue 0.0.1 KL-APP-01)
    confiance = (v["hote"], v["port"], v["verification"], v["empreinte"], v["autorites_pem"]) != \
        (a["hote"], a["port"], a["verification"], a["empreinte"], a["autorites_pem"])
    chiffre_ids = coffre.chiffrer(ids, f"cibles:secret:{cid}") if ids else (None if confiance else a["secret"])
    sets = ", ".join(f"{k}=?" for k in v)
    with base.transaction() as cx:
        cx.execute(f"UPDATE cibles SET {sets}, secret=?, etat=CASE WHEN ? THEN 'jamais' ELSE etat END, modifie=? "
                   "WHERE id=?", (*v.values(), chiffre_ids, int(confiance), maintenant(), cid))
    audit_journal(request, "target.update", v["nom"], {"identite_changee": confiance,
                                                       "identifiants_changes": ids is not None,
                                                       "identifiants_effaces": confiance and not ids and
                                                       a["secret"] is not None,
                                                       "empreinte": v["empreinte"]})
    return une_cible(cid)


@route("DELETE", "/api/v1/targets/{cid}")
def supprimer_cible(cid: int, request: Request):
    a = base.un("SELECT nom FROM cibles WHERE id=?", (cid,))
    if a is None:
        raise messages.introuvable("cible")
    if base.un("SELECT 1 FROM serveurs WHERE bmc_id=? OR hyperviseur_id=?", (cid, cid)):
        raise messages.refus(409, "kv.utilise", "cible d'un serveur : supprimer le serveur ou l'en détacher d'abord")
    base.ecrire("DELETE FROM cibles WHERE id=?", (cid,))
    audit_journal(request, "target.delete", a["nom"])
    return {"ok": True}


# ---------------------------------------------------------------------------------------------- serveurs
def _serveur_public(s: dict) -> dict:
    s = dict(s)
    s["maj"] = dj(s.get("maj"), {})
    s["hyperviseur_etat"] = dj(s.get("hyperviseur_etat"), {})
    s["composants"] = base.lire("SELECT ref, nom, famille, version, software_id, modifiable, precedente, vu FROM "
                                "composants WHERE serveur_id=? ORDER BY famille, nom", (s["id"],))
    return s


def _valider_serveur(d: dict, a: dict | None = None) -> dict:
    a = a or {}
    nom = str(d.get("nom", a.get("nom", ""))).strip()
    if not 1 <= len(nom) <= 80 or any(ord(c) < 32 for c in nom):
        raise messages.refus(400, "kv.invalide", "nom : 1 à 80 caractères")
    bmc = _entier(d.get("bmc_id", a.get("bmc_id")), "bmc_id", 1, 2**62)
    cb = base.un("SELECT role FROM cibles WHERE id=?", (bmc,))
    if cb is None or cb["role"] != "bmc":
        raise messages.refus(400, "kv.invalide", "bmc_id : une cible de type BMC Redfish")
    hv = d.get("hyperviseur_id", a.get("hyperviseur_id"))
    forme, refus_noeud = NOEUD_RE, "noeud : nom d'hôte (lettres, chiffres, . _ -)"
    if hv in ("", None):
        hv = None
    else:
        hv = _entier(hv, "hyperviseur_id", 1, 2**62)
        ch = base.un("SELECT role, type FROM cibles WHERE id=?", (hv,))
        if ch is None or ch["role"] != "hyperviseur":
            raise messages.refus(400, "kv.invalide", "hyperviseur_id : une cible hyperviseur")
        if ch["type"] in NOEUDS:                  # même règle que le pilote, dite à la saisie (revue 0.0.1 KV-APP-09)
            forme, refus_noeud = NOEUDS[ch["type"]], "noeud : nom d'hôte (nom court : lettres, chiffres, -)"
    noeud = str(d.get("noeud", a.get("noeud", "")) or "").strip()
    if noeud and not forme.fullmatch(noeud):
        raise messages.refus(400, "kv.invalide", refus_noeud)
    if hv and not noeud:
        raise messages.refus(400, "kv.invalide", "noeud : nom de l'hôte dans l'hyperviseur requis")
    groupe = str(d.get("groupe", a.get("groupe", "")) or "").strip()
    if len(groupe) > 80 or any(ord(c) < 32 for c in groupe):
        raise messages.refus(400, "kv.invalide", "groupe : 80 caractères au plus")
    notes = str(d.get("notes", a.get("notes", "")) or "")[:2000]
    return {"nom": nom, "bmc_id": bmc, "hyperviseur_id": hv, "noeud": noeud, "groupe": groupe, "notes": notes,
            "actif": int(bool(d.get("actif", a.get("actif", True))))}


@route("GET", "/api/v1/servers")
def liste_serveurs():
    return [_serveur_public(s) for s in base.lire("SELECT * FROM serveurs ORDER BY groupe, nom")]


@route("GET", "/api/v1/servers/{sid}")
def un_serveur(sid: int):
    s = base.un("SELECT * FROM serveurs WHERE id=?", (sid,))
    if s is None:
        raise messages.introuvable("serveur")
    return _serveur_public(s)


@route("POST", "/api/v1/servers")
async def creer_serveur(request: Request):
    d = await corps(request)
    v = _valider_serveur(d)
    if base.un("SELECT 1 FROM serveurs WHERE nom=?", (v["nom"],)):
        raise messages.refus(409, "kv.existe", quoi=v["nom"])
    cols = list(v) + ["cree"]
    sid = base.ecrire(f"INSERT INTO serveurs ({','.join(cols)}) VALUES ({','.join('?' * len(cols))})",
                      (*v.values(), maintenant()))
    audit_journal(request, "server.create", v["nom"], {k: v[k] for k in ("bmc_id", "hyperviseur_id", "noeud")})
    return un_serveur(sid)


@route("PUT", "/api/v1/servers/{sid}")
async def modifier_serveur(sid: int, request: Request):
    a = base.un("SELECT * FROM serveurs WHERE id=?", (sid,))
    if a is None:
        raise messages.introuvable("serveur")
    d = await corps(request)
    v = _valider_serveur(d, a)
    if v["nom"] != a["nom"] and base.un("SELECT 1 FROM serveurs WHERE nom=? AND id<>?", (v["nom"], sid)):
        raise messages.refus(409, "kv.existe", quoi=v["nom"])
    if base.un("SELECT 1 FROM plan_serveurs ps JOIN plans p ON p.id=ps.plan_id WHERE ps.serveur_id=? AND p.etat IN "
               "('en_cours','pause')", (sid,)):
        raise messages.refus(409, "kv.en_cours", "serveur dans un plan en cours")
    sets = ", ".join(f"{k}=?" for k in v)
    base.ecrire(f"UPDATE serveurs SET {sets} WHERE id=?", (*v.values(), sid))
    if (v["hyperviseur_id"], v["noeud"]) != (a["hyperviseur_id"], a["noeud"]):
        # hôte changé : l'état relevé de l'ancien hôte (autonome, invités en marche) ne vaut plus
        base.ecrire("UPDATE serveurs SET hyperviseur_etat='{}' WHERE id=?", (sid,))
    audit_journal(request, "server.update", v["nom"], {k: v[k] for k in ("bmc_id", "hyperviseur_id", "noeud",
                                                                           "groupe")})
    return un_serveur(sid)


@route("DELETE", "/api/v1/servers/{sid}")
def supprimer_serveur(sid: int, request: Request):
    a = base.un("SELECT nom FROM serveurs WHERE id=?", (sid,))
    if a is None:
        raise messages.introuvable("serveur")
    if base.un("SELECT 1 FROM plan_serveurs WHERE serveur_id=?", (sid,)):
        raise messages.refus(409, "kv.utilise", "serveur présent dans l'historique d'un plan : le désactiver")
    base.ecrire("DELETE FROM serveurs WHERE id=?", (sid,))
    audit_journal(request, "server.delete", a["nom"])
    return {"ok": True}


@route("POST", "/api/v1/inventory/{sid}")
async def relire_serveur(sid: int, request: Request):
    s = base.un("SELECT nom FROM serveurs WHERE id=?", (sid,))
    if s is None:
        raise messages.introuvable("serveur")
    if base.un("SELECT 1 FROM plan_serveurs ps JOIN plans p ON p.id=ps.plan_id WHERE ps.serveur_id=? AND p.etat IN "
               "('en_cours','pause')", (sid,)):
        raise messages.refus(409, "kv.en_cours", "serveur dans un plan en cours")
    try:
        r = await th(inventaire.lire, sid)
    except ErreurConnecteur as e:
        audit_journal(request, "server.inventory", s["nom"], {"erreur": e.cle}, "echec")
        raise _err(e, 502) from None
    audit_journal(request, "server.inventory", s["nom"], r)
    return r


# ---------------------------------------------------------------------------------------------- dépôt des paquets
_receptions: dict[str, dict] = {}
_verrou_rec = threading.Lock()
DUREE_RECEPTION = 3600
# disque de données jamais rempli par des réceptions (bases, coffre, journal d'audit à côté) : réserve gardée libre,
# place relue pendant le flux (envois sans Content-Length, envois parallèles), réceptions en attente plafonnées
# (revue 0.0.1 S2-02)
RESERVE_DISQUE = 1 << 30
RECEPTIONS_MAX = 8
CONTROLE_PLACE = 64 << 20


def depot_nettoyer() -> None:
    t = maintenant()
    with _verrou_rec:
        for k, r in list(_receptions.items()):
            if t - r["t"] > DUREE_RECEPTION:
                _receptions.pop(k, None)
                try:
                    r["fichier"].unlink()
                except OSError:
                    pass
    for f in depot.reception.glob("*.part"):           # restes d'un service arrêté pendant une réception
        try:
            if t - f.stat().st_mtime > DUREE_RECEPTION:
                f.unlink()
        except OSError:
            pass


@route("POST", "/api/v1/uploads")
async def recevoir(request: Request):
    """Fichier d'un paquet reçu en flux (corps brut), empreinte SHA-256 calculée au fil de l'eau, rangé à part
    jusqu'à `POST /api/v1/packages` (une heure au plus)."""
    lg = request.headers.get("content-length", "")
    if lg.isdigit() and int(lg) > TAILLE_MAX:
        raise messages.refus(413, "paquet.trop_gros", max=f"{TAILLE_MAX >> 30} Gio")
    import shutil
    libre = shutil.disk_usage(depot.dossier).free
    if lg.isdigit() and int(lg) > libre - RESERVE_DISQUE:
        raise messages.refus(507, "paquet.disque_plein", "place insuffisante sur le disque de données")
    if len(list(depot.reception.glob("*.part"))) >= RECEPTIONS_MAX:
        raise messages.refus(429, "paquet.receptions", f"{RECEPTIONS_MAX} fichiers reçus en attente au plus : "
                                                       "ranger ou attendre leur expiration")
    f = depot.fichier_temporaire()
    h, n, controle = hashlib.sha256(), 0, 0
    try:
        fd = os.open(f, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as out:
            async for m in request.stream():
                n += len(m)
                if n > TAILLE_MAX:
                    raise messages.refus(413, "paquet.trop_gros", max=f"{TAILLE_MAX >> 30} Gio")
                if n - controle >= CONTROLE_PLACE or controle == 0:
                    controle = n
                    if shutil.disk_usage(depot.dossier).free - len(m) < RESERVE_DISQUE:
                        raise messages.refus(507, "paquet.disque_plein", "place insuffisante sur le disque de données")
                h.update(m)
                await th(out.write, m)
    except BaseException:
        try:
            f.unlink()
        except OSError:
            pass
        raise
    if n == 0:
        f.unlink()
        raise messages.refus(400, "paquet.vide", "fichier vide")
    jeton = secrets_mod.token_urlsafe(24)
    with _verrou_rec:
        _receptions[jeton] = {"fichier": f, "sha256": h.hexdigest(), "taille": n, "t": maintenant(),
                              "auteur": ident(request).utilisateur}
    audit_journal(request, "package.upload", h.hexdigest(), {"taille": n})
    return {"reception": jeton, "sha256": h.hexdigest(), "taille": n}


@route("GET", "/api/v1/packages")
def liste_paquets():
    return depot.liste()


@route("POST", "/api/v1/packages")
async def ranger_paquet(request: Request):
    d = await corps(request)
    with _verrou_rec:
        r = _receptions.pop(str(d.get("reception") or ""), None)
    if r is None or r["auteur"] != ident(request).utilisateur:
        raise messages.refus(404, "paquet.reception", "fichier reçu introuvable ou expiré : l'envoyer de nouveau")
    sig = None
    if d.get("signature"):
        s = d["signature"]
        if not isinstance(s, str) or len(s) > 128 * 1024:
            raise messages.refus(400, "kv.invalide", "signature : texte (armure ou base64)")
        if "-----BEGIN PGP SIGNATURE-----" in s:
            sig = s.encode()
        else:
            try:
                sig = base64.b64decode(s, validate=True)
            except ValueError:
                raise messages.refus(400, "kv.invalide", "signature : armure OpenPGP ou base64") from None
    try:
        p = await th(depot.ajouter, r["fichier"], r["sha256"], r["taille"], d, sig, ident(request).utilisateur)
    except ErreurPaquet as e:
        audit_journal(request, "package.add", r["sha256"], {"erreur": e.cle}, "refus")
        raise _err(e, e.code) from None
    audit_journal(request, "package.add", p["fichier"], {"sha256": p["sha256"], "version": p["version"],
                                                         "signature": p["signature"], "cle": p["signature_cle"]})
    return p


@route("DELETE", "/api/v1/packages/{pid}")
def supprimer_paquet(pid: int, request: Request):
    try:
        p = depot.supprimer(pid)
    except ErreurPaquet as e:
        raise _err(e, e.code) from None
    audit_journal(request, "package.delete", p["fichier"], {"sha256": p["sha256"]})
    return {"ok": True}


# ---------------------------------------------------------------------------------------------- clés
@route("GET", "/api/v1/keys")
def liste_cles():
    return base.lire("SELECT id, constructeur, nom, empreinte, ajoutee_par, cree FROM cles ORDER BY constructeur, nom")


@route("POST", "/api/v1/keys/read")
async def lire_cle(request: Request):
    """Empreinte et identité d'une clé publique, à comparer avec celles publiées par le constructeur (rien n'est
    enregistré)."""
    d = await corps(request)
    try:
        return await th(signature.lire_cle, d.get("armure"))
    except signature.ErreurSignature as e:
        raise _err(e, 400) from None


@route("POST", "/api/v1/keys")
async def ajouter_cle(request: Request):
    d = await corps(request)
    if d.get("constructeur") not in ("dell", "hpe", "lenovo", "autre"):
        raise messages.refus(400, "kv.invalide", "constructeur : dell, hpe, lenovo, autre")
    try:
        info = await th(signature.lire_cle, d.get("armure"))
        vue = signature.normaliser_empreinte(str(d.get("empreinte") or ""))
    except signature.ErreurSignature as e:
        raise _err(e, 400) from None
    if vue != info["empreinte"]:
        raise messages.refus(400, "signature.empreinte_differente",
                             f"empreinte saisie {vue} ≠ empreinte de la clé {info['empreinte']}")
    if base.un("SELECT 1 FROM cles WHERE empreinte=?", (vue,)):
        raise messages.refus(409, "kv.existe", quoi=vue)
    nom = str(d.get("nom") or info["uid"] or vue)[:120]
    base.ecrire("INSERT INTO cles (constructeur, nom, empreinte, armure, ajoutee_par, cree) VALUES (?,?,?,?,?,?)",
                (d["constructeur"], nom, vue, d["armure"], ident(request).utilisateur, maintenant()))
    audit_journal(request, "key.add", nom, {"constructeur": d["constructeur"], "empreinte": vue})
    return {"ok": True, "empreinte": vue}


@route("DELETE", "/api/v1/keys/{kid}")
def supprimer_cle(kid: int, request: Request):
    k = base.un("SELECT nom, empreinte FROM cles WHERE id=?", (kid,))
    if k is None:
        raise messages.introuvable("cle")
    base.ecrire("DELETE FROM cles WHERE id=?", (kid,))
    audit_journal(request, "key.delete", k["nom"], {"empreinte": k["empreinte"]})
    return {"ok": True}


# ---------------------------------------------------------------------------------------------- matrices
@route("GET", "/api/v1/matrices")
def liste_matrices():
    return [m | {"entrees": len(dj(m["entrees"], []))} for m in
            base.lire("SELECT id, nom, source, version, sha256, entrees, importee_par, cree FROM matrices ORDER BY nom")]


@route("GET", "/api/v1/matrices/{mid}")
def une_matrice(mid: int):
    m = base.un("SELECT * FROM matrices WHERE id=?", (mid,))
    if m is None:
        raise messages.introuvable("matrice")
    return m | {"entrees": dj(m["entrees"], [])}


@route("POST", "/api/v1/matrices")
async def importer_matrice(request: Request):
    brut = await lire_borne(request, compat.LIMITE_FICHIER, "matrice.trop_gros", "8 Mio")
    try:
        m = compat.lire_matrice(brut)
    except compat.ErreurMatrice as e:
        audit_journal(request, "matrix.import", "", {"erreur": e.cle}, "refus")
        raise _err(e, 400) from None
    ex = base.un("SELECT id FROM matrices WHERE nom=?", (m["nom"],))
    if ex:
        base.ecrire("UPDATE matrices SET source=?, version=?, sha256=?, entrees=?, importee_par=?, cree=? WHERE id=?",
                    (m["source"], m["edition"], m["sha256"], j(m["entrees"]), ident(request).utilisateur,
                     maintenant(), ex["id"]))
    else:
        base.ecrire("INSERT INTO matrices (nom, source, version, sha256, entrees, importee_par, cree) VALUES "
                    "(?,?,?,?,?,?,?)", (m["nom"], m["source"], m["edition"], m["sha256"], j(m["entrees"]),
                                        ident(request).utilisateur, maintenant()))
    audit_journal(request, "matrix.import", m["nom"], {"entrees": len(m["entrees"]), "sha256": m["sha256"]})
    return {"ok": True, "nom": m["nom"], "entrees": len(m["entrees"])}


@route("DELETE", "/api/v1/matrices/{mid}")
def supprimer_matrice(mid: int, request: Request):
    m = base.un("SELECT nom FROM matrices WHERE id=?", (mid,))
    if m is None:
        raise messages.introuvable("matrice")
    base.ecrire("DELETE FROM matrices WHERE id=?", (mid,))
    audit_journal(request, "matrix.delete", m["nom"])
    return {"ok": True}


# ---------------------------------------------------------------------------------------------- plans
@route("GET", "/api/v1/plans")
def liste_plans(etat: str = ""):
    sql, a = "SELECT id, nom, nature, origine_id, etat, demandeur, valideur, lance_par, debut, fin, vague_courante, " \
             "attente, erreur_cle, erreur, cree, modifie, sceau FROM plans", []
    if etat:
        if etat not in vagues.ETATS_PLAN:
            raise messages.refus(400, "kv.invalide", "état inconnu")
        sql += " WHERE etat=?"
        a.append(etat)
    return base.lire(sql + " ORDER BY id DESC LIMIT 500", a)


@route("GET", "/api/v1/plans/{pid}")
def un_plan(pid: int):
    try:
        return plans.lire(pid)
    except ErreurPlan as e:
        raise _err(e, e.code) from None


@route("GET", "/api/v1/plans/{pid}/journal")
def journal_plan(pid: int, apres: int = 0):
    if base.un("SELECT 1 FROM plans WHERE id=?", (pid,)) is None:
        raise messages.introuvable("plan")
    return plans.journal(pid, max(0, int(apres)))


@route("POST", "/api/v1/proposals/preview")
async def essai(request: Request):
    """Essai à blanc : vagues, actions, contrôles et compatibilité calculés, rien n'est enregistré."""
    d = await corps(request)
    try:
        return await th(plans.essai, d)
    except ErreurPlan as e:
        raise _err(e, e.code) from None


@route("POST", "/api/v1/proposals")
async def proposer(request: Request):
    d = await corps(request)
    try:
        p = await th(plans.proposer, d, ident(request).utilisateur)
    except ErreurPlan as e:
        raise _err(e, e.code) from None
    audit_journal(request, "plan.propose", p["nom"], {"id": p["id"], "sceau": p["sceau"],
                                                      "serveurs": p["apercu"]["totaux"]["serveurs"]})
    return p


@route("POST", "/api/v1/proposals/{pid}/rollback")
async def proposer_retour(pid: int, request: Request):
    try:
        p = await th(plans.proposer_retour, pid, ident(request).utilisateur)
    except ErreurPlan as e:
        raise _err(e, e.code) from None
    audit_journal(request, "plan.propose_rollback", p["nom"], {"id": p["id"], "origine": pid, "sceau": p["sceau"]})
    return p


@route("POST", "/api/v1/proposals/{pid}/cancel")
async def annuler(pid: int, request: Request):
    i = ident(request)
    try:
        p = await th(plans.annuler, pid, i.utilisateur, i.au_moins("admin"))
    except ErreurPlan as e:
        raise _err(e, e.code) from None
    audit_journal(request, "plan.cancel", p["nom"], {"id": pid})
    return p


@route("POST", "/api/v1/plans-stop/{pid}")
async def arreter(pid: int, request: Request):
    try:
        p = await th(plans.arreter, pid, ident(request).utilisateur)
    except ErreurPlan as e:
        raise _err(e, e.code) from None
    audit_journal(request, "plan.stop", p["nom"], {"id": pid})
    return p


async def _geste(request: Request, pid: int, action: str):
    d = await corps(request)
    i = ident(request)
    try:
        if action in ("approve", "launch", "resume"):
            try:
                _refuser_passerelle_plan(request)
                _reauth(request, d.get("reauth"))
            except Refus:
                audit_journal(request, f"plan.{action}", str(pid), None, "refus")
                raise
        if action == "approve":
            p = await th(plans.valider, pid, i.utilisateur, d.get("sceau"), d.get("confirmation"))
        elif action == "launch":
            p = await th(plans.lancer, pid, i.utilisateur)
        elif action == "resume":
            p = await th(plans.reprendre, pid, i.utilisateur)
        else:
            p = await th(plans.refuser, pid, i.utilisateur, str(d.get("motif", "")))
    except ErreurPlan as e:
        audit_journal(request, f"plan.{action}", str(pid), {"cle": e.cle}, "refus")
        raise _err(e, e.code) from None
    audit_journal(request, f"plan.{action}", p["nom"], {"id": pid, "etat": p["etat"], "sceau": p["sceau"]})
    return p


@route("POST", "/api/v1/plans/{pid}/approve")
async def valider(pid: int, request: Request):
    return await _geste(request, pid, "approve")


@route("POST", "/api/v1/plans/{pid}/launch")
async def lancer(pid: int, request: Request):
    return await _geste(request, pid, "launch")


@route("POST", "/api/v1/plans/{pid}/resume")
async def reprendre(pid: int, request: Request):
    return await _geste(request, pid, "resume")


@route("POST", "/api/v1/plans/{pid}/reject")
async def refuser(pid: int, request: Request):
    return await _geste(request, pid, "reject")


# ---------------------------------------------------------------------------------------------- réglages
@route("GET", "/api/v1/settings")
def lire_reglages():
    return reglages()


@route("PUT", "/api/v1/settings")
async def poser_reglages(request: Request):
    d = await corps(request)
    reauth = d.pop("reauth", None)
    avant = reglages()
    nouveaux = avant | d
    affaiblit = _affaiblit(avant, nouveaux)
    if affaiblit:
        _reauth(request, reauth)            # réglage de sécurité affaibli : ré-authentification, journalisé à part
    try:
        _ecrire_reglages(nouveaux)
    except ValueError as e:
        raise messages.refus(400, "reglages", str(e)) from None
    if affaiblit:
        audit_journal(request, "settings.security_weakened", "", {k: nouveaux[k] for k in
                                                                  ("quatre_yeux", "accepter_signature_embarquee",
                                                                   "compat_inconnue")})
    audit_journal(request, "settings.update", "", d)
    return lire_reglages()


# ---------------------------------------------------------------------------------------------- erreurs
@app.exception_handler(ErreurCoffre)
async def erreur_coffre(request: Request, e: ErreurCoffre):
    log.error("coffre : %s", e)
    r = messages.refus(500, "coffre", str(e))
    from ksocle.admin.routes import LANGUE
    return JSONResponse(r.corps(LANGUE.get()), status_code=500)


@app.exception_handler(OverflowError)
async def erreur_entier(request: Request, e: OverflowError):
    r = messages.refus(400, "kv.invalide", "entier hors bornes")
    from ksocle.admin.routes import LANGUE
    return JSONResponse(r.corps(LANGUE.get()), status_code=400)


@app.exception_handler(ErreurConnecteur)
async def erreur_connecteur(request: Request, e: ErreurConnecteur):
    r = _err(e, 502)
    from ksocle.admin.routes import LANGUE
    return JSONResponse(r.corps(LANGUE.get()), status_code=502)


@app.get("/api/{rest:path}")
def api_404(rest: str):
    raise messages.introuvable(rest[:40])


app.mount("/socle", StaticFiles(directory=Path(ksocle.chemin_web()) / "socle"), name="ksocle-socle")
app.mount("/charte", StaticFiles(directory=Path(ksocle.chemin_web()) / "charte"), name="ksocle-charte")


@app.get("/ports-view.js", include_in_schema=False)
def ports_view():
    return FileResponse(Path(ksocle.chemin_web()) / "ports-view.js", media_type="text/javascript")


app.mount("/", StaticFiles(directory=STATIC, html=True, check_dir=False), name="static")
