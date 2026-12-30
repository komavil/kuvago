# SPDX-License-Identifier: AGPL-3.0-or-later
"""Pilote BMC Redfish : inventaire des micrologiciels, envoi d'un paquet, suivi de la tâche, redémarrage, certificat
présenté. Bâti sur le connecteur Redfish copié de kartovia (session X-Auth-Token ou Basic, lecture bornée, liens
contrôlés) ; seules les actions ci-dessous écrivent sur le BMC, et seulement depuis un plan validé (executeur.py).

Sources (DMTF DSP0266 / DSP0268, schémas UpdateService v1.x, Task v1.x, SoftwareInventory v1.x ; détail et
particularités Dell / HPE / Lenovo : docs/etude-technique.md) :
- UpdateService : `MultipartHttpPushUri` (préféré : POST multipart/form-data, partie `UpdateParameters` en JSON
  {Targets, @Redfish.OperationApplyTime} et partie `UpdateFile`), `HttpPushUri` (ancien : corps = le fichier),
  action `#UpdateService.SimpleUpdate` {ImageURI, TransferProtocol, Targets} ; `FirmwareInventory` ;
  `MaxImageSizeBytes` ;
- réponse 202 Accepted + `Location` vers un moniteur de tâche ou une ressource Task (`/redfish/v1/TaskService/Tasks/…`) ;
  Task.TaskState New | Starting | Running | Suspended | Interrupted | Pending | Stopping | Completed | Killed |
  Exception | Service | Cancelling | Cancelled ; TaskStatus OK | Warning | Critical ; PercentComplete ; Messages ;
- SoftwareInventory : Id, Name, Version, Updateable, SoftwareId, Status ; Dell : éléments `Installed-<id>-<v>`,
  `Previous-<id>-<v>` (version précédente gardée par l'iDRAC, rollback par SimpleUpdate dont l'ImageURI est
  l'@odata.id de cet élément), `Available-…` ;
- ComputerSystem.Reset {ResetType} (ResetType@Redfish.AllowableValues).

Le certificat présenté après le redémarrage du BMC est relu par `identite.relever_tls` (aucun identifiant envoyé)."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
from pathlib import Path

from .. import identite
from ..connecteurs import ErreurConnecteur, echeance_collecte
from ..connecteurs._commun import erreur, message_equipement, nettoyer
from ..connecteurs.redfish import RACINE, Redfish, _chemin, _lien, _sous, _texte

T = "redfish"
MAX_INVENTAIRE = 500
DUREE_LECTURE = 300.0
DUREE_ENVOI = 3 * 3600.0
BLOC = 1 << 20
ETATS_EN_COURS = ("New", "Starting", "Running", "Suspended", "Interrupted", "Stopping", "Service", "Cancelling")
ETATS_PROGRAMMES = ("Pending",)
ETATS_ECHEC = ("Killed", "Exception", "Cancelled")
RESETS = ("GracefulRestart", "ForceRestart", "PowerCycle")

# famille d'un élément d'inventaire, d'après son Id et son nom (Dell, HPE, Lenovo, générique)
_FAMILLES = (
    ("bmc", re.compile(r"idrac|integrated dell remote|ilo|\bxcc|xclarity|\bimm\d?|\bbmc\b|manager|lifecycle", re.I)),
    ("bios", re.compile(r"bios|system rom|uefi|\buefi\b|system firmware", re.I)),
    ("cpld", re.compile(r"cpld|fpga|backplane|sps|innovation engine|\bme\b firmware", re.I)),
    ("stockage", re.compile(r"raid|perc|smart ?array|sr ?\d{3}|storage controller|hba|boss|megaraid|nvme controller",
                            re.I)),
    ("nic", re.compile(r"nic|ethernet|network|adapter|broadcom|intel\(r\) ethernet|mellanox|connectx|qlogic|"
                       r"emulex|fibre channel|\bfc\b", re.I)),
    ("disque", re.compile(r"disk|drive|ssd|hdd|\bsas\b|\bsata\b", re.I)),
    ("alimentation", re.compile(r"power ?supply|\bpsu\b|power", re.I)),
)


def famille(ident: str, nom: str) -> str:
    texte = f"{ident} {nom}"
    for f, motif in _FAMILLES:
        if motif.search(texte):
            return f
    return "autre"


def _dell(ident: str):
    """« Installed-25227-6.10.30.00__RAID.Integrated.1-1 » → ("Installed", "25227", "6.10.30.00", suffixe)."""
    m = re.match(r"^(Installed|Previous|Available|Current)-(\d+)-([^_]*)(__.*)?$", ident or "")
    return (m.group(1), m.group(2), m.group(3), m.group(4) or "") if m else None


class PiloteRedfish(Redfish):
    """`cible` : ligne de la table cibles (options décodées) ; `secret` : identifiants déchiffrés ;
    `serveur` : ligne de la table serveurs (systeme, maj)."""

    def __init__(self, cible: dict, secret: dict | None, serveur: dict | None = None, delai: float = 15.0):
        super().__init__(cible, secret)
        self.serveur = serveur or {}
        self.delai = delai

    # ------------------------------------------------------------------ inventaire
    def inventaire(self) -> dict:
        with echeance_collecte(DUREE_LECTURE):
            s = self._ouvrir()
            try:
                return self._inventaire(s)
            finally:
                self._fermer(s)

    def _inventaire(self, s) -> dict:
        racine, _ = self._get(s, f"{RACINE}/", "racine Redfish")
        systemes = self._membres(s, _lien(racine, "Systems") or f"{RACINE}/Systems", "systèmes", 8) or []
        sys_ref = self.serveur.get("systeme") or (systemes[0] if systemes else "")
        sysd = self._un(s, _chemin(sys_ref, "système"), "système") if sys_ref else None
        managers = self._membres(s, _lien(racine, "Managers") or f"{RACINE}/Managers", "contrôleurs", 8) or []
        mgr = self._un(s, managers[0], "contrôleur de gestion") if managers else None
        us_ref = _lien(racine, "UpdateService") or f"{RACINE}/UpdateService"
        us, _ = self._get(s, us_ref, "service de mise à jour", absent_ok=True)
        if us is None:
            raise erreur(T, "sans_maj", "ce BMC n'expose pas de service de mise à jour Redfish (UpdateService)")
        fi_ref = _lien(us, "FirmwareInventory") or f"{us_ref}/FirmwareInventory"
        elements = self._membres(s, fi_ref, "inventaire des micrologiciels", MAX_INVENTAIRE) or []
        brut = []
        for ref in elements:
            d = self._un(s, ref, "élément d'inventaire")
            if not isinstance(d, dict):
                continue
            brut.append((ref, d))
        composants = composants_inventaire(brut)
        fabricant = (_texte(sysd, "Manufacturer") or "") if sysd else ""
        return {
            "systeme": sys_ref, "constructeur": constructeur(fabricant, mgr),
            "fabricant": fabricant, "modele": (_texte(sysd, "Model") or "") if sysd else "",
            "serie": (_texte(sysd, "SerialNumber") or "") if sysd else "",
            "bmc_modele": ((_texte(mgr, "Model") or "") + " " + (_texte(mgr, "FirmwareVersion") or "")).strip()
            if mgr else "",
            "maj": service_maj(us, us_ref), "composants": composants,
        }

    # ------------------------------------------------------------------ envoi
    def envoyer(self, action: dict, fichier: Path | None) -> dict:
        """Une action du plan → tâche Redfish. Paquet : MultipartHttpPushUri, sinon HttpPushUri. Retour à la version
        gardée par le BMC (`precedente_bmc`) : SimpleUpdate avec l'élément Previous-… comme ImageURI."""
        with echeance_collecte(DUREE_ENVOI):
            s = self._ouvrir()
            try:
                us_ref = f"{RACINE}/UpdateService"
                us, _ = self._get(s, us_ref, "service de mise à jour")
                m = service_maj(us, us_ref)
                apply = applique_quand(action, m)
                if action.get("methode") == "precedente_bmc":
                    if not m["simple_update"]:
                        raise erreur(T, "sans_maj", "SimpleUpdate absent : retour à la version précédente impossible")
                    corps = {"ImageURI": _chemin(action["image"], "élément Previous"), "Targets": []}
                    r = s.requete("POST", m["simple_update"], json=corps)
                    return self._tache(r, "SimpleUpdate (version précédente)", "simple", apply)
                if fichier is None:
                    raise erreur(T, "envoi", "fichier du paquet absent")
                attendue = action.get("sha256")
                if not attendue:
                    raise erreur(T, "envoi", "empreinte du paquet absente du plan : rien n'a été envoyé")
                taille = os.path.getsize(fichier)
                if m["taille_max"] and taille > m["taille_max"]:
                    raise erreur(T, "envoi", f"paquet de {taille} octets, le BMC en accepte {m['taille_max']} au plus")
                if m["multipart"]:
                    parametres = {"Targets": action.get("cibles_envoi", [])}
                    if apply:
                        parametres["@Redfish.OperationApplyTime"] = apply
                    entetes, corps, longueur = multipart(parametres, fichier, action.get("fichier") or "paquet.bin",
                                                         attendue)
                    entetes["Content-Length"] = str(longueur)
                    r = s.requete("POST", m["multipart"], entetes=entetes, contenu=corps)
                    return self._tache(r, "envoi multipart", "multipart", apply)
                if m["push"]:
                    r = s.requete("POST", m["push"], entetes={"Content-Type": "application/octet-stream",
                                                              "Content-Length": str(taille)},
                                  contenu=_lire_par_blocs(fichier, attendue, taille))
                    return self._tache(r, "envoi HttpPushUri", "push", apply)
                raise erreur(T, "sans_maj", "ni MultipartHttpPushUri ni HttpPushUri : envoi impossible")
            finally:
                self._fermer(s)

    def _tache(self, r, quoi: str, mode: str, apply: str | None) -> dict:
        if r.code in (401, 403):
            raise erreur(T, "auth_refusee", f"{quoi} : droits refusés (rôle Administrator ou ConfigureComponents)")
        if r.code not in (200, 201, 202, 204):
            raise erreur(T, "envoi", f"{quoi} refusé par le BMC (code HTTP {r.code}) : {message_erreur(r)}")
        tache = None
        loc = r.entetes.get("Location")
        if loc:
            tache = chemin_local(loc, self.base)
        if tache is None and r.corps:
            try:
                d = json.loads(r.corps.decode("utf-8"))
            except (UnicodeDecodeError, ValueError, RecursionError):
                d = None
            if isinstance(d, dict):
                for k in ("@odata.id", "TaskMonitor"):
                    v = d.get(k)
                    if isinstance(v, str) and "/Task" in v:
                        tache = chemin_local(v, self.base)
                        break
        return {"tache": tache, "mode": mode, "programme": apply == "OnReset" and tache is None}

    # ------------------------------------------------------------------ suivi
    def suivre(self, tache: str) -> dict:
        """État d'une tâche. Moniteur de tâche disparu (404 / 410) : la ressource Task est relue (DSP0266, « Task
        monitor » / « Asynchronous operations ») ; tâche passée à un Job (message
        `Update.1.0.OperationTransitionedToJob`) : le Job est suivi (JobState)."""
        with echeance_collecte(DUREE_LECTURE):
            s = self._ouvrir()
            try:
                chemin = _chemin(tache, "tâche")
                r = s.requete("GET", chemin)
                if r.code in (404, 410) and chemin.rstrip("/").endswith("/Monitor"):
                    r = s.requete("GET", chemin.rstrip("/")[:-len("/Monitor")])
                e = etat_tache(r.code, r.corps)
                job = job_transition(r.corps, self.base)
                if job and e["etat"] != "echec":
                    rj = s.requete("GET", job)
                    e = etat_job(rj.code, rj.corps)
            finally:
                self._fermer(s)
        return e

    # ------------------------------------------------------------------ redémarrage
    def redemarrer(self) -> None:
        with echeance_collecte(DUREE_LECTURE):
            s = self._ouvrir()
            try:
                sys_ref = _chemin(self.serveur.get("systeme") or f"{RACINE}/Systems/System.Embedded.1", "système")
                d, _ = self._get(s, sys_ref, "système")
                act = _sous(_sous(d, "Actions"), "#ComputerSystem.Reset")
                cible = act.get("target") if isinstance(act.get("target"), str) else f"{sys_ref}/Actions/" \
                                                                                   "ComputerSystem.Reset"
                permis = act.get("ResetType@Redfish.AllowableValues")
                permis = [x for x in permis if isinstance(x, str)] if isinstance(permis, list) else list(RESETS)
                if d.get("PowerState") == "Off":
                    choix = "On"
                else:
                    choix = next((x for x in RESETS if x in permis), None)
                if choix is None:
                    raise erreur(T, "redemarrage", "aucun type de redémarrage permis par le BMC")
                r = s.requete("POST", _chemin(cible, "action Reset"), json={"ResetType": choix})
                if r.code not in (200, 202, 204):
                    raise erreur(T, "redemarrage", f"redémarrage refusé (code HTTP {r.code}) : {message_erreur(r)}")
            finally:
                self._fermer(s)

    # ------------------------------------------------------------------ identité
    def empreinte_presentee(self) -> str | None:
        """Certificat présenté par le BMC, relevé sans identifiant ; None tant qu'il ne répond pas."""
        try:
            return identite.relever_tls(self.cible["hote"], int(self.cible.get("port") or 443), self.delai)["empreinte"]
        except ErreurConnecteur:
            return None


# ============================================================================================== fonctions pures
def constructeur(fabricant: str, mgr: dict | None) -> str:
    f = (fabricant or "").lower()
    if "dell" in f:
        return "dell"
    if "hpe" in f or "hewlett" in f or f.startswith("hp"):
        return "hpe"
    if "lenovo" in f:
        return "lenovo"
    oem = _sous(mgr or {}, "Oem")
    for k, v in (("Dell", "dell"), ("Hpe", "hpe"), ("Hp", "hpe"), ("Lenovo", "lenovo")):
        if k in oem:
            return v
    return "autre"


def service_maj(us: dict, us_ref: str) -> dict:
    """Ce que le service de mise à jour sait faire : routes d'envoi, SimpleUpdate et ses protocoles, ApplyTime."""
    act = _sous(_sous(us, "Actions"), "#UpdateService.SimpleUpdate")
    protocoles = act.get("TransferProtocol@Redfish.AllowableValues")
    applies = _sous(us, "MultipartHttpPushUriOptions") if isinstance(us.get("MultipartHttpPushUriOptions"), dict) else {}
    support = _sous(us, "@Redfish.OperationApplyTimeSupport") or _sous(act, "@Redfish.OperationApplyTimeSupport")
    valeurs = support.get("SupportedValues") if isinstance(support.get("SupportedValues"), list) else []

    def route(v):
        if not isinstance(v, str) or not v:
            return None
        try:
            return _chemin(v.split("?", 1)[0], "route d'envoi")
        except ErreurConnecteur:
            return None
    taille = us.get("MaxImageSizeBytes")
    return {
        "multipart": route(us.get("MultipartHttpPushUri")), "push": route(us.get("HttpPushUri")),
        "simple_update": route(act.get("target")),
        "protocoles": sorted(x for x in protocoles if isinstance(x, str))[:20] if isinstance(protocoles, list) else [],
        "apply_time": sorted({x for x in valeurs if isinstance(x, str)} |
                             ({applies["UpdateApplyTime"]} if isinstance(applies.get("UpdateApplyTime"), str)
                              else set()))[:10],
        "taille_max": taille if isinstance(taille, int) and not isinstance(taille, bool) and taille > 0 else None,
    }


def applique_quand(action: dict, m: dict) -> str | None:
    """Contrôleur de gestion : tout de suite (il redémarre seul) ; autres composants : au prochain redémarrage du
    serveur quand le BMC sait le faire (un seul redémarrage pour tous les paquets), sinon tout de suite."""
    if action.get("famille") == "bmc":
        return "Immediate" if "Immediate" in m["apply_time"] else None
    if "OnReset" in m["apply_time"]:
        return "OnReset"
    return "Immediate" if "Immediate" in m["apply_time"] else None


def composants_inventaire(brut: list[tuple[str, dict]]) -> list[dict]:
    """Éléments de FirmwareInventory → composants (Dell : Previous-… rattaché à son Installed-…, Available-… ignoré)."""
    precedentes = {}
    for ref, d in brut:
        k = _dell(d.get("Id") or ref.rsplit("/", 1)[-1])
        if k and k[0] == "Previous":
            precedentes[(k[1], k[3])] = (_texte(d, "Version", 64) or k[2], ref)
    out = []
    for ref, d in brut:
        ident = d.get("Id") if isinstance(d.get("Id"), str) else ref.rsplit("/", 1)[-1]
        k = _dell(ident)
        if k and k[0] in ("Previous", "Available"):
            continue
        nom = _texte(d, "Name", 120) or nettoyer(ident)[:120]
        prec = precedentes.get((k[1], k[3])) if k else None
        out.append({"ref": ref, "nom": nom, "famille": famille(ident, nom),
                    "version": _texte(d, "Version", 64) or "", "software_id": _texte(d, "SoftwareId", 120) or "",
                    "modifiable": d.get("Updateable") is True,
                    "precedente": prec[0] if prec else None, "precedente_ref": prec[1] if prec else None})
    return out


def etat_tache(code: int, corps: bytes) -> dict:
    """Réponse d'un moniteur ou d'une ressource Task → {etat: en_cours | programme | fini | echec, pourcentage,
    message}. Moniteur : 202 = en cours ; 200 / 204 sans Task = fini ; autre code = échec."""
    d = None
    if corps:
        try:
            d = json.loads(corps.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError):
            d = None
    if not isinstance(d, dict) or "TaskState" not in d:
        if code == 202:
            return {"etat": "en_cours", "pourcentage": None, "message": ""}
        if code in (200, 204):
            return {"etat": "fini", "pourcentage": 100, "message": ""}
        return {"etat": "echec", "pourcentage": None, "message": _code_et_message(code, corps)}
    ts, st = d.get("TaskState"), d.get("TaskStatus")
    pc = d.get("PercentComplete") if isinstance(d.get("PercentComplete"), int) else None
    msgs = d.get("Messages") if isinstance(d.get("Messages"), list) else []
    message = "; ".join(nettoyer(m.get("Message"))[:200] for m in msgs[-3:] if isinstance(m, dict) and m.get("Message"))
    if ts == "Completed":
        return {"etat": "echec" if st == "Critical" else "fini", "pourcentage": pc, "message": message}
    if ts in ETATS_ECHEC:
        return {"etat": "echec", "pourcentage": pc, "message": message or str(ts)}
    if ts in ETATS_PROGRAMMES:
        return {"etat": "programme", "pourcentage": pc, "message": message}
    return {"etat": "en_cours", "pourcentage": pc, "message": message}


def _json_ou_rien(corps: bytes):
    try:
        return json.loads(corps.decode("utf-8")) if corps else None
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None


def job_transition(corps: bytes, base: str) -> str | None:
    """Message `…OperationTransitionedToJob` d'une Task → chemin du Job (premier argument du message), même BMC."""
    d = _json_ou_rien(corps)
    msgs = d.get("Messages") if isinstance(d, dict) and isinstance(d.get("Messages"), list) else []
    for m in msgs:
        if isinstance(m, dict) and str(m.get("MessageId") or "").endswith("OperationTransitionedToJob"):
            args = m.get("MessageArgs") if isinstance(m.get("MessageArgs"), list) else []
            if args and isinstance(args[0], str):
                return chemin_local(args[0], base)
    return None


JOBS_FINIS = ("Completed",)
JOBS_ECHEC = ("Exception", "Cancelled", "Killed", "CompletedWithErrors")
JOBS_PROGRAMMES = ("Pending", "Suspended", "UserIntervention")


def etat_job(code: int, corps: bytes) -> dict:
    """Ressource Job (JobService, DSP0268 Job v1.x) → même forme que `etat_tache`. `UserIntervention` (message
    Base.ResetRequired) = programmé : le redémarrage de l'étape suivante l'applique."""
    d = _json_ou_rien(corps)
    if code != 200 or not isinstance(d, dict) or "JobState" not in d:
        return {"etat": "echec", "pourcentage": None, "message": f"Job illisible ({_code_et_message(code, corps)})"}
    js = d.get("JobState")
    pc = d.get("PercentComplete") if isinstance(d.get("PercentComplete"), int) else None
    msgs = d.get("Messages") if isinstance(d.get("Messages"), list) else []
    message = "; ".join(nettoyer(m.get("Message"))[:200] for m in msgs[-3:] if isinstance(m, dict) and m.get("Message"))
    if js in JOBS_FINIS:
        return {"etat": "fini", "pourcentage": pc, "message": message}
    if js in JOBS_ECHEC:
        return {"etat": "echec", "pourcentage": pc, "message": message or str(js)}
    if js in JOBS_PROGRAMMES:
        return {"etat": "programme", "pourcentage": pc, "message": message}
    return {"etat": "en_cours", "pourcentage": pc, "message": message}


def _code_et_message(code: int, corps: bytes) -> str:
    m = message_equipement(corps)
    return f"code HTTP {code}" + (f" : {m}" if m else "")


def message_erreur(r) -> str:
    """Texte d'erreur du BMC (`error.@Message.ExtendedInfo`, `error.message`, ligne d'état), secrets masqués."""
    return r.message() or "sans détail"


def chemin_local(v: str, base: str) -> str | None:
    """Location / @odata.id → chemin /redfish/v1/… sur le même BMC ; un autre hôte est refusé (rien n'y est envoyé)."""
    from urllib.parse import urlsplit
    u = urlsplit(v)
    if u.netloc and u.netloc.lower() != urlsplit(base).netloc.lower():
        return None
    try:
        return _chemin(u.path, "tâche")
    except ErreurConnecteur:
        return None


def _lire_par_blocs(fichier: Path, attendue: str, taille: int):
    """Octets du paquet, hachés pendant l'envoi : le dernier bloc n'est donné qu'une fois l'empreinte et la taille
    reconnues. Un fichier remplacé après son contrôle laisse au BMC une requête incomplète, qu'il ne peut pas installer
    (revue 0.0.1 KV-ATK-04)."""
    h, n, retenu = hashlib.sha256(), 0, b""
    with open(fichier, "rb") as f:
        while b := f.read(BLOC):
            h.update(b)
            n += len(b)
            if n > taille:
                break
            if retenu:
                yield retenu
            retenu = b
    if n != taille or not hmac.compare_digest(h.hexdigest(), attendue):
        raise erreur(T, "envoi", "le fichier du paquet a changé pendant l'envoi : envoi interrompu, rien à installer")
    yield retenu


def multipart(parametres: dict, fichier: Path, nom: str, attendue: str) -> tuple[dict, object, int]:
    """Corps multipart/form-data (RFC 7578) diffusé depuis le disque : partie `UpdateParameters` (JSON) puis partie
    `UpdateFile` (le paquet) ; longueur calculée d'avance (Content-Length, certains BMC refusent le découpage)."""
    limite = "kuvago-" + secrets.token_hex(16)
    nom_propre = re.sub(r'[^A-Za-z0-9._\-]', "_", nom)[:120] or "paquet.bin"
    debut = (f"--{limite}\r\nContent-Disposition: form-data; name=\"UpdateParameters\"\r\n"
             f"Content-Type: application/json\r\n\r\n{json.dumps(parametres, separators=(',', ':'))}\r\n"
             f"--{limite}\r\nContent-Disposition: form-data; name=\"UpdateFile\"; filename=\"{nom_propre}\"\r\n"
             f"Content-Type: application/octet-stream\r\n\r\n").encode()
    fin = f"\r\n--{limite}--\r\n".encode()
    taille = os.path.getsize(fichier)
    longueur = len(debut) + taille + len(fin)

    def flux():
        yield debut
        yield from _lire_par_blocs(fichier, attendue, taille)
        yield fin
    return {"Content-Type": f"multipart/form-data; boundary={limite}"}, flux(), longueur
