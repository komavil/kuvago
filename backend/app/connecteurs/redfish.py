# SPDX-License-Identifier: AGPL-3.0-or-later
"""Connecteur Redfish (type `redfish`) : inventaire matériel par le contrôleur de gestion (BMC Dell iDRAC, HPE iLO,
Lenovo XCC, tout BMC conforme DMTF), en lecture seule (GET seulement, plus l'ouverture et la fermeture de session) —
serveur (fabricant, modèle, numéro de série, UUID SMBIOS, emplacement), BMC (micrologiciel, adresses), cartes réseau
et leurs ports avec le voisin LLDP vu par la carte quand le BMC l'expose, disques ; baie de stockage si le service
expose le modèle SNIA Swordfish (collection Storage de la racine, pools, volumes).

Copie figée : session (X-Auth-Token ou Basic), fermeture, lecture `_get`, contrôle des liens et collections viennent
du connecteur Redfish de konfora (commit ac90145, même auteur, même licence) ; la collection suit en plus
Members@odata.nextLink. Les actions de correction n'ont pas été reprises.

Sources consultées le 2026-12-28 (schémas DMTF https://redfish.dmtf.org/schemas/v1/, DSP0268 ; détail :
docs/etude/plateformes-inventaire.md) : ServiceRoot (Systems, Chassis, Managers, Storage) ; ComputerSystem
(Manufacturer, Model, SerialNumber, SKU, UUID, BiosVersion, HostName, PowerState, ProcessorSummary {Count, Model},
MemorySummary.TotalSystemMemoryGiB, EthernetInterfaces, Storage, Links.Chassis / ManagedBy) ; Chassis (ChassisType,
Location.Placement {Row, Rack, RackOffset}, Location.PartLocation, NetworkAdapters, Links.ComputerSystems) ;
NetworkAdapter (Manufacturer, Model, Ports, NetworkPorts — ce dernier déprécié) ; Port (PortId, LinkStatus,
CurrentSpeedGbps, Ethernet.AssociatedMACAddresses, Ethernet.LLDPReceive {ChassisId, ChassisIdSubtype, PortId,
PortIdSubtype, SystemName, ManagementAddressIPv4}) ; NetworkPort (AssociatedNetworkAddresses) ; EthernetInterface
(MACAddress, PermanentMACAddress, SpeedMbps, LinkStatus, IPv4Addresses) ; Manager (FirmwareVersion, Model,
EthernetInterfaces, Links.ManagerForServers) ; Storage / Drive (Model, SerialNumber, CapacityBytes, MediaType,
Protocol) ; Swordfish : StoragePool (CapacityBytes), Volume (CapacityBytes, Identifiers[].DurableName).
LLDPReceive n'est rempli que si le BMC et la carte le prennent en charge et que LLDP est actif côté switch : absent →
aucun voisin (jamais inventé).
Champ tableau d'un autre type (nombre, objet) : ignoré, jamais d'exception brute.
Secret : {utilisateur, mot_de_passe} ; rôle ReadOnly. Option de cible `auth` = "session" (défaut) | "basic"."""
from __future__ import annotations

import base64
import re
from urllib.parse import urlsplit

from . import Connecteur, ErreurConnecteur, Objet, Releve, enregistrer, normaliser_mac
from ._commun import Session, erreur, liste_bornee, nettoyer

T = "redfish"
RACINE = "/redfish/v1"
_CHEMIN = re.compile(r"^/redfish/v1/[A-Za-z0-9._\-~:@!$&'()*+,;=%/]{1,480}$")
MAX_SYSTEMES = 64
MAX_PORTS = 128
MAX_DISQUES = 128
MAX_VOLUMES = 2000


def _chemin(v, quoi: str) -> str:
    if not isinstance(v, str) or not _CHEMIN.match(v) or "/../" in v + "/" or "/./" in v + "/":
        raise erreur(T, "reponse_invalide", f"{quoi} : lien Redfish invalide")
    return v.rstrip("/")


def _lien(d: dict, cle: str):
    x = d.get(cle)
    return _chemin(x["@odata.id"], cle) if isinstance(x, dict) and "@odata.id" in x else None


def _liens(d: dict, cle: str) -> list[str]:
    lk = d.get("Links") if isinstance(d.get("Links"), dict) else {}
    out = []
    for x in _tableau(lk.get(cle)):
        if isinstance(x, dict) and isinstance(x.get("@odata.id"), str):
            try:
                out.append(_chemin(x["@odata.id"], cle))
            except ErreurConnecteur:
                continue
    return out


def _texte(d: dict, cle: str, maxi: int = 200):
    v = d.get(cle) if isinstance(d, dict) else None
    return nettoyer(v)[:maxi] if isinstance(v, str) and v else None


def _nombre(d: dict, cle: str):
    v = d.get(cle) if isinstance(d, dict) else None
    return v if isinstance(v, (int, float)) and not isinstance(v, bool) else None


def _tableau(v) -> list:
    """Champ tableau d'une ressource : une valeur d'un autre type (nombre, objet, texte) compte pour vide."""
    return v if isinstance(v, list) else []


def _sous(d: dict, cle: str) -> dict:
    v = d.get(cle) if isinstance(d, dict) else None
    return v if isinstance(v, dict) else {}


@enregistrer
class Redfish(Connecteur):
    type = T
    libelle = "BMC Redfish (iDRAC, iLO, XCC…) et baies Swordfish"
    plateformes = ("bmc", "stockage")
    port_defaut = 443
    transport = "tls"

    @property
    def _options(self) -> dict:
        return self.options

    # --- session et lecture (copie konfora) --------------------------------------------------------------------
    def _ouvrir(self) -> Session:
        u, p = self.secret.get("utilisateur"), self.secret.get("mot_de_passe")
        if not u or not p:
            raise erreur(T, "auth_refusee", "identifiants du BMC manquants (utilisateur et mot de passe)")
        mode = self._options.get("auth") or "session"
        if mode not in ("session", "basic"):
            raise erreur(T, "cible_invalide", "option auth : « session » ou « basic »")
        s = Session(self, secrets=(u, p))
        s.session_redfish = None
        if mode == "basic":
            s.entetes["Authorization"] = "Basic " + base64.b64encode(f"{u}:{p}".encode()).decode()
            return s
        try:
            r = s.requete("POST", f"{RACINE}/SessionService/Sessions", json={"UserName": u, "Password": p},
                          presente=True)
            if r.code in (401, 403):
                raise erreur(T, "auth_refusee", "le BMC a refusé les identifiants")
            if r.code not in (200, 201):
                raise erreur(T, "reponse_invalide",
                             f"ouverture de session : {r.refus()} (option auth « basic » possible)")
            jeton = r.entetes.get("X-Auth-Token")
            if not jeton or len(jeton) > 1024 or any(c in jeton for c in "\r\n"):
                raise erreur(T, "reponse_invalide", "ouverture de session : X-Auth-Token absent")
            s.secrets = (u, p, jeton)
            s.entetes["X-Auth-Token"] = jeton
            s.session_redfish = self._chemin_session(r.entetes.get("Location"))
            s.der = r.der_presente
        except Exception:
            s.fermer()
            raise
        return s

    def _chemin_session(self, location: str | None) -> str | None:
        """Chemin de la session à supprimer ; une Location vers un autre hôte est ignorée (rien n'y est envoyé)."""
        if not location:
            return None
        u = urlsplit(location)
        if u.netloc and u.netloc.lower() != urlsplit(self.base).netloc.lower():
            return None
        try:
            return _chemin(u.path, "session")
        except ErreurConnecteur:
            return None

    def _fermer(self, s: Session) -> None:
        try:
            if s.session_redfish:
                s.requete("DELETE", s.session_redfish)
        except ErreurConnecteur:
            pass
        finally:
            s.fermer()

    def _get(self, s: Session, chemin: str, quoi: str, absent_ok: bool = False, presente: bool = False):
        r = s.requete("GET", chemin, presente=presente)
        if r.code in (401, 403):
            if absent_ok and r.code == 403:
                return None, r                       # droit manquant sur une partie : faits inconnus
            raise erreur(T, "auth_refusee", f"{quoi} : authentification ou droits refusés (code {r.code})")
        if absent_ok and r.code in (400, 404, 405, 501):
            return None, r
        if r.code != 200:
            raise erreur(T, "reponse_invalide", f"{quoi} : {r.refus()}")
        j = r.json(quoi)
        if not isinstance(j, dict):
            raise erreur(T, "reponse_invalide", f"{quoi} : objet attendu")
        return j, r

    def _membres(self, s: Session, chemin: str, quoi: str, maxi: int) -> list[str] | None:
        """Membres d'une collection, pages suivantes comprises (Members@odata.nextLink), `maxi` au plus."""
        col, _ = self._get(s, chemin, quoi, absent_ok=True)
        if col is None:
            return None
        sortie, pages = [], 0
        while True:
            membres = liste_bornee(T, col.get("Members", []), quoi)
            sortie += [_chemin(m.get("@odata.id") if isinstance(m, dict) else None, quoi) for m in membres]
            suite = col.get("Members@odata.nextLink")
            pages += 1
            if len(sortie) >= maxi or not isinstance(suite, str) or pages >= 50:
                return sortie[:maxi]
            col, _ = self._get(s, _chemin(suite.split("?", 1)[0], quoi) + ("?" + suite.split("?", 1)[1]
                                                                           if "?" in suite else ""), quoi)

    # --- inventaire ------------------------------------------------------------------------------------------
    def _un(self, s, chemin, quoi):
        d, _ = self._get(s, chemin, quoi, absent_ok=True)
        return d

    def collecter(self) -> Releve:
        rel = Releve()
        s = self._ouvrir()
        try:
            racine, _ = self._get(s, f"{RACINE}/", "racine Redfish")
            systemes = {c: self._un(s, c, "système") for c in
                        (self._membres(s, _lien(racine, "Systems") or f"{RACINE}/Systems", "systèmes", MAX_SYSTEMES)
                         or [])}
            chassis = {c: self._un(s, c, "châssis") for c in
                       (self._membres(s, _lien(racine, "Chassis") or f"{RACINE}/Chassis", "châssis", MAX_SYSTEMES)
                        or [])}
            managers = {c: self._un(s, c, "contrôleur") for c in
                        (self._membres(s, _lien(racine, "Managers") or f"{RACINE}/Managers", "contrôleurs", 16)
                         or [])}
            o_sys = {}
            for c, d in systemes.items():
                if d is None:
                    continue
                o_sys[c] = self._serveur(s, rel, c, d)
            for c, d in chassis.items():
                if d is not None:
                    self._chassis(s, rel, c, d, o_sys)
            for c, d in managers.items():
                if d is not None:
                    self._manager(s, rel, c, d, o_sys)
            st = _lien(racine, "Storage")
            if st:
                self._swordfish(s, rel, st, racine)
        finally:
            self._fermer(s)
        return rel

    def _serveur(self, s, rel, c, d) -> Objet:
        ps, ms = _sous(d, "ProcessorSummary"), _sous(d, "MemorySummary")
        nom = _texte(d, "HostName") or _texte(d, "SerialNumber") or _texte(d, "Name") or c.rsplit("/", 1)[-1]
        o = rel.ajouter(Objet("serveur", c, nom, {
            "fabricant": _texte(d, "Manufacturer"), "modele": _texte(d, "Model"), "serie": _texte(d, "SerialNumber"),
            "sku": _texte(d, "SKU"), "uuid": (_texte(d, "UUID") or "").lower() or None,
            "bios": _texte(d, "BiosVersion"), "nom_systeme": _texte(d, "HostName"),
            "processeurs": _nombre(ps, "Count"), "processeur": _texte(ps, "Model"),
            "memoire_gio": _nombre(ms, "TotalSystemMemoryGiB"), "macs": []},
            {"alimentation": _texte(d, "PowerState"), "sante": _texte(_sous(d, "Status"), "Health")}))
        ei = _lien(d, "EthernetInterfaces")
        for p in (self._membres(s, ei, "interfaces du système", MAX_PORTS) or []) if ei else []:
            e = self._un(s, p, "interface")
            if e is None:
                continue
            mac = normaliser_mac(e.get("PermanentMACAddress")) or normaliser_mac(e.get("MACAddress"))
            if mac:
                o.attributs["macs"].append(mac)
        o.attributs["macs"] = sorted(set(o.attributs["macs"]))
        stl = _lien(d, "Storage")
        n = 0
        for sc in (self._membres(s, stl, "stockage du système", 16) or []) if stl else []:
            st = self._un(s, sc, "contrôleur de stockage")
            for dr in _tableau((st or {}).get("Drives")):
                if n >= MAX_DISQUES or not isinstance(dr, dict):
                    break
                try:
                    dd = self._un(s, _chemin(dr.get("@odata.id"), "disque"), "disque")
                except ErreurConnecteur:
                    continue
                if dd is None:
                    continue
                n += 1
                k = rel.ajouter(Objet("disque", _chemin(dr["@odata.id"], "disque"),
                                      _texte(dd, "Name") or _texte(dd, "Model") or "disque", {
                                          "modele": _texte(dd, "Model"), "serie": _texte(dd, "SerialNumber"),
                                          "capacite_octets": _nombre(dd, "CapacityBytes"),
                                          "media": _texte(dd, "MediaType"), "protocole": _texte(dd, "Protocol")},
                                      {"sante": _texte(_sous(dd, "Status"), "Health")}))
                rel.lier(o, "contient", k)
        return o

    def _chassis(self, s, rel, c, d, o_sys):
        sys_ = [o_sys[x] for x in _liens(d, "ComputerSystems") if x in o_sys] or \
            (list(o_sys.values()) if len(o_sys) == 1 else [])
        loc = _sous(d, "Location")
        pl = _sous(loc, "Placement")
        emplacement = {k: v for k, v in {"rangee": _texte(pl, "Row"), "baie": _texte(pl, "Rack"),
                                         "u": _nombre(pl, "RackOffset")}.items() if v is not None}
        for o in sys_:
            if emplacement:
                o.attributs["emplacement"] = emplacement
            o.attributs["type_chassis"] = _texte(d, "ChassisType")
        na = _lien(d, "NetworkAdapters")
        for a in (self._membres(s, na, "cartes réseau", 32) or []) if na else []:
            ad = self._un(s, a, "carte réseau")
            if ad is None:
                continue
            lp = _lien(ad, "Ports") or _lien(ad, "NetworkPorts")
            for p in (self._membres(s, lp, "ports de la carte", MAX_PORTS) or []) if lp else []:
                pd = self._un(s, p, "port")
                if pd is None:
                    continue
                eth = _sous(pd, "Ethernet")
                bruts = _tableau(eth.get("AssociatedMACAddresses")) or _tableau(pd.get("AssociatedNetworkAddresses"))
                macs = [normaliser_mac(x) for x in bruts if isinstance(x, str)]
                ll = _sous(eth, "LLDPReceive")
                voisins = []
                if ll.get("ChassisId") or ll.get("PortId") or ll.get("SystemName"):
                    voisins.append({"protocole": "lldp", "chassis": _texte(ll, "ChassisId"),
                                    "port": _texte(ll, "PortId"), "port_desc": None,
                                    "systeme": _texte(ll, "SystemName"),
                                    "adresse": _texte(ll, "ManagementAddressIPv4")})
                nom = f"{_texte(ad, 'Model') or _texte(ad, 'Name') or 'carte'} port " \
                      f"{_texte(pd, 'PortId') or _texte(pd, 'PhysicalPortNumber') or p.rsplit('/', 1)[-1]}"
                o = rel.ajouter(Objet("interface", p, nom[:200], {
                    "type": "physique", "macs": [m for m in macs if m], "voisins": voisins,
                    "carte": _texte(ad, "Model"), "fabricant": _texte(ad, "Manufacturer")},
                    {"etat_lien": _texte(pd, "LinkStatus"), "vitesse_gbps": _nombre(pd, "CurrentSpeedGbps")}))
                for srv in sys_:
                    rel.lier(o, "interface_de", srv)
                    break

    def _manager(self, s, rel, c, d, o_sys):
        macs, ips = [], []
        ei = _lien(d, "EthernetInterfaces")
        for p in (self._membres(s, ei, "interfaces du BMC", 8) or []) if ei else []:
            e = self._un(s, p, "interface du BMC")
            if e is None:
                continue
            m = normaliser_mac(e.get("PermanentMACAddress")) or normaliser_mac(e.get("MACAddress"))
            if m:
                macs.append(m)
            for a in _tableau(e.get("IPv4Addresses")):
                if isinstance(a, dict) and isinstance(a.get("Address"), str) and a["Address"] not in ("0.0.0.0", ""):
                    ips.append(a["Address"][:45])
        hote = nettoyer(self.cible.get("hote", ""))[:80]
        o = rel.ajouter(Objet("bmc", c, (f"{hote} — " if hote else "") + (_texte(d, "Model") or _texte(d, "Name")
                                                                           or "BMC"), {
            "fabricant": _texte(d, "Manufacturer"), "modele": _texte(d, "Model"),
            "micrologiciel": _texte(d, "FirmwareVersion"), "type": _texte(d, "ManagerType"),
            "macs": sorted(set(macs)), "ips": sorted(set(ips)), "adresse": self.cible.get("hote")}))
        cibles = [o_sys[x] for x in _liens(d, "ManagerForServers") if x in o_sys] or \
            (list(o_sys.values()) if len(o_sys) == 1 else [])
        for srv in cibles:
            rel.lier(o, "gere", srv)

    def _swordfish(self, s, rel, st, racine):
        for c in self._membres(s, st, "baies (Swordfish)", 16) or []:
            d = self._un(s, c, "baie")
            if d is None:
                continue
            b = rel.ajouter(Objet("baie", c, _texte(d, "Name") or c.rsplit("/", 1)[-1], {
                "fabricant": _texte(racine, "Vendor"), "modele": _texte(d, "Model"), "serie": _texte(d, "SerialNumber"),
                "description": _texte(d, "Description")}, {"sante": _texte(_sous(d, "Status"), "Health")}))
            vl = _lien(d, "Volumes")
            for v in (self._membres(s, vl, "volumes", MAX_VOLUMES) or []) if vl else []:
                vd = self._un(s, v, "volume")
                if vd is None:
                    continue
                ids = [nettoyer(x.get("DurableName"))[:120] for x in _tableau(vd.get("Identifiers"))
                       if isinstance(x, dict) and isinstance(x.get("DurableName"), str)]
                o = rel.ajouter(Objet("volume", v, _texte(vd, "Name") or v.rsplit("/", 1)[-1], {
                    "identifiants": ids, "capacite_octets": _nombre(vd, "CapacityBytes"),
                    "raid": _texte(vd, "RAIDType")}, {"sante": _texte(_sous(vd, "Status"), "Health")}))
                rel.lier(b, "contient", o)
