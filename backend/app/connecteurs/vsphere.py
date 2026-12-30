# SPDX-License-Identifier: AGPL-3.0-or-later
"""Connecteur VMware vSphere (type `vsphere`) : inventaire d'un vCenter ou d'un hôte ESXi seul, en lecture seule, par
l'API SOAP du vSphere Web Services SDK (point d'entrée /sdk), écrite à la main en XML (pas de pyVmomi).

Copie figée : la couche SOAP (enveloppe, fautes, version d'API, ouverture / fermeture de session, PropertyCollector
avec continuation, vues d'inventaire) et le décodage sûr des réponses viennent du connecteur vSphere de konfora
(commit ac90145, même auteur, même licence AGPL-3.0-or-later), sans changement de comportement. Le métier (ce qui est
lu, comment c'est rangé) est propre à kartovia.

Sources consultées le 2026-12-28 (vSphere Web Services API 8.0U1, Broadcom,
https://dp-downloads-pstg.broadcom.com/api-content/apis/API_VSPA_001/8.0U1/html/ ; détail :
docs/etude/plateformes-inventaire.md) :
- vim.HostSystem : name, parent, runtime (connectionState, inMaintenanceMode), summary.hardware (vendor, model, uuid,
  cpuModel, numCpuCores, memorySize), hardware.systemInfo (serialNumber depuis l'API 6.7, otherIdentifyingInfo),
  config.product, config.network (pnic, vnic, vswitch, portgroup, proxySwitch), datastore,
  configManager.networkSystem ;
- vim.host.NetworkSystem.QueryNetworkHint → PhysicalNic.NetworkHint (device, connectedSwitchPort = CDP {devId,
  portId, address, hardwarePlatform}, lldpInfo {chassisId, portId, parameter[] {key, value}}) : voisins vus par
  chaque carte physique (lecture ; droit manquant ou hôte sans CDP / LLDP → avertissement, rien d'inventé) ;
- vim.ClusterComputeResource (name, host), vim.Datastore (name, summary {type, url, capacity, freeSpace}, host),
  vim.Network (name), vim.dvs.DistributedVirtualPortgroup (key, config.distributedVirtualSwitch,
  config.defaultPortConfig.vlan : VlanIdSpec.vlanId ou TrunkVlanSpec.vlanId[] {start, end}),
  vim.DistributedVirtualSwitch (name, uuid) ;
- vim.VirtualMachine : name, config.uuid (UUID BIOS), config.instanceUuid, config.template, config.guestFullName,
  config.hardware.numCPU / memoryMB / device (VirtualEthernetCard.macAddress et backing : réseau standard ou port
  distribué {portgroupKey} ; VirtualDisk.capacityInBytes et backing.fileName / datastore), runtime.host,
  runtime.powerState, guest.net (ipConfig.ipAddress, ipAddress en repli, macAddress), guest.hostName.
Droits : rôle « Lecture seule » propagé depuis la racine de l'inventaire. Options de cible : `vm_max` (0 à 20000,
5000 par défaut). Secret : {utilisateur, mot_de_passe}.

Sécurité : décodage XML sûr (_xml.analyser_xml : UTF-8 strict, DOCTYPE / ENTITY refusés), profondeur et nombre
d'éléments bornés ; réponses bornées par _commun.Session ; toute référence d'objet (moref) venue du serveur est
contrôlée avant d'être réutilisée ; les valeurs insérées dans le XML sont échappées ; seules des méthodes de lecture
sont appelées (RetrieveServiceContent, Login / Logout, CreateContainerView / DestroyView, RetrievePropertiesEx /
ContinueRetrievePropertiesEx / CancelRetrievePropertiesEx, QueryNetworkHint)."""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape

from . import Connecteur, ErreurConnecteur, Objet, Releve, enregistrer, normaliser_mac
from ._commun import Session, erreur, nettoyer
from ._xml import analyser_xml as _analyser_xml

T = "vsphere"
NS_SOAP = "http://schemas.xmlsoap.org/soap/envelope/"
NS_XSI = "http://www.w3.org/2001/XMLSchema-instance"
XSI_TYPE = f"{{{NS_XSI}}}type"
VERSION_DEFAUT = "7.0"
PROFONDEUR_MAX = 64
HOTES_MAX = 2000
VM_MAX_DEFAUT, VM_MAX_BORNE = 5000, 20000

_MOREF = re.compile(r"^[A-Za-z0-9_.:\[\]-]{1,120}$")
_VERSION = re.compile(r"^\d{1,2}\.\d{1,2}(\.\d{1,2}){0,2}$")
_COOKIE = re.compile(r'vmware_soap_session=("[^"\r\n;]{1,500}"|[^;\s"]{1,500})')

CHEMINS_HOTE = ("name", "parent", "runtime.connectionState", "runtime.inMaintenanceMode", "summary.hardware",
                "hardware.systemInfo", "config.product", "config.network.pnic", "config.network.vnic",
                "config.network.vswitch", "config.network.portgroup", "config.network.proxySwitch", "datastore",
                "configManager.networkSystem")
CHEMINS_VM = ("name", "config.uuid", "config.instanceUuid", "config.template", "config.guestFullName",
              "config.hardware.numCPU", "config.hardware.memoryMB", "config.hardware.device", "runtime.host",
              "runtime.powerState", "guest.net", "guest.hostName", "datastore", "network")


# ------------------------------------------------------------------------------------------- XML (copie konfora)
class Moref(str):
    """Référence d'objet géré (valeur) avec son type."""
    type_moref: str = ""


def analyser_xml(corps: bytes) -> ET.Element:
    return _analyser_xml(T, corps)


def _local(tag) -> str:
    return tag.rsplit("}", 1)[-1] if isinstance(tag, str) else ""


def _type_xsi(el: ET.Element) -> str:
    t = el.get(XSI_TYPE) or ""
    return t.split(":", 1)[-1]


def valeur(el: ET.Element, profondeur: int = 0):
    """Élément vim25 → valeur Python : scalaires selon xsi:type, ArrayOf… → liste, objet → dict (« _type » = xsi:type),
    élément feuille avec attribut type → Moref. Les feuilles sans type restent du texte."""
    if profondeur > PROFONDEUR_MAX:
        raise erreur(T, "reponse_invalide", "réponse XML trop imbriquée")
    t = _type_xsi(el)
    enfants = list(el)
    if not enfants:
        texte = el.text or ""
        if t == "boolean":
            return texte.strip() == "true"
        if t in ("int", "long", "short", "byte"):
            try:
                return int(texte.strip())
            except ValueError:
                raise erreur(T, "reponse_invalide", "entier illisible dans la réponse XML") from None
        if t in ("double", "float"):
            try:
                return float(texte.strip())
            except ValueError:
                raise erreur(T, "reponse_invalide", "nombre illisible dans la réponse XML") from None
        if t == "ManagedObjectReference" or (not t and el.get("type")):
            m = Moref(texte.strip())
            m.type_moref = el.get("type") or ""
            return m
        return texte
    if t.startswith("ArrayOf"):
        return [valeur(c, profondeur + 1) for c in enfants]
    d: dict = {"_type": t} if t else {}
    for c in enfants:
        nom, v = _local(c.tag), valeur(c, profondeur + 1)
        if nom in d:
            if not isinstance(d[nom], _Repete):
                d[nom] = _Repete([d[nom]])
            d[nom].append(v)
        else:
            d[nom] = v
    return {k: (list(v) if isinstance(v, _Repete) else v) for k, v in d.items()}


class _Repete(list):
    pass


def liste(v) -> list:
    """Un élément répété apparaît en liste, un élément seul non : toujours une liste."""
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def booleen(v):
    if isinstance(v, bool):
        return v
    if isinstance(v, str) and v.strip() in ("true", "false"):
        return v.strip() == "true"
    return None


def _moref(v, quoi: str) -> str:
    if not isinstance(v, str) or not _MOREF.match(v):
        raise erreur(T, "reponse_invalide", f"{quoi} : référence d'objet invalide")
    return str(v)


def _x(v) -> str:
    return escape(str(v), {'"': "&quot;"})


def _mo(balise: str, type_: str, ref: str) -> str:
    return f'<{balise} type="{_x(type_)}">{_x(ref)}</{balise}>'


def entier(v):
    """Entier d'une réponse vim25 : les scalaires imbriqués (memorySize, numCpuCores, speedMb, vlanId, capacity,
    capacityInBytes…) arrivent sans xsi:type, donc en texte ; seuls les `val` de premier niveau sont typés."""
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v
    if isinstance(v, str) and re.fullmatch(r"-?\d{1,19}", v.strip()):
        return int(v.strip())
    return None


def _scalaire_fait(v):
    if v is None or isinstance(v, (bool, int, float)):
        return v
    if isinstance(v, str):
        return v[:4096]
    return None




# ------------------------------------------------------------------------------------------------------ connecteur
@enregistrer
class VSphere(Connecteur):
    type = T
    libelle = "VMware vSphere (vCenter ou ESXi)"
    plateformes = ("vmware",)
    port_defaut = 443
    transport = "tls"

    # --- SOAP ---------------------------------------------------------------------------------------------------
    def _soap(self, s: Session, corps: str, quoi: str) -> ET.Element:
        env = ('<?xml version="1.0" encoding="UTF-8"?>'
               f'<soapenv:Envelope xmlns:soapenv="{NS_SOAP}" xmlns:xsd="http://www.w3.org/2001/XMLSchema" '
               f'xmlns:xsi="{NS_XSI}"><soapenv:Body>{corps}</soapenv:Body></soapenv:Envelope>')
        r = s.requete("POST", "/sdk", contenu=env.encode("utf-8"),
                      entetes={"Content-Type": "text/xml; charset=utf-8",
                               "SOAPAction": f'"urn:vim25/{self._version}"'})
        if r.code in (401, 403):
            raise erreur(T, "auth_refusee", f"{quoi} : session refusée (code HTTP {r.code})")
        if r.code not in (200, 500):
            raise erreur(T, "reponse_invalide", f"{quoi} : {r.refus()}")
        racine = analyser_xml(r.corps)
        corps_rep = racine.find(f"{{{NS_SOAP}}}Body")
        if corps_rep is None or not len(corps_rep):
            raise erreur(T, "reponse_invalide", f"{quoi} : enveloppe SOAP sans corps")
        el = corps_rep[0]
        if _local(el.tag) == "Fault":
            nom, msg = self._faute(el)
            msg = nettoyer(msg, s.secrets)
            if nom in ("InvalidLogin", "NotAuthenticated"):
                raise erreur(T, "auth_refusee", f"{quoi} : identifiants ou session refusés ({msg})")
            if nom == "NoPermission":
                raise erreur(T, "droits_insuffisants", f"{quoi} : droits insuffisants ({msg})")
            raise ErreurConnecteur(f"connecteur.{T}.faute", f"{quoi} : faute {nettoyer(nom)} ({msg})")
        return el

    @staticmethod
    def _faute(el: ET.Element) -> tuple[str, str]:
        msg = ""
        nom = ""
        for c in el:
            if _local(c.tag) == "faultstring":
                msg = c.text or ""
            elif _local(c.tag) == "detail" and len(c):
                d = c[0]
                nom = _type_xsi(d) or _local(d.tag)
        return nom.removesuffix("Fault")[:80], msg

    def _version_api(self, s: Session) -> str:
        """Version d'API annoncée par /sdk/vimServiceVersions.xml (namespace urn:vim25) ; VERSION_DEFAUT sinon."""
        r = s.requete("GET", "/sdk/vimServiceVersions.xml")
        if r.code != 200:
            return VERSION_DEFAUT
        try:
            racine = analyser_xml(r.corps)
        except ErreurConnecteur:
            return VERSION_DEFAUT
        for ns in racine.iter():
            if _local(ns.tag) != "namespace":
                continue
            noms = [c for c in ns if _local(c.tag) == "name"]
            vers = [c for c in ns if _local(c.tag) == "version"]
            if noms and (noms[0].text or "").strip() == "urn:vim25" and vers:
                v = (vers[0].text or "").strip()
                if _VERSION.match(v):
                    return v
        return VERSION_DEFAUT

    def _api_au_moins(self, *mini: int) -> bool:
        try:
            v = tuple(int(x) for x in self._version.split("."))
        except ValueError:
            return False
        return v + (0,) * (4 - len(v)) >= mini + (0,) * (4 - len(mini))

    def _ouvrir(self) -> tuple[Session, dict]:
        u, p = self.secret.get("utilisateur"), self.secret.get("mot_de_passe")
        if not u or not p:
            raise erreur(T, "auth_refusee", "identifiants vSphere manquants (utilisateur et mot de passe)")
        s = Session(self, secrets=(u, p))
        try:
            self._version = VERSION_DEFAUT
            self._version = self._version_api(s)
            el = self._soap(s, '<RetrieveServiceContent xmlns="urn:vim25">'
                               '<_this type="ServiceInstance">ServiceInstance</_this></RetrieveServiceContent>',
                            "contenu du service")
            rv = el.find("{urn:vim25}returnval")
            if rv is None:
                raise erreur(T, "reponse_invalide", "contenu du service : returnval absent")
            sc = valeur(rv)
            if not isinstance(sc, dict) or not isinstance(sc.get("about"), dict):
                raise erreur(T, "reponse_invalide", "contenu du service : about absent")
            for k in ("rootFolder", "propertyCollector", "viewManager", "sessionManager"):
                sc[k] = _moref(sc.get(k), f"contenu du service ({k})")
            r_login = ('<Login xmlns="urn:vim25">' + _mo("_this", "SessionManager", sc["sessionManager"])
                       + f"<userName>{_x(u)}</userName><password>{_x(p)}</password></Login>")
            self._login(s, r_login)
        except Exception:
            s.fermer()
            raise
        return s, sc

    def _login(self, s: Session, corps: str) -> None:
        env = ('<?xml version="1.0" encoding="UTF-8"?>'
               f'<soapenv:Envelope xmlns:soapenv="{NS_SOAP}" xmlns:xsd="http://www.w3.org/2001/XMLSchema" '
               f'xmlns:xsi="{NS_XSI}"><soapenv:Body>{corps}</soapenv:Body></soapenv:Envelope>')
        r = s.requete("POST", "/sdk", contenu=env.encode("utf-8"),
                      entetes={"Content-Type": "text/xml; charset=utf-8",
                               "SOAPAction": f'"urn:vim25/{self._version}"'})
        racine = analyser_xml(r.corps)
        b = racine.find(f"{{{NS_SOAP}}}Body")
        if b is None or not len(b):
            raise erreur(T, "reponse_invalide", "ouverture de session : enveloppe SOAP sans corps")
        if _local(b[0].tag) == "Fault":
            nom, msg = self._faute(b[0])
            if nom in ("InvalidLogin", "NotAuthenticated", "NoPermission") or r.code in (401, 403):
                raise erreur(T, "auth_refusee", "le serveur vSphere a refusé les identifiants")
            msg = nettoyer(msg, s.secrets)[:200]
            raise erreur(T, "reponse_invalide", f"ouverture de session : faute {nettoyer(nom)}"
                                                + (f" ({msg})" if msg else ""))
        if r.code != 200:
            raise erreur(T, "reponse_invalide", f"ouverture de session : {r.refus()}")
        jeton = None
        for v in r.entetes.get_list("set-cookie"):
            m = _COOKIE.search(v)
            if m:
                jeton = m.group(1)
        if not jeton or any(not c.isprintable() for c in jeton):
            raise erreur(T, "reponse_invalide", "ouverture de session : cookie de session absent")
        s.secrets = (*s.secrets, jeton.strip('"'), jeton)
        s.entetes["Cookie"] = f"vmware_soap_session={jeton}"

    def _fermer(self, s: Session, sc: dict) -> None:
        try:
            if "Cookie" in s.entetes:
                self._soap(s, '<Logout xmlns="urn:vim25">' + _mo("_this", "SessionManager", sc["sessionManager"])
                           + "</Logout>", "fermeture de session")
        except ErreurConnecteur:
            pass
        finally:
            s.fermer()

    # --- PropertyCollector ----------------------------------------------------------------------------------
    def _proprietes(self, s: Session, sc: dict, type_obj: str, chemins, *, vue: str | None = None,
                    objets: list[str] | None = None, par_lot: int = 50, maxi: int = HOTES_MAX) -> list:
        """[(moref, {chemin: valeur})] des objets d'un ContainerView (`vue`) ou d'une liste de morefs (`objets`)."""
        prop = f"<propSet><type>{_x(type_obj)}</type>" + "".join(f"<pathSet>{_x(c)}</pathSet>" for c in chemins) \
            + "</propSet>"
        if vue is not None:
            obj = ("<objectSet>" + _mo("obj", "ContainerView", vue) + "<skip>true</skip>"
                   '<selectSet xsi:type="TraversalSpec"><name>vue</name><type>ContainerView</type><path>view</path>'
                   "<skip>false</skip></selectSet></objectSet>")
        else:
            obj = "".join("<objectSet>" + _mo("obj", type_obj, o) + "<skip>false</skip></objectSet>"
                          for o in (objets or []))
        pc = sc["propertyCollector"]
        el = self._soap(s, '<RetrievePropertiesEx xmlns="urn:vim25">' + _mo("_this", "PropertyCollector", pc)
                        + f"<specSet>{prop}{obj}</specSet><options><maxObjects>{int(par_lot)}</maxObjects></options>"
                        "</RetrievePropertiesEx>", f"lecture des objets {type_obj}")
        sortie: list = []
        # le serveur peut rendre moins de par_lot objets par page, mais une page utile en apporte au moins un : plus de
        # 10 pages vides de suite (jeton sans fin d'un serveur hostile) = refus, sans attendre l'échéance de collecte
        vides = 0
        while True:
            rv = el.find("{urn:vim25}returnval")
            if rv is None:
                return sortie
            jeton = None
            for c in rv:
                n = _local(c.tag)
                if n == "token":
                    jeton = (c.text or "").strip()
                elif n == "objects" and len(sortie) < maxi:
                    sortie.append(self._contenu(c))
            if not jeton:
                return sortie
            vides = vides + 1 if not any(_local(c.tag) == "objects" for c in rv) else 0
            if vides > 10:
                raise erreur(T, "reponse_invalide", f"lecture des objets {type_obj} : pages vides sans fin")
            if len(sortie) >= maxi:
                try:
                    self._soap(s, '<CancelRetrievePropertiesEx xmlns="urn:vim25">'
                               + _mo("_this", "PropertyCollector", pc) + f"<token>{_x(jeton)}</token>"
                               "</CancelRetrievePropertiesEx>", "fin de lecture")
                except ErreurConnecteur:
                    pass
                return sortie
            el = self._soap(s, '<ContinueRetrievePropertiesEx xmlns="urn:vim25">'
                            + _mo("_this", "PropertyCollector", pc) + f"<token>{_x(jeton)}</token>"
                            "</ContinueRetrievePropertiesEx>", f"lecture des objets {type_obj} (suite)")

    @staticmethod
    def _contenu(el: ET.Element) -> tuple[str, dict]:
        ref, props = "", {}
        for c in el:
            n = _local(c.tag)
            if n == "obj":
                ref = _moref((c.text or "").strip(), "objet")
            elif n == "propSet":
                nom = c.find("{urn:vim25}name")
                val = c.find("{urn:vim25}val")
                if nom is not None and val is not None and nom.text:
                    props[nom.text] = valeur(val)
        return ref, props

    def _vue(self, s: Session, sc: dict, type_obj: str) -> str:
        el = self._soap(s, '<CreateContainerView xmlns="urn:vim25">' + _mo("_this", "ViewManager", sc["viewManager"])
                        + _mo("container", "Folder", sc["rootFolder"]) + f"<type>{_x(type_obj)}</type>"
                        "<recursive>true</recursive></CreateContainerView>", "vue d'inventaire")
        rv = el.find("{urn:vim25}returnval")
        return _moref(rv.text.strip() if rv is not None and rv.text else None, "vue d'inventaire")

    def _detruire_vue(self, s: Session, vue: str) -> None:
        try:
            self._soap(s, '<DestroyView xmlns="urn:vim25">' + _mo("_this", "ContainerView", vue) + "</DestroyView>",
                       "fin de vue")
        except ErreurConnecteur:
            pass

    def _objets_vue(self, s, sc, type_obj, chemins, par_lot, maxi) -> list:
        vue = self._vue(s, sc, type_obj)
        try:
            return self._proprietes(s, sc, type_obj, chemins, vue=vue, par_lot=par_lot, maxi=maxi)
        finally:
            self._detruire_vue(s, vue)


    # --- inventaire ------------------------------------------------------------------------------------------
    def _vm_max(self) -> int:
        v = self.options.get("vm_max", VM_MAX_DEFAUT)
        if isinstance(v, bool) or not isinstance(v, int) or not 0 <= v <= VM_MAX_BORNE:
            raise erreur(T, "cible_invalide", f"option vm_max : entier de 0 à {VM_MAX_BORNE} attendu")
        return v

    def collecter(self) -> Releve:
        vm_max = self._vm_max()
        rel = Releve()
        s, sc = self._ouvrir()
        try:
            about = sc["about"]
            clusters = self._objets_vue(s, sc, "ClusterComputeResource", ("name", "host"), 50, 2000)
            hotes = self._objets_vue(s, sc, "HostSystem", CHEMINS_HOTE, 10, HOTES_MAX)
            stockages = self._objets_vue(s, sc, "Datastore", ("name", "summary", "host"), 100, 10000)
            reseaux = self._objets_vue(s, sc, "Network", ("name",), 200, 20000)
            dvpgs = self._objets_vue(s, sc, "DistributedVirtualPortgroup",
                                     ("name", "key", "config.distributedVirtualSwitch", "config.defaultPortConfig",
                                      "config.uplink"), 200, 20000)
            dvss = self._objets_vue(s, sc, "DistributedVirtualSwitch", ("name", "uuid"), 50, 500)
            vms = self._objets_vue(s, sc, "VirtualMachine", CHEMINS_VM, 100, vm_max) if vm_max else []
            if vm_max and len(vms) >= vm_max:
                rel.avertissements.append(f"{len(vms)} VM relevées : limite vm_max atteinte, liste peut-être incomplète")
            indices = {}
            for ref, p in hotes:
                ns = p.get("configManager.networkSystem")
                if isinstance(ns, str) and p.get("runtime.connectionState") == "connected":
                    indices[ref] = self._indices(s, ns, rel, p.get("name") or ref)
        finally:
            self._fermer(s, sc)
        racine = rel.ajouter(Objet("site", "racine", nettoyer(about.get("fullName") or "vSphere")[:200], {
            "produit": nettoyer(about.get("fullName"))[:200] or None, "version": about.get("version"),
            "type_api": about.get("apiType"), "uuid_instance": about.get("instanceUuid")}))
        o_clusters = {}
        for ref, p in clusters:
            o_clusters[ref] = rel.ajouter(Objet("cluster", ref, nettoyer(p.get("name") or ref), {"plateforme": "vmware"}))
            rel.lier(o_clusters[ref], "membre_de", racine)
        hote_cluster = {h: c for c, p in clusters for h in liste(p.get("host"))}
        o_ds = {}
        for ref, p in stockages:
            sm = p.get("summary") if isinstance(p.get("summary"), dict) else {}
            o_ds[ref] = rel.ajouter(Objet("datastore", ref, nettoyer(p.get("name") or ref), {
                "type": sm.get("type"), "url": nettoyer(sm.get("url"))[:300] or None},
                {"capacite_octets": entier(sm.get("capacity")), "libre_octets": entier(sm.get("freeSpace")),
                 "accessible": booleen(sm.get("accessible"))}))
        refs_dvpg = {ref for ref, _ in dvpgs}
        o_net = {ref: rel.ajouter(Objet("reseau", ref, nettoyer(p.get("name") or ref), {"type": "groupe de ports standard"}))
                 for ref, p in reseaux if ref not in refs_dvpg and not ref.startswith("dvportgroup-")}
        o_dvs = {}
        for ref, p in dvss:
            o_dvs[ref] = rel.ajouter(Objet("commutateur_virtuel", ref, nettoyer(p.get("name") or ref), {
                "type": "commutateur distribué", "uuid_dvs": p.get("uuid")}))
        dvs_par_uuid = {o.attributs.get("uuid_dvs"): o for o in o_dvs.values() if o.attributs.get("uuid_dvs")}
        cle_dvpg = {}
        for ref, p in dvpgs:
            if booleen(p.get("config.uplink")):
                continue                                   # groupe de ports des liaisons montantes du DVS
            vlan = vlan_dvpg(p.get("config.defaultPortConfig"))
            o = rel.ajouter(Objet("reseau", ref, nettoyer(p.get("name") or ref), {
                "type": "groupe de ports distribué", **vlan}))
            o_net[ref] = o
            cle_dvpg[p.get("key")] = o
            d = p.get("config.distributedVirtualSwitch")
            if isinstance(d, str) and d in o_dvs:
                rel.lier(o, "porte", o_dvs[d])
        nets_par_nom = {o.nom: o for o in o_net.values() if o.attributs["type"] == "groupe de ports standard"}
        for ref, p in hotes:
            self._hote(rel, ref, p, o_clusters.get(hote_cluster.get(ref)), racine, o_ds, nets_par_nom, dvs_par_uuid,
                       indices.get(ref, {}))
        for ref, p in vms:
            self._vm(rel, ref, p, o_net, cle_dvpg, o_ds)
        return rel

    def _indices(self, s: Session, ns: str, rel: Releve, nom: str) -> dict:
        try:
            el = self._soap(s, '<QueryNetworkHint xmlns="urn:vim25">' + _mo("_this", "HostNetworkSystem", _moref(ns, "ns"))
                            + "</QueryNetworkHint>", f"voisins CDP / LLDP de {nom}")
        except ErreurConnecteur as e:
            rel.avertissements.append(f"{nom} : voisins CDP / LLDP non lus ({e.detail[:120]})")
            return {}
        sortie = {}
        for rv in el.findall("{urn:vim25}returnval"):
            h = valeur(rv)
            if isinstance(h, dict) and isinstance(h.get("device"), str):
                sortie[h["device"]] = voisins_indice(h)
        return sortie

    def _hote(self, rel, ref, p, cluster, racine, o_ds, nets_par_nom, dvs_par_uuid, indices):
        hw = p.get("summary.hardware") if isinstance(p.get("summary.hardware"), dict) else {}
        si = p.get("hardware.systemInfo") if isinstance(p.get("hardware.systemInfo"), dict) else {}
        serie = si.get("serialNumber")
        for x in liste(si.get("otherIdentifyingInfo")):
            if isinstance(x, dict) and isinstance(x.get("identifierType"), dict) and \
                    x["identifierType"].get("key") in ("ServiceTag", "SerialNumberTag") and not serie:
                serie = x.get("identifierValue")
        prod = p.get("config.product") if isinstance(p.get("config.product"), dict) else {}
        pnics = [x for x in liste(p.get("config.network.pnic")) if isinstance(x, dict)]
        nom = nettoyer(p.get("name") or ref)
        h = rel.ajouter(Objet("hote", ref, nom, {
            "nom_systeme": nom, "plateforme": "vmware", "fabricant": nettoyer(hw.get("vendor")) or None,
            "modele": nettoyer(hw.get("model")) or None, "uuid": (hw.get("uuid") or "").lower() or None,
            "serie": nettoyer(serie) or None, "processeur": nettoyer(hw.get("cpuModel")) or None,
            "coeurs": entier(hw.get("numCpuCores")),
            "memoire_mio": (entier(hw.get("memorySize")) or 0) // 1048576 or None,
            "systeme": nettoyer(prod.get("fullName")) or None,
            "macs": sorted({m for m in (normaliser_mac(x.get("mac")) for x in pnics) if m})},
            {"connexion": p.get("runtime.connectionState"), "maintenance": booleen(p.get("runtime.inMaintenanceMode"))}))
        rel.lier(h, "membre_de", cluster if cluster is not None else racine)
        for d in liste(p.get("datastore")):
            if d in o_ds:
                rel.lier(h, "monte", o_ds[d])
        cartes = {}
        for x in pnics:
            dev = x.get("device")
            if not isinstance(dev, str):
                continue
            mac = normaliser_mac(x.get("mac"))
            ls = x.get("linkSpeed") if isinstance(x.get("linkSpeed"), dict) else {}
            c = rel.ajouter(Objet("interface", f"{ref}:{dev}", dev, {
                "type": "physique", "macs": [mac] if mac else [], "pilote": x.get("driver"), "pci": x.get("pci"),
                "voisins": indices.get(dev, [])},
                {"vitesse_mbps": entier(ls.get("speedMb")), "etat_lien": "up" if ls else "down"}))
            rel.lier(c, "interface_de", h)
            if isinstance(x.get("key"), str):
                cartes[x["key"]] = c
        for v in liste(p.get("config.network.vswitch")):
            if not isinstance(v, dict) or not isinstance(v.get("name"), str):
                continue
            vs = rel.ajouter(Objet("commutateur_virtuel", f"{ref}:vss:{v['name']}", f"{v['name']} ({nom})",
                                   {"type": "commutateur standard", "mtu": entier(v.get("mtu"))}))
            rel.lier(vs, "porte", h)
            for k in liste(v.get("pnic")):
                if k in cartes:
                    rel.lier(vs, "remonte_par", cartes[k])
            for pg in liste(p.get("config.network.portgroup")):
                spec = pg.get("spec") if isinstance(pg, dict) and isinstance(pg.get("spec"), dict) else {}
                if spec.get("vswitchName") == v["name"] and spec.get("name") in nets_par_nom:
                    n = nets_par_nom[spec["name"]]
                    vid = entier(spec.get("vlanId"))
                    rel.lier(n, "porte", vs, vlan=vid)
                    if vid is not None:
                        vl = n.attributs.setdefault("vlans_vus", [])
                        if vid not in vl:
                            vl.append(vid)
                            vl.sort()
        for px in liste(p.get("config.network.proxySwitch")):
            if not isinstance(px, dict):
                continue
            d = dvs_par_uuid.get(px.get("dvsUuid"))
            if d is not None:
                rel.lier(d, "porte", h)
                for k in liste(px.get("pnic")):
                    if k in cartes:
                        rel.lier(d, "remonte_par", cartes[k])
        ips = []
        for vn in liste(p.get("config.network.vnic")):
            spec = vn.get("spec") if isinstance(vn, dict) and isinstance(vn.get("spec"), dict) else {}
            ip = spec.get("ip") if isinstance(spec.get("ip"), dict) else {}
            if isinstance(ip.get("ipAddress"), str) and ip["ipAddress"]:
                ips.append(ip["ipAddress"])
        h.attributs["ips"] = sorted(set(ips))[:64]

    def _vm(self, rel, ref, p, o_net, cle_dvpg, o_ds):
        devs = [d for d in liste(p.get("config.hardware.device")) if isinstance(d, dict)]
        cartes, disques, macs = [], [], []
        for d in devs:
            if "macAddress" in d:
                mac = normaliser_mac(d.get("macAddress"))
                b = d.get("backing") if isinstance(d.get("backing"), dict) else {}
                reseau = None
                if isinstance(b.get("network"), str) and b["network"] in o_net:
                    reseau = o_net[b["network"]]
                elif isinstance(b.get("port"), dict) and b["port"].get("portgroupKey") in cle_dvpg:
                    reseau = cle_dvpg[b["port"]["portgroupKey"]]
                info = d.get("deviceInfo") if isinstance(d.get("deviceInfo"), dict) else {}
                cartes.append({"libelle": nettoyer(info.get("label")) or None, "mac": mac,
                               "modele": d.get("_type"), "reseau": reseau.nom if reseau else None})
                if mac:
                    macs.append(mac)
                if reseau is not None:
                    rel.lier(("vm", ref), "connecte_a", reseau)
            elif d.get("_type") == "VirtualDisk":
                b = d.get("backing") if isinstance(d.get("backing"), dict) else {}
                info = d.get("deviceInfo") if isinstance(d.get("deviceInfo"), dict) else {}
                disques.append({"libelle": nettoyer(info.get("label")) or None,
                                "taille_octets": entier(d.get("capacityInBytes")),
                                "fichier": nettoyer(b.get("fileName"))[:300] or None})
        ips = []
        for n in liste(p.get("guest.net")):
            if isinstance(n, dict):
                # ipConfig.ipAddress[].ipAddress (GuestNicInfo.ipConfig) ; ipAddress[] déprécié depuis 5.0, en repli
                cfg = n.get("ipConfig") if isinstance(n.get("ipConfig"), dict) else {}
                ips += [a.get("ipAddress") for a in liste(cfg.get("ipAddress"))
                        if isinstance(a, dict) and isinstance(a.get("ipAddress"), str)]
                ips += [x for x in liste(n.get("ipAddress")) if isinstance(x, str)]
        nom = nettoyer(p.get("name") or ref)
        rel.ajouter(Objet("vm", ref, nom, {
            "plateforme": "vmware", "uuid": (p.get("config.uuid") or "").lower() or None,
            "uuid_instance": p.get("config.instanceUuid"), "modele_vm": booleen(p.get("config.template")),
            "systeme": nettoyer(p.get("config.guestFullName")) or None,
            "nom_invite": nettoyer(p.get("guest.hostName")) or None, "vcpu": entier(p.get("config.hardware.numCPU")),
            "memoire_mio": entier(p.get("config.hardware.memoryMB")), "macs": macs, "cartes": cartes,
            "disques": disques,
            "ips": sorted(set(ips))[:64]}, {"etat": p.get("runtime.powerState")}))
        hote = p.get("runtime.host")
        if isinstance(hote, str):
            rel.lier(("vm", ref), "heberge_par", ("hote", hote))
        for d in liste(p.get("datastore")):
            if d in o_ds:
                rel.lier(("vm", ref), "stocke_sur", o_ds[d])


def vlan_dvpg(cfg) -> dict:
    """config.defaultPortConfig d'un groupe de ports distribué → {vlan} ou {vlans_etiquetes}."""
    if not isinstance(cfg, dict) or not isinstance(cfg.get("vlan"), dict):
        return {}
    v = cfg["vlan"]
    t = v.get("_type", "")
    if t.endswith("VlanIdSpec") and entier(v.get("vlanId")) is not None:
        return {"vlan": entier(v["vlanId"])}
    if t.endswith("TrunkVlanSpec"):
        plages = [x for x in liste(v.get("vlanId")) if isinstance(x, dict)]
        return {"vlans_etiquetes": [f"{x.get('start')}-{x.get('end')}" if x.get("start") != x.get("end")
                                    else str(x.get("start")) for x in plages][:256]}
    if t.endswith("PvlanSpec"):
        return {"pvlan": entier(v.get("pvlanId"))}
    return {}


def voisins_indice(h: dict) -> list[dict]:
    """PhysicalNic.NetworkHint → voisins {protocole, chassis, port, port_desc, systeme}."""
    sortie = []
    cdp = h.get("connectedSwitchPort")
    if isinstance(cdp, dict) and (cdp.get("devId") or cdp.get("portId")):
        sortie.append({"protocole": "cdp", "chassis": None, "systeme": nettoyer(cdp.get("devId"))[:200] or None,
                       "port": nettoyer(cdp.get("portId"))[:200] or None, "port_desc": None,
                       "adresse": nettoyer(cdp.get("address"))[:60] or None,
                       "plateforme": nettoyer(cdp.get("hardwarePlatform"))[:200] or None})
    ll = h.get("lldpInfo")
    if isinstance(ll, dict) and (ll.get("chassisId") or ll.get("portId")):
        params = {x.get("key"): x.get("value") for x in liste(ll.get("parameter")) if isinstance(x, dict)}
        sortie.append({"protocole": "lldp", "chassis": nettoyer(ll.get("chassisId"))[:200] or None,
                       "port": nettoyer(ll.get("portId"))[:200] or None,
                       "port_desc": nettoyer(params.get("Port Description"))[:200] or None,
                       "systeme": nettoyer(params.get("System Name"))[:200] or None})
    return sortie
