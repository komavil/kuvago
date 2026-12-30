# SPDX-License-Identifier: AGPL-3.0-or-later
"""Connecteur vSphere contre un faux serveur SOAP /sdk local (127.0.0.1, données inventées) : inventaire d'un vCenter
(cluster, hôtes, cartes physiques et voisins CDP / LLDP par QueryNetworkHint, vSwitch, vDS, groupes de ports et VLAN,
datastores, VM), pagination du PropertyCollector, bornes, hôte déconnecté, lecture seule, refus (empreinte,
identifiants, XML dangereux, références d'objet invalides).

Forme des réponses : celle du SDK vim25 — xsi:type seulement sur `val` et sur les éléments polymorphes (périphériques,
backing, spécification de VLAN, valeur de KeyAnyValue) ; les scalaires imbriqués (memorySize, vlanId, speedMb,
capacity…) arrivent sans type, en texte."""
import json
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape

import pytest
from app.connecteurs import ErreurConnecteur, verifier_releve, vsphere
from outils import ServeurTLS, feuille
from outils_connecteurs import cible, cible_autre_empreinte, toutes_les_entetes

SOAP = "http://schemas.xmlsoap.org/soap/envelope/"
XSI = "http://www.w3.org/2001/XMLSchema-instance"
VIM = "{urn:vim25}"
UTILISATEUR, MDP = "lecteur@vsphere.local", "Mdp-de-test-tres-secret-7"
COOKIE = "52aa0000-0000-4000-8000-0000000000c0"
DVS_UUID = "50 2a 00 00 00 00 00 01-00 00 00 00 00 00 00 01"
OPS_LECTURE = {"RetrieveServiceContent", "Login", "Logout", "CreateContainerView", "DestroyView",
               "RetrievePropertiesEx", "ContinueRetrievePropertiesEx", "CancelRetrievePropertiesEx",
               "QueryNetworkHint"}


def _env(corps: str) -> bytes:
    return (f'<?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope xmlns:soapenv="{SOAP}" '
            f'xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:xsi="{XSI}"><soapenv:Body>{corps}'
            "</soapenv:Body></soapenv:Envelope>").encode()


def _faute(nom: str, msg: str = "faute") -> tuple:
    return 500, _env(f"<soapenv:Fault><faultcode>ServerFaultCode</faultcode><faultstring>{escape(msg)}</faultstring>"
                     f'<detail><{nom}Fault xmlns="urn:vim25" xsi:type="{nom}"/></detail></soapenv:Fault>')


def _rep(op: str, interieur: str = "") -> tuple:
    return 200, _env(f'<{op}Response xmlns="urn:vim25">{interieur}</{op}Response>')


def _v(t: str, contenu: str) -> str:
    return f'<val xsi:type="{t}">{contenu}</val>'


def _vmo(t: str, ref: str) -> str:
    return f'<val type="{t}" xsi:type="ManagedObjectReference">{ref}</val>'


def _tmo(t: str, *refs: str) -> str:
    return _v("ArrayOfManagedObjectReference", "".join(
        f'<ManagedObjectReference type="{t}" xsi:type="ManagedObjectReference">{r}</ManagedObjectReference>'
        for r in refs))


def _pnic(dev: str, mac: str, vitesse: int | None) -> str:
    lien = f"<linkSpeed><speedMb>{vitesse}</speedMb><duplex>true</duplex></linkSpeed>" if vitesse else ""
    return (f"<PhysicalNic><key>key-vim.host.PhysicalNic-{dev}</key><device>{dev}</device><pci>0000:3b:00.{dev[-1]}"
            f"</pci><driver>pilote-exemple</driver>{lien}<validLinkSpecification><speedMb>10000</speedMb>"
            f"<duplex>true</duplex></validLinkSpecification><wakeOnLanSupported>false</wakeOnLanSupported>"
            f"<mac>{mac}</mac><resourcePoolSchedulerAllowed>true</resourcePoolSchedulerAllowed></PhysicalNic>")


def _portgroup(nom: str, vlan: int, vswitch: str = "vSwitch0") -> str:
    return (f"<HostPortGroup><key>key-vim.host.PortGroup-{nom}</key><vswitch>key-vim.host.VirtualSwitch-{vswitch}"
            f"</vswitch><spec><name>{nom}</name><vlanId>{vlan}</vlanId><vswitchName>{vswitch}</vswitchName><policy/>"
            "</spec></HostPortGroup>")


def _hw(vendor: str, model: str, uuid: str, coeurs: int, memoire: int) -> str:
    return _v("HostHardwareSummary", f"<vendor>{vendor}</vendor><model>{model}</model><uuid>{uuid}</uuid>"
                                     f"<memorySize>{memoire}</memorySize><cpuModel>Processeur exemple 2,1 GHz"
                                     f"</cpuModel><cpuMhz>2100</cpuMhz><numCpuPkgs>2</numCpuPkgs>"
                                     f"<numCpuCores>{coeurs}</numCpuCores><numCpuThreads>{2 * coeurs}</numCpuThreads>"
                                     "<numNics>2</numNics><numHBAs>1</numHBAs>")


def _nic(type_: str, cle: int, mac: str, backing: str, label: str) -> str:
    return (f'<VirtualDevice xsi:type="{type_}"><key>{cle}</key><deviceInfo><label>{label}</label><summary>x</summary>'
            f"</deviceInfo>{backing}<connectable><startConnected>true</startConnected><allowGuestControl>true"
            f"</allowGuestControl><connected>true</connected></connectable><controllerKey>100</controllerKey>"
            f"<unitNumber>7</unitNumber><addressType>assigned</addressType><macAddress>{mac}</macAddress>"
            "<wakeOnLanEnabled>true</wakeOnLanEnabled></VirtualDevice>")


def _reseau_std(ref: str, nom: str) -> str:
    return (f'<backing xsi:type="VirtualEthernetCardNetworkBackingInfo"><deviceName>{nom}</deviceName>'
            f'<useAutoDetect>false</useAutoDetect><network type="Network">{ref}</network></backing>')


def _port_dvs(cle: str) -> str:
    return (f'<backing xsi:type="VirtualEthernetCardDistributedVirtualPortBackingInfo"><port><switchUuid>{DVS_UUID}'
            f"</switchUuid><portgroupKey>{cle}</portgroupKey><portKey>12</portKey><connectionCookie>4</connectionCookie>"
            "</port></backing>")


def _disque(cle: int, fichier: str, ds: str, octets: int) -> str:
    return (f'<VirtualDevice xsi:type="VirtualDisk"><key>{cle}</key><deviceInfo><label>Hard disk 1</label>'
            f'<summary>x</summary></deviceInfo><backing xsi:type="VirtualDiskFlatVer2BackingInfo"><fileName>{fichier}'
            f'</fileName><datastore type="Datastore">{ds}</datastore><diskMode>persistent</diskMode>'
            f"<thinProvisioned>true</thinProvisioned></backing><controllerKey>1000</controllerKey><unitNumber>0"
            f"</unitNumber><capacityInKB>{octets // 1024}</capacityInKB><capacityInBytes>{octets}</capacityInBytes>"
            "</VirtualDevice>")


def _summary_ds(ref: str, nom: str, type_: str, url: str, cap: int, libre: int) -> str:
    return _v("DatastoreSummary", f'<datastore type="Datastore">{ref}</datastore><name>{nom}</name><url>{url}</url>'
                                  f"<capacity>{cap}</capacity><freeSpace>{libre}</freeSpace><accessible>true"
                                  f"</accessible><multipleHostAccess>false</multipleHostAccess><type>{type_}</type>"
                                  "<maintenanceMode>normal</maintenanceMode>")


def inventaire() -> dict:
    """{type de vue: {moref: {chemin: <val>…</val>}}} : un vCenter inventé (un cluster de deux hôtes, dont un
    déconnecté, un hôte seul, un vDS, cinq réseaux, deux datastores, trois VM dont un modèle)."""
    h10 = {
        "name": _v("xsd:string", "esx-a.exemple.test"), "parent": _vmo("ClusterComputeResource", "domain-c7"),
        "runtime.connectionState": _v("HostSystemConnectionState", "connected"),
        "runtime.inMaintenanceMode": _v("xsd:boolean", "false"),
        "summary.hardware": _hw("Fabricant Exemple", "Serveur X1", "4C4C4544-0000-1000-8000-00000000000A", 16,
                                68719476736),
        "hardware.systemInfo": _v("HostSystemInfo", "<vendor>Fabricant Exemple</vendor><model>Serveur X1</model>"
                                                    "<uuid>4c4c4544-0000-1000-8000-00000000000a</uuid>"
                                                    "<otherIdentifyingInfo><identifierValue>TAG-A1</identifierValue>"
                                                    "<identifierType><label>Service tag</label><summary>x</summary>"
                                                    "<key>ServiceTag</key></identifierType></otherIdentifyingInfo>"
                                                    "<serialNumber>SN-A-0001</serialNumber>"),
        "config.product": _v("AboutInfo", "<name>VMware ESXi</name><fullName>VMware ESXi 8.0.3 build-24280767"
                                          "</fullName><vendor>VMware, Inc.</vendor><version>8.0.3</version>"
                                          "<build>24280767</build><apiType>HostAgent</apiType>"),
        "config.network.pnic": _v("ArrayOfPhysicalNic", _pnic("vmnic0", "02:00:00:0a:00:01", 10000)
                                  + _pnic("vmnic1", "02:00:00:0A:00:02", 25000) + _pnic("vmnic2", "02-00-00-0a-00-03",
                                                                                         None)),
        "config.network.vnic": _v("ArrayOfHostVirtualNic", "<HostVirtualNic><device>vmk0</device>"
                                  "<key>key-vim.host.VirtualNic-vmk0</key><portgroup>Management Network</portgroup>"
                                  "<spec><ip><dhcp>false</dhcp><ipAddress>192.0.2.11</ipAddress><subnetMask>"
                                  "255.255.255.0</subnetMask></ip><mac>02:00:00:0a:01:00</mac><mtu>1500</mtu></spec>"
                                  "<port>key-vim.host.PortGroup.Port-1</port></HostVirtualNic>"),
        "config.network.vswitch": _v("ArrayOfHostVirtualSwitch", "<HostVirtualSwitch><name>vSwitch0</name>"
                                     "<key>key-vim.host.VirtualSwitch-vSwitch0</key><numPorts>2560</numPorts>"
                                     "<numPortsAvailable>2540</numPortsAvailable><mtu>1500</mtu>"
                                     "<portgroup>key-vim.host.PortGroup-VM Network</portgroup>"
                                     "<portgroup>key-vim.host.PortGroup-pg-vlan20</portgroup>"
                                     "<pnic>key-vim.host.PhysicalNic-vmnic0</pnic></HostVirtualSwitch>"),
        "config.network.portgroup": _v("ArrayOfHostPortGroup", _portgroup("VM Network", 0) + _portgroup("pg-vlan20", 20)
                                       + _portgroup("Management Network", 0)),
        "config.network.proxySwitch": _v("ArrayOfHostProxySwitch", f"<HostProxySwitch><dvsUuid>{DVS_UUID}</dvsUuid>"
                                         "<dvsName>dvs-a</dvsName><key>key-proxy</key><numPorts>512</numPorts>"
                                         "<pnic>key-vim.host.PhysicalNic-vmnic1</pnic><mtu>9000</mtu>"
                                         "</HostProxySwitch>"),
        "datastore": _tmo("Datastore", "datastore-1", "datastore-2"),
        "configManager.networkSystem": _vmo("HostNetworkSystem", "networkSystem-10"),
    }
    h11 = {   # hôte déconnecté : ni config ni hardware (pièges de l'étude)
        "name": _v("xsd:string", "esx-b.exemple.test"), "parent": _vmo("ClusterComputeResource", "domain-c7"),
        "runtime.connectionState": _v("HostSystemConnectionState", "disconnected"),
        "runtime.inMaintenanceMode": _v("xsd:boolean", "false"),
        "summary.hardware": _hw("Fabricant Exemple", "Serveur X1", "4c4c4544-0000-1000-8000-00000000000b", 16,
                                68719476736),
        "configManager.networkSystem": _vmo("HostNetworkSystem", "networkSystem-11"),
    }
    h12 = {   # hôte seul (hors cluster), carte sans voisin CDP ni LLDP
        "name": _v("xsd:string", "esx-c.exemple.test"), "parent": _vmo("ComputeResource", "domain-s20"),
        "runtime.connectionState": _v("HostSystemConnectionState", "connected"),
        "runtime.inMaintenanceMode": _v("xsd:boolean", "true"),
        "summary.hardware": _hw("Autre Fabricant", "Serveur Y", "00000000-0000-0000-0000-00000000000c", 8,
                                34359738368),
        "hardware.systemInfo": _v("HostSystemInfo", "<vendor>Autre Fabricant</vendor><model>Serveur Y</model>"
                                                    "<uuid>00000000-0000-0000-0000-00000000000c</uuid>"
                                                    "<otherIdentifyingInfo><identifierValue>TAG-C3</identifierValue>"
                                                    "<identifierType><label>Service tag</label><summary>x</summary>"
                                                    "<key>ServiceTag</key></identifierType></otherIdentifyingInfo>"),
        "config.network.pnic": _v("ArrayOfPhysicalNic", _pnic("vmnic0", "02:00:00:0c:00:01", 1000)),
        "datastore": _tmo("Datastore", "datastore-2"),
        "configManager.networkSystem": _vmo("HostNetworkSystem", "networkSystem-12"),
    }
    vm100 = {
        "name": _v("xsd:string", "app-01"), "config.uuid": _v("xsd:string", "4211AAAA-0000-4000-8000-000000000100"),
        "config.instanceUuid": _v("xsd:string", "5011aaaa-0000-4000-8000-000000000100"),
        "config.template": _v("xsd:boolean", "false"),
        "config.guestFullName": _v("xsd:string", "Debian GNU/Linux 12 (64-bit)"),
        "config.hardware.numCPU": _v("xsd:int", "4"), "config.hardware.memoryMB": _v("xsd:int", "8192"),
        "config.hardware.device": _v("ArrayOfVirtualDevice",
                                     '<VirtualDevice xsi:type="VirtualIDEController"><key>200</key><deviceInfo>'
                                     "<label>IDE 0</label><summary>IDE 0</summary></deviceInfo><busNumber>0"
                                     "</busNumber></VirtualDevice>"
                                     + _disque(2000, "[ds-local-a] app-01/app-01.vmdk", "datastore-1", 42949672960)
                                     + _nic("VirtualVmxnet3", 4000, "02:00:00:00:01:00",
                                            _reseau_std("network-2", "pg-vlan20"), "Network adapter 1")
                                     + _nic("VirtualE1000e", 4001, "02:00:00:00:01:01", _port_dvs("dvportgroup-30"),
                                            "Network adapter 2")),
        "runtime.host": _vmo("HostSystem", "host-10"),
        "runtime.powerState": _v("VirtualMachinePowerState", "poweredOn"),
        "guest.net": _v("ArrayOfGuestNicInfo", "<GuestNicInfo><network>pg-vlan20</network><ipAddress>192.0.2.50"
                                               "</ipAddress><ipAddress>2001:db8::50</ipAddress><macAddress>"
                                               "02:00:00:00:01:00</macAddress><connected>true</connected>"
                                               "<deviceConfigId>4000</deviceConfigId><ipConfig><ipAddress><ipAddress>192.0.2.51"
                                               "</ipAddress><prefixLength>24</prefixLength></ipAddress></ipConfig>"
                                               "</GuestNicInfo>"),
        "guest.hostName": _v("xsd:string", "app-01.exemple.test"),
        "datastore": _tmo("Datastore", "datastore-1"),
        "network": _tmo("Network", "network-2", "dvportgroup-30"),
    }
    vm101 = {
        "name": _v("xsd:string", "modele-debian"),
        "config.uuid": _v("xsd:string", "4211aaaa-0000-4000-8000-000000000101"),
        "config.instanceUuid": _v("xsd:string", "5011aaaa-0000-4000-8000-000000000101"),
        "config.template": _v("xsd:boolean", "true"), "config.hardware.numCPU": _v("xsd:int", "2"),
        "config.hardware.memoryMB": _v("xsd:int", "2048"),
        "config.hardware.device": _v("ArrayOfVirtualDevice", _nic("VirtualVmxnet3", 4000, "02:00:00:00:01:10",
                                                                  _reseau_std("network-1", "VM Network"),
                                                                  "Network adapter 1")),
        "runtime.host": _vmo("HostSystem", "host-11"),
        "runtime.powerState": _v("VirtualMachinePowerState", "poweredOff"),
        "datastore": _tmo("Datastore", "datastore-2"), "network": _tmo("Network", "network-1"),
    }
    vm102 = {
        "name": _v("xsd:string", "base-02"), "config.uuid": _v("xsd:string", "4211aaaa-0000-4000-8000-000000000102"),
        "config.template": _v("xsd:boolean", "false"),
        "config.hardware.device": _v("ArrayOfVirtualDevice", _disque(2000, "[nfs-partage] base-02/base-02.vmdk",
                                                                     "datastore-2", 10737418240)),
        "runtime.host": _vmo("HostSystem", "host-12"),
        "runtime.powerState": _v("VirtualMachinePowerState", "poweredOff"),
        "datastore": _tmo("Datastore", "datastore-2"),
    }
    vlan30 = ('<vlan xsi:type="VmwareDistributedVirtualSwitchVlanIdSpec"><inherited>false</inherited>'
              "<vlanId>30</vlanId></vlan>")
    tronc = ('<vlan xsi:type="VmwareDistributedVirtualSwitchTrunkVlanSpec"><inherited>false</inherited>'
             "<vlanId><start>100</start><end>199</end></vlanId><vlanId><start>300</start><end>300</end></vlanId></vlan>")
    tout = ('<vlan xsi:type="VmwareDistributedVirtualSwitchTrunkVlanSpec"><inherited>false</inherited>'
            "<vlanId><start>0</start><end>4094</end></vlanId></vlan>")

    def dvpg(nom, cle, vlan, uplink):
        return {"name": _v("xsd:string", nom), "key": _v("xsd:string", cle),
                "config.distributedVirtualSwitch": _vmo("VmwareDistributedVirtualSwitch", "dvs-1"),
                "config.defaultPortConfig": _v("VMwareDVSPortSetting", "<blocked><inherited>false</inherited>"
                                                                       f"<value>false</value></blocked>{vlan}"),
                "config.uplink": _v("xsd:boolean", "true" if uplink else "false")}
    return {
        "ClusterComputeResource": {"domain-c7": {"name": _v("xsd:string", "cluster-a"),
                                                 "host": _tmo("HostSystem", "host-10", "host-11")}},
        "HostSystem": {"host-10": h10, "host-11": h11, "host-12": h12},
        "Datastore": {
            "datastore-1": {"name": _v("xsd:string", "ds-local-a"),
                            "summary": _summary_ds("datastore-1", "ds-local-a", "VMFS",
                                                   "ds:///vmfs/volumes/00000000-00000000-0000-000000000001/",
                                                   1099511627776, 549755813888)},
            "datastore-2": {"name": _v("xsd:string", "nfs-partage"),
                            "summary": _summary_ds("datastore-2", "nfs-partage", "NFS",
                                                   "ds:///vmfs/volumes/00000000-00000000-0000-000000000002/",
                                                   2199023255552, 1099511627776)}},
        "Network": {"network-1": {"name": _v("xsd:string", "VM Network")},
                    "network-2": {"name": _v("xsd:string", "pg-vlan20")},
                    "dvportgroup-30": {"name": _v("xsd:string", "dpg-serveurs")},
                    "dvportgroup-31": {"name": _v("xsd:string", "dvs-a-uplinks")},
                    "dvportgroup-32": {"name": _v("xsd:string", "dpg-tronc")}},
        "DistributedVirtualPortgroup": {"dvportgroup-30": dvpg("dpg-serveurs", "dvportgroup-30", vlan30, False),
                                        "dvportgroup-31": dvpg("dvs-a-uplinks", "dvportgroup-31", tout, True),
                                        "dvportgroup-32": dvpg("dpg-tronc", "dvportgroup-32", tronc, False)},
        "DistributedVirtualSwitch": {"dvs-1": {"name": _v("xsd:string", "dvs-a"), "uuid": _v("xsd:string", DVS_UUID)}},
        "VirtualMachine": {"vm-100": vm100, "vm-101": vm101, "vm-102": vm102},
    }


INDICES = {
    "networkSystem-10": (
        "<returnval><device>vmnic0</device><connectedSwitchPort><cdpVersion>2</cdpVersion><timeout>0</timeout>"
        "<ttl>173</ttl><samples>100</samples><devId>sw-a.exemple.test</devId><address>192.0.2.2</address>"
        "<portId>GigabitEthernet1/0/1</portId><deviceCapability><routerSwitching>false</routerSwitching>"
        "</deviceCapability><softwareVersion>logiciel exemple</softwareVersion><hardwarePlatform>plateforme exemple"
        "</hardwarePlatform><ipPrefix>0.0.0.0</ipPrefix><ipPrefixLen>0</ipPrefixLen><vlan>1</vlan>"
        "<fullDuplex>true</fullDuplex><mtu>1500</mtu><systemName>sw-a</systemName></connectedSwitchPort></returnval>"
        "<returnval><device>vmnic1</device><lldpInfo><chassisId>02:00:00:00:00:aa</chassisId>"
        "<portId>ethernet1/1/5</portId><timeToLive>120</timeToLive><parameter><key>Port Description</key>"
        '<value xsi:type="xsd:string">vers esx-a</value></parameter><parameter><key>System Name</key>'
        '<value xsi:type="xsd:string">sw-b</value></parameter></lldpInfo></returnval>'
        "<returnval><device>vmnic2</device></returnval>"),
    "networkSystem-12": "<returnval><device>vmnic0</device></returnval>",
}


class FauxVSphere:
    """Routes SOAP d'un vCenter inventé ; `ops` = opérations reçues, `vues` = types des vues créées."""

    def __init__(self, lot: int = 2, doctype: bool = False, indices_refuses: bool = False):
        self.lot, self.doctype, self.indices_refuses = lot, doctype, indices_refuses
        self.inv = inventaire()
        self.jetons: dict = {}
        self.ops: list[str] = []
        self.vues: dict[str, str] = {}
        self.indices_demandes: list[str] = []
        self.cookie_absent = False

    def routes(self) -> dict:
        return {("GET", "/sdk/vimServiceVersions.xml"): self.versions, ("POST", "/sdk"): self.sdk}

    def versions(self, q):
        return 200, (b'<?xml version="1.0" encoding="UTF-8" ?><namespaces version="1.0"><namespace>'
                     b"<name>urn:vim25</name><version>8.0.3.0</version><priorVersions><version>8.0.2.0</version>"
                     b"</priorVersions></namespace></namespaces>")

    def sdk(self, q):
        corps = ET.fromstring(q["corps"]).find(f"{{{SOAP}}}Body")[0]
        op = corps.tag.split("}")[1]
        self.ops.append(op)
        if op == "RetrieveServiceContent":
            return self.contenu()
        if op == "Login":
            if corps.findtext(f"{VIM}userName") != UTILISATEUR or corps.findtext(f"{VIM}password") != MDP:
                return _faute("InvalidLogin", "Cannot complete login due to an incorrect user name or password.")
            ent = {} if self.cookie_absent else {"Set-Cookie": f'vmware_soap_session="{COOKIE}"; Path=/; HttpOnly; '
                                                                "Secure;"}
            return (*_rep("Login", "<returnval><key>s1</key><userName>lecteur</userName></returnval>"), ent)
        if f'vmware_soap_session="{COOKIE}"' not in q["entetes"].get("Cookie", ""):
            return _faute("NotAuthenticated", "session non authentifiée")
        return getattr(self, "op_" + op)(corps)

    def contenu(self):
        x = ('<returnval><rootFolder type="Folder">group-d1</rootFolder>'
             '<propertyCollector type="PropertyCollector">propertyCollector</propertyCollector>'
             '<viewManager type="ViewManager">ViewManager</viewManager>'
             "<about><name>VMware vCenter Server</name><fullName>VMware vCenter Server 8.0.3 build-24322831</fullName>"
             "<vendor>VMware, Inc.</vendor><version>8.0.3</version><build>24322831</build><apiType>VirtualCenter"
             "</apiType><apiVersion>8.0.3.0</apiVersion><instanceUuid>0f0e0d0c-0000-4000-8000-000000000001"
             "</instanceUuid></about>"
             '<sessionManager type="SessionManager">SessionManager</sessionManager></returnval>')
        code, corps = _rep("RetrieveServiceContent", x)
        if self.doctype:
            corps = corps.replace(b"?>", b'?><!DOCTYPE b [<!ENTITY a "aaaa">]>', 1)
        return code, corps

    def op_Logout(self, c):
        return _rep("Logout")

    def op_CreateContainerView(self, c):
        t = c.findtext(f"{VIM}type")
        vue = f"session[52aa]vue-{len(self.vues)}"
        self.vues[vue] = t
        return _rep("CreateContainerView", f'<returnval type="ContainerView">{vue}</returnval>')

    def op_DestroyView(self, c):
        self.vues.pop(c.findtext(f"{VIM}_this"))
        return _rep("DestroyView")

    def op_CancelRetrievePropertiesEx(self, c):
        self.jetons.pop(c.findtext(f"{VIM}token"), None)
        return _rep("CancelRetrievePropertiesEx")

    def op_RetrievePropertiesEx(self, c):
        spec = c.find(f"{VIM}specSet")
        ps = spec.find(f"{VIM}propSet")
        type_, chemins = ps.findtext(f"{VIM}type"), [p.text for p in ps.findall(f"{VIM}pathSet")]
        obj = spec.find(f"{VIM}objectSet/{VIM}obj")
        assert obj.get("type") == "ContainerView" and self.vues[obj.text] == type_
        objets = self.inv[type_]
        rendus = []
        for ref, props in objets.items():
            t_obj = "DistributedVirtualPortgroup" if ref.startswith("dvportgroup-") else \
                "VmwareDistributedVirtualSwitch" if ref.startswith("dvs-") else type_
            p = "".join(f"<propSet><name>{k}</name>{props[k]}</propSet>" for k in chemins if k in props)
            rendus.append(f'<objects><obj type="{t_obj}">{ref}</obj>{p}</objects>')
        maxi = int(c.findtext(f"{VIM}options/{VIM}maxObjects") or 100)
        return self._lot("RetrievePropertiesEx", rendus, min(maxi, self.lot))

    def op_ContinueRetrievePropertiesEx(self, c):
        rendus, n = self.jetons.pop(c.findtext(f"{VIM}token"))
        return self._lot("ContinueRetrievePropertiesEx", rendus, n)

    def _lot(self, op, rendus, n):
        tete, reste = rendus[:n], rendus[n:]
        jeton = ""
        if reste:
            j = f"jeton-{len(self.ops)}"
            self.jetons[j] = (reste, n)
            jeton = f"<token>{j}</token>"
        return _rep(op, f"<returnval>{jeton}{''.join(tete)}</returnval>" if tete else "")

    def op_QueryNetworkHint(self, c):
        ns = c.findtext(f"{VIM}_this")
        self.indices_demandes.append(ns)
        if self.indices_refuses:
            return _faute("NoPermission", "Permission to perform this operation was denied.")
        return _rep("QueryNetworkHint", INDICES.get(ns, ""))


@pytest.fixture
def cert():
    return feuille("vcenter.exemple.test", ("localhost", "127.0.0.1"))


def _collecter(cert, faux, secret=None, **options):
    c, k = cert
    with ServeurTLS([c], k, faux.routes()) as srv:
        r = vsphere.VSphere(cible(srv, c, **options),
                            secret or {"utilisateur": UTILISATEUR, "mot_de_passe": MDP}).collecter()
    return r, srv


def _objets(r):
    return {(o.type, o.ref): o for o in r.objets}


def _liens(r):
    return {(li.source, li.type, li.dest) for li in r.liens}


def test_collecte_vcenter(cert):
    faux = FauxVSphere()
    r, srv = _collecter(cert, faux)
    r = verifier_releve(r)
    o = _objets(r)
    assert {t for t, _ in o} == {"site", "cluster", "hote", "interface", "commutateur_virtuel", "reseau", "datastore",
                                 "vm"}
    assert o[("site", "racine")].attributs["version"] == "8.0.3"
    assert o[("site", "racine")].attributs["type_api"] == "VirtualCenter"

    h = o[("hote", "host-10")]
    assert h.nom == "esx-a.exemple.test"
    assert h.attributs["uuid"] == "4c4c4544-0000-1000-8000-00000000000a"            # mis en minuscules
    assert h.attributs["serie"] == "SN-A-0001" and h.attributs["fabricant"] == "Fabricant Exemple"
    assert h.attributs["coeurs"] == 16 and h.attributs["memoire_mio"] == 65536
    assert h.attributs["systeme"] == "VMware ESXi 8.0.3 build-24280767"
    assert h.attributs["macs"] == ["02:00:00:0a:00:01", "02:00:00:0a:00:02", "02:00:00:0a:00:03"]
    assert h.attributs["ips"] == ["192.0.2.11"]
    assert h.mesures == {"connexion": "connected", "maintenance": False}
    assert o[("hote", "host-12")].attributs["serie"] == "TAG-C3"                   # repli otherIdentifyingInfo
    assert o[("hote", "host-12")].mesures["maintenance"] is True

    n0, n1, n2 = (o[("interface", f"host-10:vmnic{i}")] for i in range(3))
    assert n0.attributs["macs"] == ["02:00:00:0a:00:01"] and n0.mesures == {"vitesse_mbps": 10000, "etat_lien": "up"}
    assert n2.mesures == {"vitesse_mbps": None, "etat_lien": "down"}               # linkSpeed absent = lien coupé
    assert n0.attributs["voisins"] == [{"protocole": "cdp", "chassis": None, "systeme": "sw-a.exemple.test",
                                        "port": "GigabitEthernet1/0/1", "port_desc": None, "adresse": "192.0.2.2",
                                        "plateforme": "plateforme exemple"}]
    assert n1.attributs["voisins"] == [{"protocole": "lldp", "chassis": "02:00:00:00:00:aa", "port": "ethernet1/1/5",
                                        "port_desc": "vers esx-a", "systeme": "sw-b"}]
    assert n2.attributs["voisins"] == [] and o[("interface", "host-12:vmnic0")].attributs["voisins"] == []

    assert o[("reseau", "network-2")].attributs == {"type": "groupe de ports standard", "vlans_vus": [20]}
    assert o[("reseau", "dvportgroup-30")].attributs == {"type": "groupe de ports distribué", "vlan": 30}
    assert o[("reseau", "dvportgroup-32")].attributs["vlans_etiquetes"] == ["100-199", "300"]
    assert ("reseau", "dvportgroup-31") not in o                                   # liaisons montantes du vDS
    assert o[("commutateur_virtuel", "dvs-1")].attributs["uuid_dvs"] == DVS_UUID
    assert o[("commutateur_virtuel", "host-10:vss:vSwitch0")].attributs["mtu"] == 1500
    ds = o[("datastore", "datastore-1")]
    assert ds.attributs["type"] == "VMFS" and ds.mesures["capacite_octets"] == 1099511627776
    assert ds.mesures["libre_octets"] == 549755813888 and ds.mesures["accessible"] is True

    vm = o[("vm", "vm-100")]
    assert vm.attributs["uuid"] == "4211aaaa-0000-4000-8000-000000000100"
    assert vm.attributs["uuid_instance"] == "5011aaaa-0000-4000-8000-000000000100"
    assert vm.attributs["macs"] == ["02:00:00:00:01:00", "02:00:00:00:01:01"]
    assert vm.attributs["ips"] == ["192.0.2.50", "192.0.2.51", "2001:db8::50"]
    assert vm.attributs["vcpu"] == 4 and vm.attributs["memoire_mio"] == 8192 and vm.attributs["modele_vm"] is False
    assert [c["reseau"] for c in vm.attributs["cartes"]] == ["pg-vlan20", "dpg-serveurs"]
    assert vm.attributs["disques"] == [{"libelle": "Hard disk 1", "taille_octets": 42949672960,
                                        "fichier": "[ds-local-a] app-01/app-01.vmdk"}]
    assert vm.mesures == {"etat": "poweredOn"}
    assert o[("vm", "vm-101")].attributs["modele_vm"] is True

    attendus = {
        (("cluster", "domain-c7"), "membre_de", ("site", "racine")),
        (("hote", "host-10"), "membre_de", ("cluster", "domain-c7")),
        (("hote", "host-11"), "membre_de", ("cluster", "domain-c7")),
        (("hote", "host-12"), "membre_de", ("site", "racine")),
        (("hote", "host-10"), "monte", ("datastore", "datastore-1")),
        (("hote", "host-10"), "monte", ("datastore", "datastore-2")),
        (("interface", "host-10:vmnic0"), "interface_de", ("hote", "host-10")),
        (("commutateur_virtuel", "host-10:vss:vSwitch0"), "porte", ("hote", "host-10")),
        (("commutateur_virtuel", "host-10:vss:vSwitch0"), "remonte_par", ("interface", "host-10:vmnic0")),
        (("reseau", "network-2"), "porte", ("commutateur_virtuel", "host-10:vss:vSwitch0")),
        (("commutateur_virtuel", "dvs-1"), "porte", ("hote", "host-10")),
        (("commutateur_virtuel", "dvs-1"), "remonte_par", ("interface", "host-10:vmnic1")),
        (("reseau", "dvportgroup-30"), "porte", ("commutateur_virtuel", "dvs-1")),
        (("vm", "vm-100"), "heberge_par", ("hote", "host-10")),
        (("vm", "vm-100"), "connecte_a", ("reseau", "network-2")),
        (("vm", "vm-100"), "connecte_a", ("reseau", "dvportgroup-30")),
        (("vm", "vm-100"), "stocke_sur", ("datastore", "datastore-1")),
        (("vm", "vm-101"), "heberge_par", ("hote", "host-11")),
        (("vm", "vm-101"), "connecte_a", ("reseau", "network-1")),
        (("vm", "vm-102"), "stocke_sur", ("datastore", "datastore-2")),
    }
    assert attendus <= _liens(r)
    vl = next(li for li in r.liens if li.source == ("reseau", "network-2") and li.type == "porte")
    assert vl.attributs == {"vlan": 20}
    assert r.avertissements == []

    # lecture seule : seules des méthodes de lecture, pagination suivie, vues détruites, session fermée en dernier
    assert set(faux.ops) <= OPS_LECTURE and "ContinueRetrievePropertiesEx" in faux.ops
    assert faux.vues == {} and faux.ops.count("CreateContainerView") == 7 and faux.ops[-1] == "Logout"
    assert {(q["methode"], q["chemin"]) for q in srv.recues} == {("GET", "/sdk/vimServiceVersions.xml"),
                                                                ("POST", "/sdk")}
    assert faux.indices_demandes == ["networkSystem-10", "networkSystem-12"]     # pas l'hôte déconnecté
    texte = json.dumps([(x.attributs, x.mesures) for x in r.objets])
    assert MDP not in texte and COOKIE not in texte


def test_voisins_refuses_avertissement_et_collecte_continue(cert):
    r, _ = _collecter(cert, FauxVSphere(indices_refuses=True))
    r = verifier_releve(r)
    assert len(r.avertissements) == 2 and all("CDP / LLDP" in a for a in r.avertissements)
    assert _objets(r)[("interface", "host-10:vmnic0")].attributs["voisins"] == []
    assert ("vm", "vm-100") in _objets(r)


def test_borne_vm(cert):
    faux = FauxVSphere(lot=1)
    r, _ = _collecter(cert, faux, vm_max=1)
    assert sum(o.type == "vm" for o in r.objets) == 1
    assert any("vm_max" in a for a in r.avertissements)
    assert "CancelRetrievePropertiesEx" in faux.ops                    # reste de la lecture abandonné côté serveur
    faux = FauxVSphere()
    r, _ = _collecter(cert, faux, vm_max=0)
    assert not any(o.type == "vm" for o in r.objets)
    assert faux.ops.count("CreateContainerView") == 6                  # aucune vue des VM
    for mauvais in (99999, -1, "10", True):
        with pytest.raises(ErreurConnecteur) as e:
            vsphere.VSphere({"hote": "127.0.0.1", "options": {"vm_max": mauvais}}, {}).collecter()
        assert e.value.cle == "connecteur.vsphere.cible_invalide"


def test_identifiants_refuses(cert):
    faux = FauxVSphere()
    with pytest.raises(ErreurConnecteur) as e:
        _collecter(cert, faux, {"utilisateur": UTILISATEUR, "mot_de_passe": "mauvais-mdp"})
    assert e.value.cle == "connecteur.vsphere.auth_refusee" and "mauvais-mdp" not in e.value.detail
    assert "RetrievePropertiesEx" not in faux.ops
    with pytest.raises(ErreurConnecteur) as e:
        vsphere.VSphere({"hote": "127.0.0.1"}, {"utilisateur": UTILISATEUR}).collecter()
    assert e.value.cle == "connecteur.vsphere.auth_refusee"


def test_cookie_de_session_absent(cert):
    faux = FauxVSphere()
    faux.cookie_absent = True
    with pytest.raises(ErreurConnecteur) as e:
        _collecter(cert, faux)
    assert e.value.cle == "connecteur.vsphere.reponse_invalide"
    assert "RetrievePropertiesEx" not in faux.ops


def test_empreinte_non_approuvee_rien_envoye(cert):
    c, k = cert
    with ServeurTLS([c], k, FauxVSphere().routes()) as srv:
        with pytest.raises(ErreurConnecteur) as e:
            vsphere.VSphere(cible_autre_empreinte(srv), {"utilisateur": UTILISATEUR, "mot_de_passe": MDP}).collecter()
        assert srv.recues == []
    assert e.value.cle == "connecteur.vsphere.empreinte_differente" and MDP not in e.value.detail


def test_xml_dangereux_refuse_avant_identifiants(cert):
    faux = FauxVSphere(doctype=True)
    c, k = cert
    with ServeurTLS([c], k, faux.routes()) as srv:
        with pytest.raises(ErreurConnecteur) as e:
            vsphere.VSphere(cible(srv, c), {"utilisateur": UTILISATEUR, "mot_de_passe": MDP}).collecter()
        assert MDP not in toutes_les_entetes(srv)
    assert e.value.cle == "connecteur.vsphere.reponse_invalide" and "DOCTYPE" in e.value.detail
    assert "Login" not in faux.ops
    bombe = b'<?xml version="1.0"?><!DOCTYPE l [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;">]><l>&b;</l>'
    for mauvais in (bombe, b"<a><b></a>", '<?xml version="1.0" encoding="UTF-16"?><a/>'.encode("utf-16"),
                    b'<?xml version="1.0" encoding="ISO-8859-1"?><a/>'):
        with pytest.raises(ErreurConnecteur):
            vsphere.analyser_xml(mauvais)
    profond = b"<a>" * 100 + b"x" + b"</a>" * 100
    with pytest.raises(ErreurConnecteur):
        vsphere.valeur(vsphere.analyser_xml(profond))


def test_reponses_hostiles(cert):
    # référence d'objet invalide renvoyée par le serveur : refusée, jamais réinjectée dans une requête
    faux = FauxVSphere()
    faux.inv["VirtualMachine"]['vm-1"><x'] = faux.inv["VirtualMachine"].pop("vm-102")
    with pytest.raises(ErreurConnecteur) as e:
        _collecter(cert, faux)
    assert e.value.cle == "connecteur.vsphere.reponse_invalide"
    assert faux.ops[-1] == "Logout"                                    # session fermée malgré l'erreur
    # chaînes énormes et caractères de contrôle : bornées et nettoyées, le relevé reste valide
    faux = FauxVSphere()
    faux.inv["VirtualMachine"]["vm-100"]["name"] = _v("xsd:string", "N" * 200_000)
    faux.inv["HostSystem"]["host-10"]["name"] = _v("xsd:string", "esx-a\tbis")
    faux.inv["VirtualMachine"]["vm-101"]["config.hardware.memoryMB"] = _v("xsd:string", "beaucoup")
    r, _ = _collecter(cert, faux)
    r = verifier_releve(r)
    o = _objets(r)
    assert len(o[("vm", "vm-100")].nom) <= 300 and o[("hote", "host-10")].nom == "esx-a bis"
    # entier typé illisible : refus propre
    faux = FauxVSphere()
    faux.inv["VirtualMachine"]["vm-100"]["config.hardware.numCPU"] = _v("xsd:int", "quatre")
    with pytest.raises(ErreurConnecteur) as e:
        _collecter(cert, faux)
    assert e.value.cle == "connecteur.vsphere.reponse_invalide"


def test_session_perdue_en_cours(cert):
    faux = FauxVSphere()
    origine = faux.op_CreateContainerView

    def perdue(c):
        if faux.ops.count("CreateContainerView") == 3:
            return _faute("NotAuthenticated", "The session is not authenticated.")
        return origine(c)
    faux.op_CreateContainerView = perdue
    with pytest.raises(ErreurConnecteur) as e:
        _collecter(cert, faux)
    assert e.value.cle == "connecteur.vsphere.auth_refusee" and faux.ops[-1] == "Logout"


class FauxVSphereSansFin(FauxVSphere):
    """Serveur hostile : après la première page, des pages vides avec un nouveau jeton, sans fin."""

    def op_ContinueRetrievePropertiesEx(self, c):
        self.continues = getattr(self, "continues", 0) + 1
        return _rep("ContinueRetrievePropertiesEx", f"<returnval><token>sans-fin-{self.continues}</token></returnval>")


def test_pages_vides_sans_fin(cert):
    faux = FauxVSphereSansFin(lot=1)
    with pytest.raises(ErreurConnecteur) as e:
        _collecter(cert, faux)
    assert e.value.cle == "connecteur.vsphere.reponse_invalide" and faux.continues == 11
