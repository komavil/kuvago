# SPDX-License-Identifier: AGPL-3.0-or-later
"""Connecteur Redfish contre un faux BMC local (127.0.0.1, données inventées) : serveur (série, UUID, MAC des
interfaces), châssis (emplacement), cartes réseau et ports avec voisin LLDP (Ethernet.LLDPReceive), disques, BMC
(micrologiciel, adresses) ; collection paginée (Members@odata.nextLink) ; baie Swordfish ; session X-Auth-Token ou
Basic ; lecture seule (GET, plus l'ouverture et la fermeture de session) ; refus (empreinte, identifiants, liens hors
/redfish/v1, Location vers un autre hôte, JSON invalide, champs de type inattendu).

Formes : schémas DMTF (docs/etude/plateformes-inventaire.md § 6) — Port.Ethernet.LLDPReceive {ChassisId,
ChassisIdSubtype, PortId, PortIdSubtype, SystemName, ManagementAddressIPv4} ; un port sans voisin a LLDPReceive vide."""
import json

import pytest
from app.connecteurs import ErreurConnecteur, charger, verifier_releve
from outils import ServeurTLS, feuille
from outils_connecteurs import cible, cible_autre_empreinte, corps_json, toutes_les_entetes

U, P = "lecteur", "mdp-bmc-de-test"
JETON = "jeton-session-0123456789abcdef"
R = "/redfish/v1"
SYS = f"{R}/Systems/System.Embedded.1"
CH = f"{R}/Chassis/System.Embedded.1"
NA = f"{CH}/NetworkAdapters/NIC.Integrated.1"
MGR = f"{R}/Managers/iDRAC.Embedded.1"


def _col(*membres, suite=None):
    d = {"Members": [{"@odata.id": m} for m in membres], "Members@odata.count": len(membres)}
    if suite:
        d["Members@odata.nextLink"] = suite
    return d


def ressources() -> dict:
    return {
        f"{R}/": {"@odata.id": f"{R}/", "RedfishVersion": "1.17.0", "Systems": {"@odata.id": f"{R}/Systems"},
                  "Chassis": {"@odata.id": f"{R}/Chassis"}, "Managers": {"@odata.id": f"{R}/Managers"},
                  "SessionService": {"@odata.id": f"{R}/SessionService"}},
        f"{R}/Systems": _col(SYS),
        SYS: {"@odata.id": SYS, "Id": "System.Embedded.1", "Name": "System", "Manufacturer": "Fabricant Exemple",
              "Model": "Serveur R1", "SerialNumber": "SN-R1-0001", "SKU": "TAG0001",
              "UUID": "4C4C4544-0000-1000-8000-000000000001", "BiosVersion": "2.19.1",
              "HostName": "srv-a.exemple.test", "PowerState": "On", "Status": {"Health": "OK", "State": "Enabled"},
              "ProcessorSummary": {"Count": 2, "Model": "Processeur exemple"},
              "MemorySummary": {"TotalSystemMemoryGiB": 256},
              "EthernetInterfaces": {"@odata.id": f"{SYS}/EthernetInterfaces"},
              "Storage": {"@odata.id": f"{SYS}/Storage"},
              "Links": {"Chassis": [{"@odata.id": CH}], "ManagedBy": [{"@odata.id": MGR}]}},
        f"{SYS}/EthernetInterfaces": _col(f"{SYS}/EthernetInterfaces/NIC.Integrated.1-1-1",
                                          f"{SYS}/EthernetInterfaces/NIC.Integrated.1-2-1"),
        f"{SYS}/EthernetInterfaces/NIC.Integrated.1-1-1": {"MACAddress": "02:00:00:0D:00:01",
                                                           "PermanentMACAddress": "02:00:00:0D:00:01",
                                                           "SpeedMbps": 25000, "LinkStatus": "LinkUp"},
        f"{SYS}/EthernetInterfaces/NIC.Integrated.1-2-1": {"MACAddress": "02:00:00:0d:00:02", "LinkStatus": "LinkDown"},
        f"{SYS}/Storage": _col(f"{SYS}/Storage/RAID.Integrated.1-1"),
        f"{SYS}/Storage/RAID.Integrated.1-1": {"Drives": [
            {"@odata.id": f"{SYS}/Storage/RAID.Integrated.1-1/Drives/Disk.Bay.0"},
            {"@odata.id": "https://ailleurs.exemple.test/redfish/v1/Drives/1"}]},     # lien hostile : ignoré
        f"{SYS}/Storage/RAID.Integrated.1-1/Drives/Disk.Bay.0": {
            "Name": "Disque 0", "Model": "SSD exemple", "SerialNumber": "SSD-0001", "CapacityBytes": 960197124096,
            "MediaType": "SSD", "Protocol": "SAS", "Status": {"Health": "OK"}},
        f"{R}/Chassis": _col(CH),
        CH: {"@odata.id": CH, "ChassisType": "RackMount", "Location": {"Placement": {"Row": "B", "Rack": "B07",
                                                                                     "RackOffset": 22}},
             "NetworkAdapters": {"@odata.id": f"{CH}/NetworkAdapters"},
             "Links": {"ComputerSystems": [{"@odata.id": SYS}]}},
        f"{CH}/NetworkAdapters": _col(NA),
        NA: {"Manufacturer": "Fabricant Carte", "Model": "Carte 25G", "Ports": {"@odata.id": f"{NA}/Ports"}},
        # deux pages : Members@odata.nextLink suivi
        f"{NA}/Ports": _col(f"{NA}/Ports/NIC.Integrated.1-1", suite=f"{NA}/Ports?$skip=1"),
        f"{NA}/Ports?$skip=1": _col(f"{NA}/Ports/NIC.Integrated.1-2"),
        f"{NA}/Ports/NIC.Integrated.1-1": {
            "PortId": "NIC.Integrated.1-1", "LinkStatus": "Up", "CurrentSpeedGbps": 25,
            "Ethernet": {"AssociatedMACAddresses": ["02:00:00:0D:00:01"], "LLDPEnabled": True,
                         "LLDPReceive": {"ChassisId": "02:00:00:00:00:bb", "ChassisIdSubtype": "MacAddr",
                                         "PortId": "ethernet1/1/12", "PortIdSubtype": "IfName",
                                         "SystemName": "sw-tor-a", "ManagementAddressIPv4": "192.0.2.3"}}},
        f"{NA}/Ports/NIC.Integrated.1-2": {
            "PortId": "NIC.Integrated.1-2", "LinkStatus": "Down",
            "Ethernet": {"AssociatedMACAddresses": ["02:00:00:0d:00:02"], "LLDPEnabled": True, "LLDPReceive": {}}},
        f"{R}/Managers": _col(MGR),
        MGR: {"@odata.id": MGR, "ManagerType": "BMC", "Model": "BMC exemple 9", "FirmwareVersion": "7.10.30.00",
              "Manufacturer": "Fabricant Exemple", "EthernetInterfaces": {"@odata.id": f"{MGR}/EthernetInterfaces"},
              "Links": {"ManagerForServers": [{"@odata.id": SYS}]}},
        f"{MGR}/EthernetInterfaces": _col(f"{MGR}/EthernetInterfaces/NIC.1"),
        f"{MGR}/EthernetInterfaces/NIC.1": {"MACAddress": "02:00:00:0e:00:01", "IPv4Addresses": [
            {"Address": "192.0.2.41", "SubnetMask": "255.255.255.0"}, {"Address": "0.0.0.0"}]},
    }


class FauxBMC:
    def __init__(self, ressources_=None):
        self.res = ressources_ or ressources()
        self.location = f"{R}/SessionService/Sessions/7"
        self.supprimees: list[str] = []

    def routes(self) -> dict:
        r = {("POST", f"{R}/SessionService/Sessions"): self.session,
             ("DELETE", f"{R}/SessionService/Sessions/7"): self.fin}
        for chemin in self.res:
            r[("GET", chemin.split("?")[0])] = self._get
        return r

    def _get(self, q):
        """GET : la ressource exacte (requête comprise, pages « ?$skip= ») sinon le chemin seul."""
        if q["entetes"].get("X-Auth-Token") != JETON and \
                q["entetes"].get("Authorization") != "Basic bGVjdGV1cjptZHAtYm1jLWRlLXRlc3Q=":
            return 401, {"error": {"code": "Base.1.8.NoValidSession"}}
        v = self.res.get(q["chemin"], self.res.get(q["chemin"].split("?")[0]))
        if v is None:
            return 404, {"error": {"code": "Base.1.8.ResourceMissingAtURI"}}
        return v(q) if callable(v) else (200, v)

    def session(self, q):
        if corps_json(q) != {"UserName": U, "Password": P}:
            return 401, {"error": {"code": "Base.1.8.ResourceAtUriUnauthorized"}}
        return 201, {"@odata.id": self.location}, {"X-Auth-Token": JETON, "Location": self.location}

    def fin(self, q):
        self.supprimees.append(q["chemin"])
        return 204, b""


@pytest.fixture
def cert():
    return feuille("bmc.exemple.test")


def _collecter(cert, faux, secret=None, **options):
    c, k = cert
    with ServeurTLS([c], k, faux.routes()) as srv:
        r = charger()["redfish"](cible(srv, c, **options), secret or {"utilisateur": U, "mot_de_passe": P}).collecter()
    return r, srv


def _objets(r):
    return {(o.type, o.ref): o for o in r.objets}


def test_collecte_serveur(cert):
    faux = FauxBMC()
    r, srv = _collecter(cert, faux)
    r = verifier_releve(r)
    o = _objets(r)
    s = o[("serveur", SYS)]
    assert s.nom == "srv-a.exemple.test"
    assert s.attributs["serie"] == "SN-R1-0001" and s.attributs["sku"] == "TAG0001"
    assert s.attributs["uuid"] == "4c4c4544-0000-1000-8000-000000000001"
    assert s.attributs["macs"] == ["02:00:00:0d:00:01", "02:00:00:0d:00:02"]
    assert s.attributs["emplacement"] == {"rangee": "B", "baie": "B07", "u": 22}
    assert s.attributs["type_chassis"] == "RackMount" and s.attributs["memoire_gio"] == 256
    assert s.mesures == {"alimentation": "On", "sante": "OK"}
    p1, p2 = o[("interface", f"{NA}/Ports/NIC.Integrated.1-1")], o[("interface", f"{NA}/Ports/NIC.Integrated.1-2")]
    assert p1.attributs["macs"] == ["02:00:00:0d:00:01"] and p1.nom == "Carte 25G port NIC.Integrated.1-1"
    assert p1.attributs["voisins"] == [{"protocole": "lldp", "chassis": "02:00:00:00:00:bb", "port": "ethernet1/1/12",
                                        "port_desc": None, "systeme": "sw-tor-a", "adresse": "192.0.2.3"}]
    assert p2.attributs["voisins"] == []                                          # pas de voisin : rien d'inventé
    assert p1.mesures == {"etat_lien": "Up", "vitesse_gbps": 25}
    d = o[("disque", f"{SYS}/Storage/RAID.Integrated.1-1/Drives/Disk.Bay.0")]
    assert d.attributs == {"modele": "SSD exemple", "serie": "SSD-0001", "capacite_octets": 960197124096,
                           "media": "SSD", "protocole": "SAS"}
    assert len([x for x in r.objets if x.type == "disque"]) == 1                 # lien vers un autre hôte ignoré
    b = o[("bmc", MGR)]
    assert b.attributs["micrologiciel"] == "7.10.30.00" and b.attributs["macs"] == ["02:00:00:0e:00:01"]
    assert b.attributs["ips"] == ["192.0.2.41"]
    liens = {(li.source, li.type, li.dest) for li in r.liens}
    assert {(("bmc", MGR), "gere", ("serveur", SYS)),
            (("interface", f"{NA}/Ports/NIC.Integrated.1-1"), "interface_de", ("serveur", SYS)),
            (("interface", f"{NA}/Ports/NIC.Integrated.1-2"), "interface_de", ("serveur", SYS)),
            (("serveur", SYS), "contient", ("disque", f"{SYS}/Storage/RAID.Integrated.1-1/Drives/Disk.Bay.0"))} \
        <= liens
    # lecture seule : GET, plus l'ouverture et la fermeture de la session ; rien vers l'autre hôte
    autres = [(q["methode"], q["chemin"]) for q in srv.recues if q["methode"] != "GET"]
    assert autres == [("POST", f"{R}/SessionService/Sessions"), ("DELETE", f"{R}/SessionService/Sessions/7")]
    assert f"{NA}/Ports?$skip=1" in {q["chemin"] for q in srv.recues}             # page suivante lue
    assert all(q["entetes"].get("X-Auth-Token") == JETON for q in srv.recues[1:])
    assert P not in "".join(str(q["entetes"]) + q["corps"].decode() for q in srv.recues[1:])
    texte = json.dumps([(x.attributs, x.mesures) for x in r.objets])
    assert JETON not in texte and P not in texte


def test_auth_basic(cert):
    r, srv = _collecter(cert, FauxBMC(), auth="basic")
    assert ("serveur", SYS) in _objets(r)
    assert all(q["methode"] == "GET" for q in srv.recues)
    with pytest.raises(ErreurConnecteur) as e:
        charger()["redfish"]({"hote": "127.0.0.1", "options": {"auth": "digest"}}, {"utilisateur": U,
                                                                                    "mot_de_passe": P}).collecter()
    assert e.value.cle == "connecteur.redfish.cible_invalide"


def test_identifiants_refuses(cert):
    with pytest.raises(ErreurConnecteur) as e:
        _collecter(cert, FauxBMC(), {"utilisateur": U, "mot_de_passe": "mauvais"})
    assert e.value.cle == "connecteur.redfish.auth_refusee" and "mauvais" not in e.value.detail
    with pytest.raises(ErreurConnecteur) as e:
        _collecter(cert, FauxBMC(), {"utilisateur": U, "mot_de_passe": "mauvais"}, auth="basic")
    assert e.value.cle == "connecteur.redfish.auth_refusee"
    with pytest.raises(ErreurConnecteur) as e:
        charger()["redfish"]({"hote": "127.0.0.1"}, {"utilisateur": U}).collecter()
    assert e.value.cle == "connecteur.redfish.auth_refusee"


def test_empreinte_non_approuvee_rien_envoye(cert):
    c, k = cert
    with ServeurTLS([c], k, FauxBMC().routes()) as srv:
        with pytest.raises(ErreurConnecteur) as e:
            charger()["redfish"](cible_autre_empreinte(srv), {"utilisateur": U, "mot_de_passe": P}).collecter()
        assert srv.recues == [] and P not in toutes_les_entetes(srv)
    assert e.value.cle == "connecteur.redfish.empreinte_differente"


def test_location_vers_un_autre_hote_jamais_suivie(cert):
    faux = FauxBMC()
    faux.location = "https://ailleurs.exemple.test/redfish/v1/SessionService/Sessions/7"
    r, srv = _collecter(cert, faux)
    assert ("serveur", SYS) in _objets(r)
    assert not any(q["methode"] == "DELETE" for q in srv.recues) and faux.supprimees == []


def test_sans_lldp_et_parties_absentes(cert):
    """BMC ancien : pas de Ports (NetworkPorts déprécié), pas de stockage, interfaces du BMC refusées (403)."""
    res = ressources()
    res[NA] = {"Model": "Carte 1G", "NetworkPorts": {"@odata.id": f"{NA}/NetworkPorts"}}
    del res[f"{NA}/Ports"], res[f"{NA}/Ports?$skip=1"]
    res[f"{NA}/NetworkPorts"] = _col(f"{NA}/NetworkPorts/1")
    res[f"{NA}/NetworkPorts/1"] = {"PhysicalPortNumber": "1", "LinkStatus": "Up",
                                   "AssociatedNetworkAddresses": ["02:00:00:0d:00:09"]}
    res[f"{SYS}/Storage"] = lambda q: (404, {"error": {}})
    res[f"{MGR}/EthernetInterfaces"] = lambda q: (403, {"error": {}})
    r, _ = _collecter(cert, FauxBMC(res))
    r = verifier_releve(r)
    o = _objets(r)
    port = o[("interface", f"{NA}/NetworkPorts/1")]
    assert port.attributs["macs"] == ["02:00:00:0d:00:09"] and port.attributs["voisins"] == []
    assert port.nom == "Carte 1G port 1"
    assert not any(x.type == "disque" for x in r.objets)
    assert o[("bmc", MGR)].attributs["macs"] == []


def test_baie_swordfish_paginee(cert):
    res = {f"{R}/": {"Vendor": "Éditeur Baie", "Storage": {"@odata.id": f"{R}/Storage"},
                     "Systems": {"@odata.id": f"{R}/Systems"}},
           f"{R}/Systems": _col(), f"{R}/Chassis": _col(), f"{R}/Managers": _col(),
           f"{R}/Storage": _col(f"{R}/Storage/baie-1"),
           f"{R}/Storage/baie-1": {"Name": "baie-1", "Model": "Baie modèle", "SerialNumber": "BAIE-0001",
                                   "Status": {"Health": "OK"}, "Volumes": {"@odata.id": f"{R}/Storage/baie-1/Volumes"}},
           f"{R}/Storage/baie-1/Volumes": _col(*(f"{R}/Storage/baie-1/Volumes/{i}" for i in range(3)),
                                               suite=f"{R}/Storage/baie-1/Volumes?$skip=3"),
           f"{R}/Storage/baie-1/Volumes?$skip=3": _col(f"{R}/Storage/baie-1/Volumes/3")}
    for i in range(4):
        res[f"{R}/Storage/baie-1/Volumes/{i}"] = {"Name": f"vol-{i}", "CapacityBytes": (i + 1) * 2**40,
                                                  "RAIDType": "RAID6", "Identifiers": [
                                                      {"DurableName": f"6000000000000000000000000000000{i}",
                                                       "DurableNameFormat": "NAA"}]}
    r, _ = _collecter(cert, FauxBMC(res))
    r = verifier_releve(r)
    o = _objets(r)
    assert o[("baie", f"{R}/Storage/baie-1")].attributs["fabricant"] == "Éditeur Baie"
    vols = [x for x in r.objets if x.type == "volume"]
    assert len(vols) == 4 and o[("volume", f"{R}/Storage/baie-1/Volumes/3")].attributs["identifiants"] == \
        ["60000000000000000000000000000003"]
    assert sum(li.type == "contient" for li in r.liens) == 4


@pytest.mark.parametrize("cle, valeur", [
    ("Systems", {"@odata.id": "https://ailleurs.exemple.test/redfish/v1/Systems"}),
    ("Systems", {"@odata.id": "/autre/racine"}),
    ("Systems", {"@odata.id": "/redfish/v1/../../etc/passwd"}),
    ("Chassis", {"@odata.id": "/redfish/v1/Chassis\r\nX-Injecte: 1"}),
])
def test_liens_hors_redfish_refuses(cert, cle, valeur):
    faux = FauxBMC()
    faux.res[f"{R}/"] = dict(faux.res[f"{R}/"], **{cle: valeur})
    with pytest.raises(ErreurConnecteur) as e:
        _collecter(cert, faux)
    assert e.value.cle == "connecteur.redfish.reponse_invalide"
    assert faux.supprimees == [f"{R}/SessionService/Sessions/7"]                 # session fermée malgré le refus


@pytest.mark.parametrize("chemin, reponse", [
    (f"{R}/", (200, b"{pas du json")), (f"{R}/", (200, [1, 2])), (f"{R}/Systems", (200, {"Members": "x"})),
    (f"{R}/Systems", (200, _col(*(f"{SYS}{i}" for i in range(1001))))), (f"{R}/", (500, {})),
    (f"{R}/", (200, b"[" * 100000)),
])
def test_reponses_malformees_refusees(cert, chemin, reponse):
    faux = FauxBMC()
    faux.res[chemin] = lambda q: reponse
    with pytest.raises(ErreurConnecteur) as e:
        _collecter(cert, faux)
    assert e.value.cle == "connecteur.redfish.reponse_invalide"


def test_pagination_en_boucle_bornee(cert):
    faux = FauxBMC()
    faux.res[f"{NA}/Ports?$skip=1"] = _col(f"{NA}/Ports/NIC.Integrated.1-2", suite=f"{NA}/Ports?$skip=1")
    r, srv = _collecter(cert, faux)
    assert sum(q["chemin"] == f"{NA}/Ports?$skip=1" for q in srv.recues) <= 50


@pytest.mark.parametrize("chemin, champ, valeur", [
    (f"{MGR}/EthernetInterfaces/NIC.1", "IPv4Addresses", 5),
    (f"{SYS}/Storage/RAID.Integrated.1-1", "Drives", 3),
    (SYS, "Links", {"Chassis": 7}),
    (f"{NA}/Ports/NIC.Integrated.1-1", "Ethernet", {"AssociatedMACAddresses": 1}),
    (SYS, "HostName", "N" * 100_000),
])
def test_champs_de_type_inattendu(cert, chemin, champ, valeur):
    """Jamais d'exception brute : le champ est ignoré ou la collecte refusée proprement."""
    faux = FauxBMC()
    faux.res[chemin] = dict(faux.res[chemin], **{champ: valeur})
    try:
        r, _ = _collecter(cert, faux)
        verifier_releve(r)
    except ErreurConnecteur as e:
        assert e.cle == "connecteur.redfish.reponse_invalide"


def test_refus_reprend_le_message_du_bmc(cert):
    """0.0.2 : le détail d'un refus porte le texte du BMC (`@Message.ExtendedInfo`), plus le seul code HTTP."""
    faux = FauxBMC()
    faux.res[f"{R}/Systems"] = lambda q: (503, {"error": {"code": "Base.1.8.GeneralError", "message": "gen", "@Message.ExtendedInfo": [
        {"MessageId": "IDRAC.2.8.SYS446", "Message": "Unable to complete the operation because the iDRAC is not ready."}]}})
    with pytest.raises(ErreurConnecteur) as e:
        _collecter(cert, faux)
    assert e.value.cle == "connecteur.redfish.reponse_invalide"
    assert "code HTTP 503 : Unable to complete the operation because the iDRAC is not ready." in e.value.detail
    assert P not in e.value.detail and JETON not in e.value.detail
