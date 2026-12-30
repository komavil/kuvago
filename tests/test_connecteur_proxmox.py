# SPDX-License-Identifier: AGPL-3.0-or-later
"""Connecteur Proxmox VE contre un faux /api2/json local (127.0.0.1, données inventées) : inventaire d'un cluster de
deux nœuds (un hors ligne), réseau des nœuds (cartes, agrégat, pont VLAN-aware), stockages local et partagé, VM QEMU,
modèle, conteneur LXC, vnet SDN ; jeton et ticket, lecture seule (GET), refus (empreinte, identifiants, jeton mal
formé, JSON invalide, réponse compressée), bornes (vm_max, grand cluster).

Formes des réponses : schéma officiel de l'API (docs/etude/plateformes-inventaire.md § 2) — `netN` QEMU
« virtio=MAC,bridge=vmbr0,tag=20,firewall=1 », LXC « name=eth0,bridge=…,hwaddr=…,ip=…,tag=…,type=veth », disques
« stockage:volume,size=… », `smbios1` « uuid=… », `current-kernel` (PVE 9) ; un nœud hors ligne répond 595 aux appels
relayés."""
import json
from urllib.parse import parse_qs

import pytest
from app.connecteurs import ErreurConnecteur, charger, verifier_releve
from outils import ServeurTLS, feuille
from outils_connecteurs import cible, cible_autre_empreinte, toutes_les_entetes

JETON = {"jeton_id": "lecteur@pve!kuvago", "jeton": "0b2f6a1c-1111-4222-8333-944455556666"}
ENTETE = f"PVEAPIToken={JETON['jeton_id']}={JETON['jeton']}"
TICKET, CSRF = "PVE:lecteur@pve:6789ABCD::c2lnbmF0dXJl", "6789ABCD:jetonCSRF"


def _ok(data):
    return lambda r: (200, {"data": data})


RESSOURCES = [
    {"id": "node/pve-a", "type": "node", "node": "pve-a", "status": "online", "maxcpu": 32, "maxmem": 137438953472},
    {"id": "node/pve-b", "type": "node", "node": "pve-b", "status": "offline"},
    {"id": "qemu/100", "type": "qemu", "vmid": 100, "node": "pve-a", "name": "web-01", "status": "running",
     "template": 0, "maxcpu": 2, "maxmem": 4294967296},
    {"id": "qemu/101", "type": "qemu", "vmid": 101, "node": "pve-a", "name": "modele-debian", "status": "stopped",
     "template": 1},
    {"id": "lxc/200", "type": "lxc", "vmid": 200, "node": "pve-a", "name": "ct-dns", "status": "running"},
    {"id": "qemu/102", "type": "qemu", "vmid": 102, "node": "pve-b", "name": "app-02", "status": "unknown"},
    {"id": "storage/pve-a/local", "type": "storage", "node": "pve-a", "storage": "local", "plugintype": "dir",
     "shared": 0, "status": "available", "maxdisk": 100000000000, "disk": 25000000000},
    {"id": "storage/pve-a/ceph-a", "type": "storage", "node": "pve-a", "storage": "ceph-a", "plugintype": "rbd",
     "shared": 1, "status": "available", "maxdisk": 4000000000000, "disk": 1000000000000},
    {"id": "storage/pve-b/ceph-a", "type": "storage", "node": "pve-b", "storage": "ceph-a", "plugintype": "rbd",
     "shared": 1, "status": "unknown"},
    {"id": "sdn/pve-a/zvlan", "type": "sdn", "node": "pve-a", "sdn": "zvlan", "status": "ok"},
]
RESEAU_A = [
    {"iface": "eno1", "type": "eth", "active": 1, "method": "manual", "families": ["inet"], "priority": 3},
    {"iface": "eno2", "type": "eth", "active": 1, "method": "manual", "families": ["inet"], "priority": 4},
    {"iface": "bond0", "type": "bond", "active": 1, "slaves": "eno1 eno2", "bond_mode": "802.3ad", "method": "manual"},
    {"iface": "vmbr0", "type": "bridge", "active": 1, "bridge_ports": "bond0", "bridge_vlan_aware": 1,
     "bridge_vids": "2-4094", "address": "192.0.2.21", "netmask": "24", "cidr": "192.0.2.21/24",
     "gateway": "192.0.2.254", "method": "static"},
    {"iface": "vmbr0.40", "type": "vlan", "active": 1, "vlan-id": 40, "vlan-raw-device": "vmbr0",
     "cidr": "198.51.100.21/24", "method": "static"},
    {"iface": "../../etc", "type": "eth"},
]
CONFIGS = {
    "/nodes/pve-a/qemu/100/config": {
        "name": "web-01", "cores": 2, "sockets": 1, "memory": "4096", "ostype": "l26",
        "smbios1": "uuid=7D3C0000-0000-4000-8000-000000000100", "vmgenid": "11111111-0000-4000-8000-000000000000",
        "net0": "virtio=02:00:00:00:01:00,bridge=vmbr0,tag=20,firewall=1",
        "net1": "e1000=02:00:00:00:01:01,bridge=vmbr0,trunks=30;40-41",
        "scsi0": "ceph-a:vm-100-disk-0,iothread=1,size=32G", "efidisk0": "ceph-a:vm-100-disk-1,efitype=4m,size=4M",
        "ide2": "none,media=cdrom", "boot": "order=scsi0;ide2", "digest": "a" * 40},
    "/nodes/pve-a/qemu/101/config": {
        "name": "modele-debian", "cores": 1, "memory": "2048", "template": 1,
        "smbios1": "uuid=7d3c0000-0000-4000-8000-000000000101", "net0": "virtio=02:00:00:00:01:10,bridge=vmbr0",
        "scsi0": "local:101/base-101-disk-0.qcow2,size=8G"},
    "/nodes/pve-a/lxc/200/config": {
        "hostname": "ct-dns", "cores": 1, "memory": 512, "swap": 512, "ostype": "debian",
        "rootfs": "local:200/vm-200-disk-0.raw,size=8G",
        "net0": "name=eth0,bridge=vmbr0,hwaddr=02:00:00:00:02:00,ip=192.0.2.60/24,gw=192.0.2.254,tag=30,type=veth",
        "unprivileged": 1},
}


class FauxPVE:
    def __init__(self):
        self.r = {
            "/version": _ok({"version": "9.1.2", "release": "9.1", "repoid": "0123abcd"}),
            "/cluster/status": _ok([{"type": "cluster", "id": "cluster", "name": "grappe-a", "nodes": 2, "quorate": 1,
                                     "version": 4},
                                    {"type": "node", "id": "node/pve-a", "name": "pve-a", "nodeid": 1, "online": 1,
                                     "ip": "192.0.2.21", "local": 1},
                                    {"type": "node", "id": "node/pve-b", "name": "pve-b", "nodeid": 2, "online": 0,
                                     "ip": "192.0.2.22"}]),
            "/cluster/resources": _ok(RESSOURCES),
            "/cluster/sdn/vnets": _ok([{"vnet": "vnet20", "zone": "zvlan", "tag": 20, "alias": "serveurs",
                                        "type": "vnet"}]),
            "/nodes/pve-a/status": _ok({"cpuinfo": {"model": "Processeur exemple", "cpus": 32, "sockets": 2,
                                                    "cores": 8}, "memory": {"total": 137438953472, "used": 1},
                                        "pveversion": "pve-manager/9.1.2/0123abcd",
                                        "current-kernel": {"sysname": "Linux", "release": "6.14.8-2-pve",
                                                           "version": "#1 SMP PREEMPT_DYNAMIC", "machine": "x86_64"},
                                        "uptime": 1000}),
            "/nodes/pve-a/network": _ok(RESEAU_A),
            # nœud hors ligne : tout appel relayé échoue (595 « no route to host »)
            "/nodes/pve-b/status": lambda q: (595, {"data": None}),
            "/nodes/pve-b/network": lambda q: (595, {"data": None}),
            "/nodes/pve-b/qemu/102/config": lambda q: (595, {"data": None}),
            **{k: _ok(v) for k, v in CONFIGS.items()},
        }

    def routes(self) -> dict:
        def garde(f):
            def g(q):
                if q["entetes"].get("Authorization") != ENTETE and \
                        q["entetes"].get("Cookie") != f"PVEAuthCookie={TICKET}":
                    return 401, {"data": None}
                return f(q)
            return g
        r = {("GET", "/api2/json" + k): garde(v) for k, v in self.r.items()}
        r[("POST", "/api2/json/access/ticket")] = self.ticket
        return r

    @staticmethod
    def ticket(q):
        f = parse_qs(q["corps"].decode())
        if f != {"username": ["lecteur@pve"], "password": ["mdp-de-test-pve"]}:
            return 401, {"data": None}
        return 200, {"data": {"ticket": TICKET, "CSRFPreventionToken": CSRF, "username": "lecteur@pve"}}


@pytest.fixture
def cert():
    return feuille("pve.exemple.test")


def _collecter(cert, faux, secret=JETON, **options):
    c, k = cert
    with ServeurTLS([c], k, faux.routes()) as srv:
        r = charger()["proxmox"](cible(srv, c, **options), secret).collecter()
    return r, srv


def _objets(r):
    return {(o.type, o.ref): o for o in r.objets}


def _liens(r):
    return {(li.source, li.type, li.dest): li.attributs for li in r.liens}


def test_collecte_par_jeton(cert):
    r, srv = _collecter(cert, FauxPVE())
    r = verifier_releve(r)
    o = _objets(r)
    cl = o[("cluster", "cluster")]
    assert cl.nom == "grappe-a" and cl.attributs["version"] == "9.1.2" and cl.attributs["noeuds"] == 2
    a = o[("hote", "node/pve-a")]
    assert a.attributs["coeurs"] == 32 and a.attributs["memoire_mio"] == 131072
    assert a.attributs["systeme"] == "pve-manager/9.1.2/0123abcd" and a.attributs["noyau"] == "Linux 6.14.8-2-pve"
    assert o[("hote", "node/pve-b")].mesures == {"etat": "offline"}
    assert o[("hote", "node/pve-b")].attributs["processeur"] is None             # inconnu, rien d'inventé

    pont = o[("commutateur_virtuel", "pve-a/vmbr0")]
    assert pont.attributs == {"type": "pont Linux", "vlan_aware": True, "ips": ["192.0.2.21/24"]}
    assert o[("interface", "pve-a/bond0")].attributs["type"] == "agregat"
    assert o[("interface", "pve-a/vmbr0.40")].attributs["vlan_id"] == 40
    assert not any("etc" in ref for _, ref in o)                                  # nom d'interface hostile ignoré

    vm = o[("vm", "qemu/100")]
    assert vm.nom == "web-01" and vm.attributs["uuid"] == "7d3c0000-0000-4000-8000-000000000100"
    assert vm.attributs["macs"] == ["02:00:00:00:01:00", "02:00:00:00:01:01"]
    assert vm.attributs["cartes"][0] == {"modele": "virtio", "mac": "02:00:00:00:01:00", "pont": "vmbr0", "vlan": 20,
                                         "trunks": None, "ip": None}
    assert vm.attributs["cartes"][1]["trunks"] == "30;40-41" and vm.attributs["cartes"][1]["vlan"] is None
    assert [d["periph"] for d in vm.attributs["disques"]] == ["efidisk0", "scsi0"]  # lecteur cdrom vide ignoré
    assert vm.attributs["disques"][1] == {"periph": "scsi0", "stockage": "ceph-a", "volume": "vm-100-disk-0",
                                          "taille": "32G"}
    assert vm.attributs["vcpu"] == 2 and vm.attributs["memoire_mio"] == 4096 and vm.attributs["modele_vm"] is False
    assert o[("vm", "qemu/101")].attributs["modele_vm"] is True
    ct = o[("conteneur", "lxc/200")]
    assert ct.nom == "ct-dns" and ct.attributs["macs"] == ["02:00:00:00:02:00"]
    assert ct.attributs["cartes"][0]["ip"] == "192.0.2.60/24" and ct.attributs["cartes"][0]["vlan"] == 30
    assert o[("vm", "qemu/102")].mesures == {"etat": "unknown"}                    # VM d'un nœud hors ligne
    assert o[("reseau", "sdn/vnet20")].attributs == {"type": "vnet SDN", "zone": "zvlan", "vlan": 20}
    assert o[("datastore", "storage/ceph-a")].attributs == {"type": "rbd", "partage": True}
    assert o[("datastore", "storage/pve-a/local")].mesures == {"capacite_octets": 100000000000,
                                                              "utilise_octets": 25000000000}

    li = _liens(r)
    attendus = {
        (("hote", "node/pve-a"), "membre_de", ("cluster", "cluster")): {},
        (("commutateur_virtuel", "pve-a/vmbr0"), "porte", ("hote", "node/pve-a")): {},
        (("commutateur_virtuel", "pve-a/vmbr0"), "remonte_par", ("interface", "pve-a/bond0")): {},
        (("interface", "pve-a/bond0"), "remonte_par", ("interface", "pve-a/eno1")): {},
        (("interface", "pve-a/bond0"), "remonte_par", ("interface", "pve-a/eno2")): {},
        (("interface", "pve-a/eno1"), "interface_de", ("hote", "node/pve-a")): {},
        (("hote", "node/pve-a"), "monte", ("datastore", "storage/ceph-a")): {},
        (("hote", "node/pve-b"), "monte", ("datastore", "storage/ceph-a")): {},
        (("vm", "qemu/100"), "heberge_par", ("hote", "node/pve-a")): {},
        (("vm", "qemu/100"), "connecte_a", ("commutateur_virtuel", "pve-a/vmbr0")): {"vlan": 20},
        (("vm", "qemu/100"), "stocke_sur", ("datastore", "storage/ceph-a")): {},
        (("conteneur", "lxc/200"), "stocke_sur", ("datastore", "storage/pve-a/local")): {},
        (("vm", "qemu/102"), "heberge_par", ("hote", "node/pve-b")): {},
        (("reseau", "sdn/vnet20"), "membre_de", ("cluster", "cluster")): {},
    }
    for k, v in attendus.items():
        assert li.get(k) == v, k
    assert r.avertissements == []

    assert all(q["methode"] == "GET" for q in srv.recues)                        # lecture seule
    assert all(q["entetes"]["Authorization"] == ENTETE for q in srv.recues)
    assert not any(q["chemin"].startswith("/api2/json/nodes/pve-b/") for q in srv.recues)   # nœud hors ligne
    assert not any(".." in q["chemin"] for q in srv.recues)
    texte = json.dumps([(x.attributs, x.mesures) for x in r.objets])
    assert JETON["jeton"] not in texte


def test_collecte_par_ticket(cert):
    r, srv = _collecter(cert, FauxPVE(), {"utilisateur": "lecteur@pve", "mot_de_passe": "mdp-de-test-pve"})
    assert ("vm", "qemu/100") in _objets(r)
    assert [(q["methode"], q["chemin"]) for q in srv.recues if q["methode"] != "GET"] == \
        [("POST", "/api2/json/access/ticket")]                                     # seule écriture : la session
    assert all(q["entetes"].get("Cookie") == f"PVEAuthCookie={TICKET}" for q in srv.recues[1:])
    assert "mdp-de-test-pve" not in "".join(str(q["entetes"]) + q["chemin"] for q in srv.recues[1:])


def test_identifiants_refuses(cert):
    with pytest.raises(ErreurConnecteur) as e:
        _collecter(cert, FauxPVE(), {"jeton_id": "lecteur@pve!kuvago",
                                     "jeton": "ffffffff-0000-4000-8000-0000000000ff"})
    assert e.value.cle == "connecteur.proxmox.auth_refusee"
    with pytest.raises(ErreurConnecteur) as e:
        _collecter(cert, FauxPVE(), {"utilisateur": "lecteur@pve", "mot_de_passe": "mauvais"})
    assert e.value.cle == "connecteur.proxmox.auth_refusee" and "mauvais" not in e.value.detail


def test_jeton_mal_forme_rien_envoye(cert):
    c, k = cert
    with ServeurTLS([c], k, FauxPVE().routes()) as srv:
        for mauvais in ({"jeton": "pas-un-jeton"}, {"jeton_id": "lecteur@pve!x\r\nX: y", "jeton": "abcdefgh12"},
                        {"jeton_id": "lecteur@pve!kuvago", "jeton": "court"}, {}):
            with pytest.raises(ErreurConnecteur) as e:
                charger()["proxmox"](cible(srv, c), mauvais).collecter()
            assert e.value.cle == "connecteur.proxmox.auth_refusee"
        assert srv.recues == []


def test_empreinte_non_approuvee_rien_envoye(cert):
    c, k = cert
    with ServeurTLS([c], k, FauxPVE().routes()) as srv:
        with pytest.raises(ErreurConnecteur) as e:
            charger()["proxmox"](cible_autre_empreinte(srv), JETON).collecter()
        assert srv.recues == [] and JETON["jeton"] not in toutes_les_entetes(srv)
    assert e.value.cle == "connecteur.proxmox.empreinte_differente"


def test_droits_partiels(cert):
    """Jeton à privilèges séparés sans ACL sur les nœuds : 403 sur les parties facultatives, inventaire réduit."""
    faux = FauxPVE()
    for k in ("/cluster/status", "/cluster/sdn/vnets", "/nodes/pve-a/status", "/nodes/pve-a/network",
              "/nodes/pve-a/qemu/100/config"):
        faux.r[k] = lambda q: (403, {"data": None})
    r, _ = _collecter(cert, faux)
    r = verifier_releve(r)
    o = _objets(r)
    assert o[("cluster", "cluster")].attributs["nom_cluster"] is None
    assert o[("vm", "qemu/100")].attributs["macs"] == [] and o[("vm", "qemu/100")].nom == "web-01"
    faux.r["/cluster/resources"] = lambda q: (403, {"data": None})
    with pytest.raises(ErreurConnecteur) as e:
        _collecter(cert, faux)
    assert e.value.cle == "connecteur.proxmox.auth_refusee"


@pytest.mark.parametrize("reponse", [
    (200, b"{pas du json"), (200, {"pas": "data"}), (200, {"data": "texte"}), (200, {"data": {"un": "objet"}}),
    (500, {"data": None}), (302, b"", {"Location": "https://ailleurs.exemple.test/"}),
    (200, b'{"data": []}', {"Content-Encoding": "gzip"}),
    (200, b"[" * 100000 + b"]" * 100000),
])
def test_reponses_hostiles_refusees(cert, reponse):
    faux = FauxPVE()
    faux.r["/cluster/resources"] = lambda q: reponse
    with pytest.raises(ErreurConnecteur) as e:
        _collecter(cert, faux)
    assert e.value.cle == "connecteur.proxmox.reponse_invalide"


def test_valeurs_hostiles_ignorees_ou_bornees(cert):
    faux = FauxPVE()
    faux.r["/cluster/resources"] = _ok(RESSOURCES + [
        {"type": "node", "node": "../../access", "status": "online"},         # nom de nœud refusé : jamais appelé
        {"type": "qemu", "vmid": "103; rm", "node": "pve-a"}, {"type": "qemu", "vmid": True, "node": "pve-a"},
        "pas un objet", {"type": "storage", "storage": ["liste"]}])
    cfg = dict(CONFIGS["/nodes/pve-a/qemu/100/config"])
    cfg.update({"name": "N" * 100_000, "net2": "virtio=pas-une-mac,bridge=vmbr0,tag=abc", "smbios1": "uuid=zz"})
    faux.r["/nodes/pve-a/qemu/100/config"] = _ok(cfg)
    r, srv = _collecter(cert, faux)
    r = verifier_releve(r)
    vm = _objets(r)[("vm", "qemu/100")]
    assert len(vm.nom) <= 300 and vm.attributs["uuid"] is None
    assert vm.attributs["cartes"][2] == {"modele": "virtio", "mac": None, "pont": "vmbr0", "vlan": None,
                                         "trunks": None, "ip": None}
    assert not any("access" in q["chemin"] or "rm" in q["chemin"] for q in srv.recues)


def test_borne_vm(cert):
    r, _ = _collecter(cert, FauxPVE(), vm_max=1)
    assert sum(o.type in ("vm", "conteneur") for o in r.objets) == 1
    assert len(r.avertissements) == 1 and "plus de 1" in r.avertissements[0]
    r, _ = _collecter(cert, FauxPVE(), vm_max=4)                                 # exactement 4 invités : pas d'alerte
    assert sum(o.type in ("vm", "conteneur") for o in r.objets) == 4 and r.avertissements == []
    r, srv = _collecter(cert, FauxPVE(), vm_max=0)
    assert not any(o.type in ("vm", "conteneur") for o in r.objets)
    assert not any("/config" in q["chemin"] for q in srv.recues)
    for mauvais in (20001, -1, "5", None):
        with pytest.raises(ErreurConnecteur) as e:
            charger()["proxmox"]({"hote": "127.0.0.1", "options": {"vm_max": mauvais}}, JETON).collecter()
        assert e.value.cle == "connecteur.proxmox.cible_invalide"


def test_grand_cluster(cert):
    """Plus de 1000 ressources (VM, stockages) : relevées dans la limite de vm_max, pas de refus en bloc."""
    faux = FauxPVE()
    faux.r["/cluster/resources"] = _ok(RESSOURCES + [
        {"id": f"qemu/{1000 + i}", "type": "qemu", "vmid": 1000 + i, "node": "pve-a", "name": f"vm-{i}",
         "status": "stopped"} for i in range(1500)])
    r, srv = _collecter(cert, faux, vm_max=5)
    assert sum(o.type in ("vm", "conteneur") for o in r.objets) == 5 and len(r.avertissements) == 1
    assert sum("/config" in q["chemin"] for q in srv.recues) == 4                # qemu/102 : nœud hors ligne


# ---------------------------------------------------------------------------------------------- correctifs 0.0.2
def test_refus_de_lecture_reprend_le_texte_de_proxmox(cert):
    """Banc du 2026-12-28 : une erreur ne remontait que « code HTTP 500 ». Les champs message / errors suivent."""
    faux = FauxPVE()
    routes = faux.routes()
    routes[("GET", "/api2/json/cluster/resources")] = lambda r: (
        500, {"data": None, "message": "cluster not ready - no quorum?\n", "errors": {"type": "value 'vm' unknown"}})
    c, k = cert
    with ServeurTLS([c], k, routes) as srv:
        with pytest.raises(ErreurConnecteur) as e:
            charger()["proxmox"](cible(srv, c), JETON).collecter()
    assert e.value.cle == "connecteur.proxmox.reponse_invalide"
    assert "code HTTP 500 : cluster not ready - no quorum? ; type : value 'vm' unknown" in e.value.detail


@pytest.mark.parametrize("corps, raison, attendu", [
    (b'{"data":null,"message":"No such cluster node\\n"}', "No such cluster node", "No such cluster node"),
    (b'{"data":null}', "No such cluster node 'pve1'", "No such cluster node 'pve1'"),
    (b'{"errors":{"vmid":"invalid format - value does not look like a valid VM ID"}}', "Parameter verification failed.",
     "vmid : invalid format - value does not look like a valid VM ID"),
    (b'{"error":{"message":"gen","@Message.ExtendedInfo":[{"Message":"Unable to apply"},{"Message":"Retry later"}]}}',
     "Bad Request", "Unable to apply ; Retry later"),
    (b'{"error":{"code":"Base.1.8.GeneralError","message":"A general error has occurred."}}', "",
     "A general error has occurred."),
    (b"<html><body>502 Bad Gateway : jeton=abcdef</body></html>", "Bad Gateway", ""),
    (b"", "Internal Server Error", ""), (b"[1,2]", "", ""), (b"[" * 70000, "", ""),
    (b'{"message":"refus pour 0b2f6a1c-1111-4222-8333-944455556666 \\u0007 fin"}', "", "refus pour ***   fin"),
    (b'{"message":"' + b"x" * 5000 + b'"}', "", "x" * 200),
])
def test_texte_d_erreur_repris_de_l_equipement(corps, raison, attendu):
    from app.connecteurs._commun import message_equipement
    assert message_equipement(corps, raison, (JETON["jeton"],)) == attendu
