# SPDX-License-Identifier: AGPL-3.0-or-later
"""Pilote Proxmox VE contre un faux PVE local (127.0.0.1, HTTPS épinglé) : maintenance HA par
PUT /nodes/{n}/maintenance, migration des invités hors HA par POST /nodes/{n}/migrateall vers un autre nœud en
ligne, maintenance atteinte seulement demandée, relue et sans invité en marche, version trop ancienne refusée net,
jamais de stopall sur un nœud de cluster ; nœud autonome (hors cluster) reconnu, arrêt propre seulement
(`force-stop=0`) ; toute erreur reprend le texte renvoyé par Proxmox VE."""
from urllib.parse import parse_qs

import pytest
from app.connecteurs import ErreurConnecteur
from app.pilotes.proxmox import PiloteProxmox
from outils import ServeurTLS, feuille
from outils_connecteurs import cible

JETON = {"jeton_id": "kuvago@pve!maintenance", "jeton": "0b2f6a1c-1111-4222-8333-944455556666"}
A = "/api2/json"


class FauxPVE:
    """Faux Proxmox VE : cluster de trois nœuds (pve1, pve2 en ligne, pve3 hors ligne), ou nœud seul hors cluster
    (`autonome=True` : /cluster/status sans entrée « cluster », la maintenance HA répond 500 « No such cluster
    node » comme le PVE 9.3.1 du banc le 2026-12-28)."""

    def __init__(self, route_maintenance=True, autonome=False, lrm=True):
        self.invites = [{"type": "qemu", "vmid": 100, "node": "pve1", "status": "running", "name": "web"},
                        {"type": "lxc", "vmid": 200, "node": "pve2", "status": "running", "name": "dns"}]
        self.lrm = {"type": "lrm", "node": "pve1", "status": "pve1 (active, Mon Dec 28 21:50:00 2026)",
                    "mode": "active"} if lrm and not autonome else None
        self.gestes: list[tuple] = []
        self.route_maintenance = route_maintenance
        self.autonome = autonome
        self.sourds: set[int] = set()            # invités qui n'obéissent pas à l'arrêt propre
        if autonome:
            self.invites = [dict(i, node="pve1") for i in self.invites]

    def _ok(self, q):
        return q["entetes"].get("Authorization", "").startswith("PVEAPIToken=kuvago@pve!maintenance=")

    def _grappe(self, q):
        moi = {"type": "node", "id": "node/pve1", "name": "pve1", "online": 1, "local": 1, "nodeid": 1}
        if self.autonome:
            return 200, {"data": [dict(moi, nodeid=0)]}
        return 200, {"data": [{"type": "cluster", "id": "cluster", "name": "banc", "nodes": 3, "quorate": 1}, moi,
                              {"type": "node", "id": "node/pve2", "name": "pve2", "online": 1, "local": 0}]}

    def _noeuds(self, q):
        if self.autonome:
            return 200, {"data": [{"node": "pve1", "status": "online"}]}
        return 200, {"data": [{"node": "pve1", "status": "online"}, {"node": "pve3", "status": "offline"},
                              {"node": "pve2", "status": "online"}]}

    def routes(self):
        def g(f):
            return lambda q: f(q) if self._ok(q) else (401, {})
        return {
            ("GET", f"{A}/nodes/pve1/status"): g(lambda q: (200, {"data": {"pveversion": "pve-manager/9.3.1"}})),
            ("GET", f"{A}/cluster/resources"): g(lambda q: (200, {"data": self.invites})),
            ("GET", f"{A}/cluster/status"): g(self._grappe),
            ("GET", f"{A}/cluster/ha/status/current"): g(lambda q: (200, {"data": [self.lrm] if self.lrm else []})),
            ("GET", f"{A}/nodes"): g(self._noeuds),
            ("PUT", f"{A}/nodes/pve1/maintenance"): g(self._maintenance),
            ("POST", f"{A}/nodes/pve1/migrateall"): g(self._migrer),
            ("POST", f"{A}/nodes/pve1/stopall"): g(self._arreter),
            ("POST", f"{A}/nodes/pve1/startall"): g(self._demarrer),
        }

    def _maintenance(self, q):
        if not self.route_maintenance:
            return 501, {"errors": "route absente de cette version"}
        v = parse_qs(q["corps"].decode())["maintenance-mode"][0]
        self.gestes.append(("maintenance", v))
        if self.autonome:
            return 500, {"data": None, "message": "No such cluster node 'pve1'\n"}, \
                {"_raison": "No such cluster node 'pve1'"}
        if self.lrm:
            self.lrm = dict(self.lrm, mode="maintenance" if v == "enable" else "active",
                            status=f"pve1 ({'maintenance mode' if v == 'enable' else 'active'}, Mon Dec 28 2026)")
        return 200, {"data": None}

    def _migrer(self, q):
        cible_ = parse_qs(q["corps"].decode())["target"][0]
        self.gestes.append(("migrateall", cible_))
        self.invites = [dict(i, node=cible_) if i["node"] == "pve1" else i for i in self.invites]
        return 200, {"data": "UPID:pve1:00001:migrateall"}

    def _arreter(self, q):
        f = {k: v[0] for k, v in parse_qs(q["corps"].decode()).items()}
        self.gestes.append(("stopall", f))
        ids = {int(x) for x in f["vms"].split(",")}
        self.invites = [dict(i, status="stopped") if i["vmid"] in ids - self.sourds else i for i in self.invites]
        return 200, {"data": "UPID:pve1:00002:stopall"}

    def _demarrer(self, q):
        f = {k: v[0] for k, v in parse_qs(q["corps"].decode()).items()}
        self.gestes.append(("startall", f))
        ids = {int(x) for x in f["vms"].split(",")}
        self.invites = [dict(i, status="running") if i["vmid"] in ids else i for i in self.invites]
        return 200, {"data": "UPID:pve1:00003:startall"}


@pytest.fixture
def cert():
    return feuille("pve1.exemple.test")


def test_entree_puis_sortie(cert):
    c, k = cert
    pve = FauxPVE()
    with ServeurTLS([c], k, pve.routes()) as srv:
        p = PiloteProxmox(cible(srv, c), JETON, "pve1")
        e = p.etat()
        assert e["maintenance"] is False and e["connecte"] and e["produit"] == "proxmox"
        p.entrer()
        assert pve.gestes == [("maintenance", "enable"), ("migrateall", "pve2")]   # nœud en ligne, pas pve3
        assert p.etat()["maintenance"] is True
        p.sortir()
        assert pve.gestes[-1] == ("maintenance", "disable")
        assert not any(r["chemin"].endswith("stopall") for r in srv.recues)


def test_invite_qui_ne_migre_pas_maintenance_non_atteinte(cert):
    c, k = cert
    pve = FauxPVE()
    pve._migrer = lambda q: (200, {"data": "UPID"})          # disque local : l'invité reste
    with ServeurTLS([c], k, pve.routes()) as srv:
        p = PiloteProxmox(cible(srv, c), JETON, "pve1")
        p.entrer()
        assert p.etat()["maintenance"] is False


def test_version_sans_route_de_maintenance_refusee(cert):
    c, k = cert
    with ServeurTLS([c], k, FauxPVE(route_maintenance=False).routes()) as srv:
        with pytest.raises(ErreurConnecteur) as e:
            PiloteProxmox(cible(srv, c), JETON, "pve1").entrer()
    assert e.value.cle == "connecteur.proxmox.non_pris_en_charge"


def test_cible_de_migration_imposee(cert):
    c, k = cert
    pve = FauxPVE()
    with ServeurTLS([c], k, pve.routes()) as srv:
        PiloteProxmox(cible(srv, c, cible_migration="pve9"), JETON, "pve1").entrer()
    assert ("migrateall", "pve9") in pve.gestes


@pytest.mark.parametrize("noeud", ["", "pve1/../x", "a" * 70, "pve 1"])
def test_nom_de_noeud_invalide(noeud):
    with pytest.raises(ErreurConnecteur):
        PiloteProxmox({"hote": "127.0.0.1", "port": 8006, "verification": "epingle", "empreinte": "0" * 64},
                      JETON, noeud)


# ---------------------------------------------------------------------------------------------- correctifs 0.0.2
def test_erreur_proxmox_reprend_le_texte_de_proxmox(cert):
    """Défaut 1 du banc du 2026-12-28 : « code HTTP 500 » seul. Le texte de PVE (champ message) doit suivre."""
    c, k = cert
    pve = FauxPVE()
    pve._migrer = lambda q: (500, {"data": None, "message": "VM 100 qmp command 'migrate' failed\n",
                                   "errors": {"target": "no such node 'pve9'"}})
    with ServeurTLS([c], k, pve.routes()) as srv:
        with pytest.raises(ErreurConnecteur) as e:
            PiloteProxmox(cible(srv, c), JETON, "pve1").entrer()
    assert e.value.cle == "connecteur.proxmox.reponse_invalide"
    assert "code HTTP 500" in e.value.detail
    assert "VM 100 qmp command 'migrate' failed" in e.value.detail
    assert "target : no such node 'pve9'" in e.value.detail
    assert JETON["jeton"] not in e.value.detail


def test_erreur_proxmox_texte_de_la_ligne_d_etat(cert):
    """Sans JSON d'erreur, pveproxy met le texte dans la ligne d'état HTTP : repris lui aussi."""
    c, k = cert
    pve = FauxPVE()
    pve._migrer = lambda q: (500, b"", {"_raison": "No such cluster node 'pve9'"})
    with ServeurTLS([c], k, pve.routes()) as srv:
        with pytest.raises(ErreurConnecteur) as e:
            PiloteProxmox(cible(srv, c), JETON, "pve1").entrer()
    assert "code HTTP 500 : No such cluster node 'pve9'" in e.value.detail


def test_erreur_de_lecture_reprend_le_texte(cert):
    c, k = cert
    pve = FauxPVE()
    routes = pve.routes()
    routes[("GET", f"{A}/cluster/resources")] = lambda q: (500, {"data": None, "message": "cluster not ready - no quorum?"})
    with ServeurTLS([c], k, routes) as srv:
        with pytest.raises(ErreurConnecteur) as e:
            PiloteProxmox(cible(srv, c), JETON, "pve1").etat()
    assert "code HTTP 500 : cluster not ready - no quorum?" in e.value.detail


def test_noeud_sans_invite_pas_en_maintenance_sans_demande(cert):
    """Défaut 3 : un nœud de cluster sans invité n'est pas « en maintenance » tant que la maintenance HA n'a pas été
    demandée puis relue."""
    c, k = cert
    pve = FauxPVE()
    pve.invites = []
    with ServeurTLS([c], k, pve.routes()) as srv:
        p = PiloteProxmox(cible(srv, c), JETON, "pve1")
        e = p.etat()
        assert e["maintenance"] is False and e["invites"] == [] and e["autonome"] is False
        assert e["maintenance_illisible"] is False
        p.entrer()
        assert pve.gestes == [("maintenance", "enable")]
        assert p.etat()["maintenance"] is True


def test_noeud_de_cluster_sans_entree_lrm_jamais_dit_en_maintenance(cert):
    c, k = cert
    pve = FauxPVE(lrm=False)
    pve.invites = []
    with ServeurTLS([c], k, pve.routes()) as srv:
        p = PiloteProxmox(cible(srv, c), JETON, "pve1")
        p.entrer()
        e = p.etat()
    assert e["maintenance"] is False and e["maintenance_illisible"] is True
    assert pve.gestes == [("maintenance", "enable")]


def test_noeud_autonome_detecte_et_maintenance_ha_jamais_demandee(cert):
    """Défaut 2 : nœud seul hors cluster. Il est reconnu, la maintenance HA n'est pas envoyée (elle répondrait 500),
    et le nœud n'est jamais dit « en maintenance »."""
    c, k = cert
    pve = FauxPVE(autonome=True)
    with ServeurTLS([c], k, pve.routes()) as srv:
        p = PiloteProxmox(cible(srv, c), JETON, "pve1")
        e = p.etat()
        assert e["autonome"] is True and e["maintenance"] is False and e["maintenance_illisible"] is False
        assert [(i["type"], i["vmid"], i["nom"]) for i in e["invites"]] == [("qemu", 100, "web"), ("lxc", 200, "dns")]
        with pytest.raises(ErreurConnecteur) as err:
            p.entrer()
        assert err.value.cle == "connecteur.proxmox.noeud_autonome"
        pve.invites = []
        assert p.etat()["maintenance"] is False             # vide, mais rien demandé : pas « en maintenance »
    assert pve.gestes == []
    assert not any(r["methode"] != "GET" for r in srv.recues)


def test_noeud_autonome_arret_propre_jamais_force_puis_redemarrage(cert):
    c, k = cert
    pve = FauxPVE(autonome=True)
    with ServeurTLS([c], k, pve.routes()) as srv:
        p = PiloteProxmox(cible(srv, c), JETON, "pve1")
        invites = p.etat()["invites"]
        vises = p.arreter_invites(invites)
        assert [i["vmid"] for i in vises] == [100, 200]
        assert pve.gestes == [("stopall", {"vms": "100,200", "force-stop": "0", "timeout": "600"})]
        assert p.etat()["invites"] == []
        assert p.arreter_invites(invites) == [] and len(pve.gestes) == 1     # plus rien en marche : aucun appel
        pve.invites[0]["status"] = "running"                # relancé seul par Proxmox VE (onboot) après le reboot
        assert p.demarrer_invites(invites) == [200]
        assert pve.gestes[-1] == ("startall", {"vms": "200", "force": "1"})
        assert p.demarrer_invites(invites) == []


def test_arret_des_invites_refuse_sur_un_noeud_de_cluster(cert):
    c, k = cert
    pve = FauxPVE()
    with ServeurTLS([c], k, pve.routes()) as srv:
        p = PiloteProxmox(cible(srv, c), JETON, "pve1")
        with pytest.raises(ErreurConnecteur) as e:
            p.arreter_invites([{"type": "qemu", "vmid": 100}])
    assert e.value.cle == "connecteur.proxmox.noeud_autonome" and pve.gestes == []


@pytest.mark.parametrize("vmid", ["100", "100,200", -1, True, None, 10 ** 10])
def test_identifiant_d_invite_invalide_refuse(vmid):
    p = PiloteProxmox({"hote": "127.0.0.1", "port": 8006, "verification": "epingle", "empreinte": "0" * 64},
                      JETON, "pve1")
    with pytest.raises(ErreurConnecteur):
        p.arreter_invites([{"type": "qemu", "vmid": vmid}])
