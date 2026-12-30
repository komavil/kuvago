# SPDX-License-Identifier: AGPL-3.0-or-later
"""Pilote BMC Redfish contre un faux BMC local (127.0.0.1, HTTPS, certificat jetable épinglé ; formes DSP0266 /
DSP0268 et iDRAC décrites dans docs/etude-technique.md) : inventaire des micrologiciels (Installed / Previous /
Available Dell), envoi multipart (UpdateParameters + UpdateFile, Content-Length, ApplyTime), HttpPushUri, retour par
SimpleUpdate sur l'élément Previous, suivi de tâche (moniteur 202, Task, Job), redémarrage, refus (empreinte, autre
hôte dans Location, taille maximale)."""
import hashlib
import json
import re

import pytest
from app.connecteurs import ErreurConnecteur
from app.pilotes import redfish as P
from outils import ServeurTLS, empreinte, feuille
from outils_connecteurs import cible, cible_autre_empreinte

R = "/redfish/v1"
SYS = f"{R}/Systems/System.Embedded.1"
US = f"{R}/UpdateService"
FI = f"{US}/FirmwareInventory"
U, MDP = "admin", "mdp-bmc-de-test"
BASIC = "Basic YWRtaW46bWRwLWJtYy1kZS10ZXN0"


def _col(*m):
    return {"Members": [{"@odata.id": x} for x in m], "Members@odata.count": len(m)}


class FauxIDRAC:
    def __init__(self, multipart=True, push=False, taille_max=None, apply=("Immediate", "OnReset")):
        self.recues_post: list[dict] = []
        self.etat_tache = {"TaskState": "Running", "PercentComplete": 40}
        us = {"@odata.id": US, "FirmwareInventory": {"@odata.id": FI},
              "Actions": {"#UpdateService.SimpleUpdate": {"target": f"{US}/Actions/UpdateService.SimpleUpdate",
                                                          "TransferProtocol@Redfish.AllowableValues": ["HTTP"]}},
              "MultipartHttpPushUri@Redfish.OperationApplyTimeSupport": {"SupportedValues": list(apply)},
              "@Redfish.OperationApplyTimeSupport": {"SupportedValues": list(apply)}}
        if multipart:
            us["MultipartHttpPushUri"] = f"{US}/MultipartUpload"
        if push:
            us["HttpPushUri"] = FI
        if taille_max:
            us["MaxImageSizeBytes"] = taille_max
        self.res = {
            f"{R}/": {"Systems": {"@odata.id": f"{R}/Systems"}, "Managers": {"@odata.id": f"{R}/Managers"},
                      "UpdateService": {"@odata.id": US}},
            f"{R}/Systems": _col(SYS),
            SYS: {"Manufacturer": "Dell Inc.", "Model": "PowerEdge R650", "SerialNumber": "ABC1234", "PowerState": "On",
                  "Actions": {"#ComputerSystem.Reset": {"target": f"{SYS}/Actions/ComputerSystem.Reset",
                                                        "ResetType@Redfish.AllowableValues": ["On", "ForceOff",
                                                                                              "GracefulRestart"]}}},
            f"{R}/Managers": _col(f"{R}/Managers/iDRAC.Embedded.1"),
            f"{R}/Managers/iDRAC.Embedded.1": {"Model": "16G Monolithic", "FirmwareVersion": "7.00.00.00",
                                               "Oem": {"Dell": {}}},
            US: us,
            FI: _col(f"{FI}/Installed-25227-7.00.00.00", f"{FI}/Installed-159-1.10.0", f"{FI}/Previous-159-1.9.0",
                     f"{FI}/Available-159-1.12.0",
                     f"{FI}/Installed-109229-52.26.0-5179__RAID.Integrated.1-1"),
            f"{FI}/Installed-25227-7.00.00.00": {"Id": "Installed-25227-7.00.00.00", "Version": "7.00.00.00",
                                                 "Name": "Integrated Dell Remote Access Controller",
                                                 "Updateable": True, "SoftwareId": "25227"},
            f"{FI}/Installed-159-1.10.0": {"Id": "Installed-159-1.10.0", "Name": "BIOS", "Version": "1.10.0",
                                           "Updateable": True, "SoftwareId": "159"},
            f"{FI}/Previous-159-1.9.0": {"Id": "Previous-159-1.9.0", "Name": "BIOS", "Version": "1.9.0",
                                         "Updateable": True, "SoftwareId": "159"},
            f"{FI}/Available-159-1.12.0": {"Id": "Available-159-1.12.0", "Name": "BIOS", "Version": "1.12.0"},
            f"{FI}/Installed-109229-52.26.0-5179__RAID.Integrated.1-1": {
                "Id": "Installed-109229-52.26.0-5179__RAID.Integrated.1-1", "Name": "PERC H755 Front",
                "Version": "52.26.0-5179", "Updateable": True, "SoftwareId": "109229"},
        }

    def routes(self) -> dict:
        r = {("GET", c): self._get for c in self.res}
        r[("GET", f"{R}/TaskService/Tasks/JID_1")] = lambda q: (200, dict(self.etat_tache, Id="JID_1"))
        r[("GET", f"{R}/TaskService/Tasks/JID_2/Monitor")] = lambda q: (404, {})
        r[("GET", f"{R}/TaskService/Tasks/JID_2")] = lambda q: (200, {"TaskState": "Completed", "TaskStatus": "OK"})
        r[("GET", f"{R}/TaskService/Tasks/JID_3")] = lambda q: (200, {
            "TaskState": "Running", "Messages": [{"MessageId": "Update.1.0.OperationTransitionedToJob",
                                                  "MessageArgs": [f"{R}/JobService/Jobs/7"]}]})
        r[("GET", f"{R}/JobService/Jobs/7")] = lambda q: (200, {"JobState": "UserIntervention", "Messages": [
            {"MessageId": "Base.1.16.ResetRequired", "Message": "Reset required"}]})
        for chemin in (f"{US}/MultipartUpload", FI, f"{US}/Actions/UpdateService.SimpleUpdate",
                       f"{SYS}/Actions/ComputerSystem.Reset"):
            r[("POST", chemin)] = self._post
        return r

    def _auth(self, q):
        return q["entetes"].get("Authorization") == BASIC

    def _get(self, q):
        if not self._auth(q):
            return 401, {}
        return 200, self.res[q["chemin"]]

    def _post(self, q):
        if not self._auth(q):
            return 401, {}
        self.recues_post.append(q)
        if q["chemin"].endswith("ComputerSystem.Reset"):
            return 204, b""
        return 202, b"", {"Location": f"{R}/TaskService/Tasks/JID_1"}


@pytest.fixture
def cert():
    return feuille("idrac.exemple.test")


def _pilote(srv, c, **opts):
    return P.PiloteRedfish(cible(srv, c, auth="basic", **opts), {"utilisateur": U, "mot_de_passe": MDP},
                           {"systeme": SYS})


def test_inventaire_dell(cert):
    c, k = cert
    with ServeurTLS([c], k, FauxIDRAC().routes()) as srv:
        inv = _pilote(srv, c).inventaire()
    assert inv["constructeur"] == "dell" and inv["modele"] == "PowerEdge R650" and inv["serie"] == "ABC1234"
    comps = {x["nom"]: x for x in inv["composants"]}
    assert set(comps) == {"Integrated Dell Remote Access Controller", "BIOS", "PERC H755 Front"}   # Available ignoré
    assert comps["BIOS"]["precedente"] == "1.9.0" and comps["BIOS"]["precedente_ref"] == f"{FI}/Previous-159-1.9.0"
    assert comps["Integrated Dell Remote Access Controller"]["famille"] == "bmc"
    assert comps["PERC H755 Front"]["famille"] == "stockage"
    assert inv["maj"]["multipart"] == f"{US}/MultipartUpload" and "OnReset" in inv["maj"]["apply_time"]


def _sha(f) -> str:
    return hashlib.sha256(f.read_bytes()).hexdigest()


@pytest.mark.parametrize("route", [{}, {"multipart": False, "push": True}])
def test_fichier_modifie_pendant_l_envoi_requete_incomplete(cert, tmp_path, monkeypatch, route):
    """KV-ATK-04 : le fichier contrôlé est remplacé avant ou pendant l'envoi ; le BMC ne reçoit jamais une requête
    entière, même quand la taille est la même."""
    c, k = cert
    monkeypatch.setattr(P, "BLOC", 64)
    f = tmp_path / "x.bin"
    f.write_bytes(b"bon paquet" * 100)
    sha = _sha(f)
    f.write_bytes(b"bon paquet" * 99 + b"MAUVAIS !!")
    faux = FauxIDRAC(**route)
    with ServeurTLS([c], k, faux.routes()) as srv:
        with pytest.raises(ErreurConnecteur) as e:
            _pilote(srv, c).envoyer({"methode": "paquet", "famille": "bios", "fichier": "x", "sha256": sha}, f)
    assert e.value.cle == "connecteur.redfish.envoi" and "changé pendant" in e.value.detail
    assert all(len(q["corps"]) < int(q["entetes"]["Content-Length"]) for q in faux.recues_post)


def test_envoi_sans_empreinte_refuse(cert, tmp_path):
    c, k = cert
    f = tmp_path / "x.bin"
    f.write_bytes(b"x")
    faux = FauxIDRAC()
    with ServeurTLS([c], k, faux.routes()) as srv:
        with pytest.raises(ErreurConnecteur):
            _pilote(srv, c).envoyer({"methode": "paquet", "famille": "bios", "fichier": "x"}, f)
    assert faux.recues_post == []


def test_envoi_multipart(cert, tmp_path):
    c, k = cert
    f = tmp_path / "BIOS.EXE"
    f.write_bytes(b"\x00\x01micrologiciel" * 1000)
    faux = FauxIDRAC()
    action = {"methode": "paquet", "famille": "bios", "fichier": "BIOS_1.12.0.EXE", "cibles_envoi": [],
              "sha256": _sha(f)}
    with ServeurTLS([c], k, faux.routes()) as srv:
        r = _pilote(srv, c).envoyer(action, f)
    assert r == {"tache": f"{R}/TaskService/Tasks/JID_1", "mode": "multipart", "programme": False}
    q = faux.recues_post[0]
    assert q["chemin"] == f"{US}/MultipartUpload"
    assert int(q["entetes"]["Content-Length"]) == len(q["corps"])
    limite = re.search(r"boundary=(\S+)", q["entetes"]["Content-Type"]).group(1)
    parties = q["corps"].split(f"--{limite}".encode())
    params = parties[1].split(b"\r\n\r\n", 1)[1].rstrip(b"\r\n")
    assert b'name="UpdateParameters"' in parties[1]
    assert json.loads(params) == {"Targets": [], "@Redfish.OperationApplyTime": "OnReset"}
    fichier = parties[2].split(b"\r\n\r\n", 1)[1][:-2]
    assert b'name="UpdateFile"; filename="BIOS_1.12.0.EXE"' in parties[2]
    assert hashlib.sha256(fichier).hexdigest() == hashlib.sha256(f.read_bytes()).hexdigest()


def test_bmc_applique_tout_de_suite(cert, tmp_path):
    c, k = cert
    f = tmp_path / "iDRAC.d9"
    f.write_bytes(b"idrac")
    faux = FauxIDRAC()
    with ServeurTLS([c], k, faux.routes()) as srv:
        _pilote(srv, c).envoyer({"methode": "paquet", "famille": "bmc", "fichier": "i.d9", "sha256": _sha(f)}, f)
    corps = faux.recues_post[0]["corps"]
    assert b'"@Redfish.OperationApplyTime":"Immediate"' in corps


def test_http_push_uri_si_pas_de_multipart(cert, tmp_path):
    c, k = cert
    f = tmp_path / "x.bin"
    f.write_bytes(b"abc" * 100)
    faux = FauxIDRAC(multipart=False, push=True)
    with ServeurTLS([c], k, faux.routes()) as srv:
        r = _pilote(srv, c).envoyer({"methode": "paquet", "famille": "bios", "fichier": "x", "sha256": _sha(f)}, f)
    assert r["mode"] == "push" and faux.recues_post[0]["corps"] == f.read_bytes()
    assert faux.recues_post[0]["chemin"] == FI


def test_aucune_route_d_envoi(cert, tmp_path):
    c, k = cert
    f = tmp_path / "x.bin"
    f.write_bytes(b"x")
    with ServeurTLS([c], k, FauxIDRAC(multipart=False).routes()) as srv:
        with pytest.raises(ErreurConnecteur) as e:
            _pilote(srv, c).envoyer({"methode": "paquet", "famille": "bios", "fichier": "x", "sha256": _sha(f)}, f)
    assert e.value.cle == "connecteur.redfish.sans_maj"


def test_taille_maximale_respectee(cert, tmp_path):
    c, k = cert
    f = tmp_path / "gros.bin"
    f.write_bytes(b"x" * 2000)
    faux = FauxIDRAC(taille_max=1000)
    with ServeurTLS([c], k, faux.routes()) as srv:
        with pytest.raises(ErreurConnecteur) as e:
            _pilote(srv, c).envoyer({"methode": "paquet", "famille": "bios", "fichier": "x", "sha256": _sha(f)}, f)
    assert e.value.cle == "connecteur.redfish.envoi" and faux.recues_post == []


def test_retour_par_simple_update_sur_l_element_previous(cert):
    c, k = cert
    faux = FauxIDRAC()
    with ServeurTLS([c], k, faux.routes()) as srv:
        _pilote(srv, c).envoyer({"methode": "precedente_bmc", "famille": "bios",
                                 "image": f"{FI}/Previous-159-1.9.0"}, None)
    q = faux.recues_post[0]
    assert q["chemin"] == f"{US}/Actions/UpdateService.SimpleUpdate"
    assert json.loads(q["corps"]) == {"ImageURI": f"{FI}/Previous-159-1.9.0", "Targets": []}


def test_suivi_tache_moniteur_et_job(cert):
    c, k = cert
    faux = FauxIDRAC()
    with ServeurTLS([c], k, faux.routes()) as srv:
        p = _pilote(srv, c)
        assert p.suivre(f"{R}/TaskService/Tasks/JID_1")["etat"] == "en_cours"
        faux.etat_tache = {"TaskState": "Completed", "TaskStatus": "OK"}
        assert p.suivre(f"{R}/TaskService/Tasks/JID_1")["etat"] == "fini"
        faux.etat_tache = {"TaskState": "Exception", "Messages": [{"Message": "Package is not compatible"}]}
        e = p.suivre(f"{R}/TaskService/Tasks/JID_1")
        assert e["etat"] == "echec" and "not compatible" in e["message"]
        assert p.suivre(f"{R}/TaskService/Tasks/JID_2/Monitor")["etat"] == "fini"     # moniteur disparu → Task
        assert p.suivre(f"{R}/TaskService/Tasks/JID_3")["etat"] == "programme"        # Task → Job → reset requis


def test_redemarrage(cert):
    c, k = cert
    faux = FauxIDRAC()
    with ServeurTLS([c], k, faux.routes()) as srv:
        _pilote(srv, c).redemarrer()
    assert json.loads(faux.recues_post[0]["corps"]) == {"ResetType": "GracefulRestart"}


def test_empreinte_differente_rien_envoye(cert, tmp_path):
    c, k = cert
    f = tmp_path / "x.bin"
    f.write_bytes(b"x")
    faux = FauxIDRAC()
    with ServeurTLS([c], k, faux.routes()) as srv:
        mauvais = P.PiloteRedfish(cible_autre_empreinte(srv) | {"options": {"auth": "basic"}},
                                  {"utilisateur": U, "mot_de_passe": MDP})
        with pytest.raises(ErreurConnecteur) as e:
            mauvais.envoyer({"methode": "paquet", "famille": "bios", "fichier": "x", "sha256": _sha(f)}, f)
        assert e.value.cle == "connecteur.redfish.empreinte_differente"
        assert srv.recues == []
        assert _pilote(srv, c).empreinte_presentee() == empreinte(c)          # relevé sans identifiant


def test_location_vers_un_autre_hote_ignoree():
    assert P.chemin_local("https://ailleurs.exemple.test/redfish/v1/TaskService/Tasks/1",
                          "https://idrac.exemple.test:443") is None
    assert P.chemin_local("/redfish/v1/TaskService/Tasks/1", "https://idrac.exemple.test") == \
        "/redfish/v1/TaskService/Tasks/1"


@pytest.mark.parametrize("code,corps,etat", [
    (202, b"", "en_cours"), (200, b"", "fini"), (204, b"", "fini"), (500, b"", "echec"),
    (200, json.dumps({"TaskState": "Pending"}).encode(), "programme"),
    (200, json.dumps({"TaskState": "Completed", "TaskStatus": "Critical"}).encode(), "echec"),
    (200, json.dumps({"TaskState": "Killed"}).encode(), "echec"),
])
def test_etats_de_tache(code, corps, etat):
    assert P.etat_tache(code, corps)["etat"] == etat


@pytest.mark.parametrize("nom,famille", [("Integrated Dell Remote Access Controller", "bmc"),
                                         ("System ROM", "bios"), ("iLO 6", "bmc"), ("XCC Primary Firmware", "bmc"),
                                         ("UEFI", "bios"), ("Broadcom NetXtreme Gigabit Ethernet", "nic"),
                                         ("PERC H755 Front", "stockage"), ("Power Supply.Slot.1", "alimentation"),
                                         ("System CPLD", "cpld"), ("Inconnu", "autre")])
def test_familles(nom, famille):
    assert P.famille("", nom) == famille
