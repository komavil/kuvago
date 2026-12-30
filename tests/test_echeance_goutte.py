# SPDX-License-Identifier: AGPL-3.0-or-later
"""Revue 0.2.0 KL2-ATK-01 / KL2-SYS-06 : un équipement qui répond goutte à goutte (un octet de temps en temps, sous
le délai de lecture) ne tient plus une collecte au-delà de son échéance — les sockets TLS de la collecte sont
coupées par transport.Coupure. Connecteurs httpx (Redfish ici, même Session pour vSphere / Proxmox / XenAPI) et
WinRM (pypsrp / requests). Serveur jetable sur 127.0.0.1."""
import socket
import threading
import time

import pytest

from app.connecteurs import ErreurConnecteur, charger, echeance_collecte, redfish, winrm_hyperv
from outils import contexte_serveur, feuille
from outils_connecteurs import cible

charger()


class ServeurGoutte:
    """Poignée de main TLS normale, puis un octet d'en-tête HTTP toutes les 0,2 s, sans fin."""

    def __init__(self):
        self.cert, k = feuille("goutte")
        self.ctx = contexte_serveur([self.cert], k)
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(4)
        self.port = self.sock.getsockname()[1]
        self.fin = threading.Event()

    def _un(self, c):
        try:
            s = self.ctx.wrap_socket(c, server_side=True)
            s.settimeout(1)
            try:
                s.recv(65536)
            except OSError:
                pass
            for b in b"HTTP/1.1 200 OK\r\nX-Goutte: " + b"a" * 100000:
                if self.fin.is_set():
                    break
                s.sendall(bytes([b]))
                time.sleep(0.2)
        except OSError:
            pass
        finally:
            c.close()

    def _boucle(self):
        self.sock.settimeout(0.2)
        while not self.fin.is_set():
            try:
                c, _ = self.sock.accept()
            except OSError:
                continue
            threading.Thread(target=self._un, args=(c,), daemon=True).start()

    def __enter__(self):
        threading.Thread(target=self._boucle, daemon=True).start()
        return self

    def __exit__(self, *a):
        self.fin.set()
        self.sock.close()


@pytest.mark.parametrize("fabrique", [
    lambda s: redfish.Redfish(cible(s, s.cert), {"utilisateur": "lecteur", "mot_de_passe": "mdp-de-test"}),
    lambda s: winrm_hyperv.WinRMHyperV(cible(s, s.cert), {"utilisateur": "EX\\lecteur", "mot_de_passe": "mdp-test"}),
], ids=["redfish", "winrm"])
def test_reponse_goutte_a_goutte_coupee_a_l_echeance(fabrique):
    with ServeurGoutte() as s:
        t0 = time.monotonic()
        c = fabrique(s)
        with pytest.raises(ErreurConnecteur) as e, echeance_collecte(2.0):
            if isinstance(c, winrm_hyperv.WinRMHyperV):
                c.lancer("Get-Date", {}, 30)
            else:
                c.collecter()
        duree = time.monotonic() - t0
    assert duree < 6, duree
    assert e.value.cle.endswith((".delai", ".injoignable")), e.value.cle
