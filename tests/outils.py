# SPDX-License-Identifier: AGPL-3.0-or-later
"""Outils de test : certificats générés à la volée et serveurs TLS locaux jetables (127.0.0.1, port libre).
Aucun équipement réel n'est contacté par les tests."""
from __future__ import annotations

import datetime as dt
import hashlib
import http.server
import ipaddress
import json
import socket
import ssl
import tempfile
import threading
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

MAINTENANT = dt.datetime.now(dt.timezone.utc)


def cle(type_: str = "ec", taille: int = 2048):
    return ec.generate_private_key(ec.SECP256R1()) if type_ == "ec" else rsa.generate_private_key(65537, taille)


def nom(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def autorite(cn: str = "Autorite de test", jours: int = 3650, cle_=None):
    k = cle_ or cle()
    c = (x509.CertificateBuilder().subject_name(nom(cn)).issuer_name(nom(cn)).public_key(k.public_key())
         .serial_number(x509.random_serial_number())
         .not_valid_before(MAINTENANT - dt.timedelta(days=1)).not_valid_after(MAINTENANT + dt.timedelta(days=jours))
         .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
         .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(k.public_key()), critical=False)
         .sign(k, hashes.SHA256()))
    return c, k


def feuille(cn: str = "localhost", sans: tuple[str, ...] = ("localhost", "127.0.0.1"), debut_jours: int = -1,
            fin_jours: int = 90, emetteur=None, cle_emetteur=None, cle_=None, algo=None):
    """Certificat serveur. Sans émetteur : auto-signé. `fin_jours` négatif = déjà expiré."""
    k = cle_ or cle()
    noms = []
    for s in sans:
        try:
            noms.append(x509.IPAddress(ipaddress.ip_address(s)))
        except ValueError:
            noms.append(x509.DNSName(s))
    b = (x509.CertificateBuilder().subject_name(nom(cn))
         .issuer_name(emetteur.subject if emetteur is not None else nom(cn)).public_key(k.public_key())
         .serial_number(x509.random_serial_number())
         .not_valid_before(MAINTENANT + dt.timedelta(days=debut_jours))
         .not_valid_after(MAINTENANT + dt.timedelta(days=fin_jours))
         .add_extension(x509.SubjectAlternativeName(noms), critical=False)
         .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False))
    if emetteur is not None:
        b = b.add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(emetteur.public_key()), critical=False)
    c = b.sign(cle_emetteur if cle_emetteur is not None else k, algo or hashes.SHA256())
    return c, k


def pem(c) -> str:
    return c.public_bytes(serialization.Encoding.PEM).decode()


def pem_cle(k) -> str:
    return k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                           serialization.NoEncryption()).decode()


def empreinte(c) -> str:
    return hashlib.sha256(c.public_bytes(serialization.Encoding.DER)).hexdigest()


def contexte_serveur(chaine: list, k) -> ssl.SSLContext:
    """Contexte TLS serveur à partir d'une chaîne (feuille d'abord) et de sa clé (fichiers temporaires effacés)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    with tempfile.TemporaryDirectory() as d:
        pc, pk = Path(d) / "c.pem", Path(d) / "k.pem"
        pc.write_text("".join(pem(c) for c in chaine))
        pk.write_text(pem_cle(k))
        ctx.load_cert_chain(pc, pk)
    return ctx


class ServeurTLS:
    """Serveur HTTPS jetable sur 127.0.0.1 : `routes` = {(méthode, chemin): fonction(requête) -> (code, corps)}.
    Corps dict/list → JSON ; troisième élément facultatif : en-têtes (`_raison` = texte de la ligne d'état). Les requêtes reçues sont gardées dans `recues` (méthode, chemin, en-têtes, corps)."""

    def __init__(self, chaine: list, k, routes: dict | None = None):
        self.routes = routes or {}
        self.recues: list[dict] = []
        parent = self

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _traiter(self):
                n = int(self.headers.get("Content-Length") or 0)
                corps = self.rfile.read(n) if n else b""
                chemin = self.path
                parent.recues.append({"methode": self.command, "chemin": chemin, "entetes": dict(self.headers),
                                      "corps": corps})
                f = parent.routes.get((self.command, chemin.split("?")[0])) or parent.routes.get((self.command, chemin))
                if f is None:
                    code, rep, ent = 404, {"error": "not found"}, {}
                else:
                    r = f(parent.recues[-1])
                    code, rep, ent = (r + ({},))[:3] if len(r) == 2 else r
                data = rep if isinstance(rep, bytes) else json.dumps(rep).encode()
                ent = dict(ent)
                raison = ent.pop("_raison", None)        # texte de la ligne d'état (pveproxy y met l'erreur)
                self.send_response(code, raison)
                for a, b in ent.items():
                    self.send_header(a, b)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = _traiter

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        # connexion coupée par le client : attendue ; tracée par un fil démon, elle pouvait faire avorter l'interpréteur
        self.httpd.handle_error = lambda *_: None
        self.httpd.socket = contexte_serveur(chaine, k).wrap_socket(self.httpd.socket, server_side=True)
        self.port = self.httpd.server_address[1]
        self.fil = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self):
        self.fil.start()
        return self

    def __exit__(self, *a):
        self.httpd.shutdown()
        self.httpd.server_close()


class ServeurTLSBrut:
    """Serveur TLS jetable qui ne fait que la poignée de main (sondes) : accepte en boucle, ferme après 1 s."""

    def __init__(self, chaine: list, k, avant_tls=None):
        self.ctx = contexte_serveur(chaine, k)
        self.avant_tls = avant_tls          # fonction(socket) : dialogue en clair avant TLS (STARTTLS, RDP)
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.fin = threading.Event()
        self.fil = threading.Thread(target=self._boucle, daemon=True)

    def _boucle(self):
        self.sock.settimeout(0.2)
        while not self.fin.is_set():
            try:
                c, _ = self.sock.accept()
            except (TimeoutError, OSError):
                continue
            threading.Thread(target=self._un, args=(c,), daemon=True).start()

    def _un(self, c):
        try:
            c.settimeout(3)
            if self.avant_tls:
                if self.avant_tls(c) is False:
                    return
            s = self.ctx.wrap_socket(c, server_side=True)
            try:
                s.recv(1)
            except (OSError, ssl.SSLError):
                pass
            s.close()
        except (OSError, ssl.SSLError):
            pass
        finally:
            try:
                c.close()
            except OSError:
                pass

    def __enter__(self):
        self.fil.start()
        return self

    def __exit__(self, *a):
        self.fin.set()
        self.sock.close()
