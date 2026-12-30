# SPDX-License-Identifier: AGPL-3.0-or-later
"""Relevé de l'identité présentée par une cible, AVANT toute connexion à identifiants (repris de kartovia, partie
TLS) : certificat TLS du port d'API (empreinte SHA-256, sujet, émetteur, validité, noms). L'administrateur la compare
à celle de l'équipement puis l'approuve ; elle est ensuite contrôlée à chaque connexion (transport.py) et de nouveau
après le redémarrage d'un BMC pendant un plan (executeur.py). Aucun identifiant n'est envoyé pendant le relevé."""
from __future__ import annotations

import socket
import ssl

from cryptography import x509
from cryptography.x509.oid import NameOID

from .connecteurs import ErreurConnecteur
from .transport import empreinte_der


def _cn(nom: x509.Name) -> str:
    v = nom.get_attributes_for_oid(NameOID.COMMON_NAME)
    return str(v[0].value) if v else nom.rfc4514_string()


def relever_tls(hote: str, port: int, delai: float = 10.0) -> dict:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE                     # relevé seulement : rien n'est envoyé après la poignée de main
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    h = hote.strip("[]")
    try:
        with socket.create_connection((h, port), timeout=delai) as s, \
                ctx.wrap_socket(s, server_hostname=None if _est_ip(h) else h) as t:
            der = t.getpeercert(binary_form=True)
            version = t.version()
    except (OSError, ssl.SSLError) as e:
        raise ErreurConnecteur("connecteur.tls.injoignable", f"poignée de main TLS impossible ({type(e).__name__})") \
            from None
    if not der:
        raise ErreurConnecteur("connecteur.tls.injoignable", "aucun certificat présenté")
    c = x509.load_der_x509_certificate(der)
    try:
        noms = [str(n) for n in c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
                .get_values_for_type(x509.DNSName)][:20]
    except x509.ExtensionNotFound:
        noms = []
    return {"transport": "tls", "empreinte": empreinte_der(der), "sujet": _cn(c.subject), "emetteur": _cn(c.issuer),
            "debut": c.not_valid_before_utc.isoformat(), "fin": c.not_valid_after_utc.isoformat(), "noms": noms,
            "auto_signe": c.issuer == c.subject, "version_tls": version}


def _est_ip(h: str) -> bool:
    import ipaddress
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return False
