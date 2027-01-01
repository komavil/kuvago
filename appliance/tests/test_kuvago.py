# SPDX-License-Identifier: AGPL-3.0-or-later
"""Appliance kuvago, partie propre (appliance/kuvago_socle/__init__.py) : un seul port public, 443 ; une action propre, le visa des validations de plan. Le moteur commun est essayé par appliance/tests/commun.

Lancer : python3 -m pytest appliance/tests -q (depuis la racine du dépôt)."""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent / 'commun'))
from test_appliance import APPLIANCE, D, app_conf, env, unite  # noqa: E402,F401  (fixture env)


def test_declaration():
    assert (D.nom, D.uid, D.var_donnees, app_conf()['SOCLE_LABEL']) == ('kuvago', 973, 'KUVAGO_DONNEES', 'KUVAGO')


def test_cle_de_publication_figee(tmp_path):
    r = subprocess.run(['gpg', '--homedir', str(tmp_path), '--batch', '--show-keys', '--with-colons',
                        str(APPLIANCE / 'socle/kuvago-publication.gpg')], capture_output=True, text=True)
    assert '3DB488DB1F28C74073A7F17D87312709965A2E34' in r.stdout


def test_port_443_seul():
    assert D.redirections == {('tcp', 443): 8443}
    t = (APPLIANCE / 'nftables.conf').read_text()
    assert 'udp dport' not in t.replace('udp sport 67 udp dport 68', '')
    assert 'ct status dnat tcp dport 8443 accept' in t
    assert 'dport 80' not in t and '8081' not in t
    # sortie non filtrée : Redfish 443 vers les BMC, 8006 Proxmox VE, 5986 WinRM documentés, aucune chaîne de sortie
    assert 'Redfish 443' in t and '8006' in t and '5986' in t and 'hook output' not in t


def test_image_avec_gpgv_et_paramiko_sans_collecteurs():
    """gpgv / gpg : signatures des paquets de micrologiciels ; paramiko : sauvegarde SFTP du socle ; pas de scripts
    de collecte (repris de kartovia, sans objet ici)."""
    b = (APPLIANCE / 'build-appli.sh').read_text()
    assert 'scanner' not in b and 'segno' not in b and 'dnspython' not in b
    assert 'python3-paramiko' in b and 'python3-yaml' not in b and 'KUVAGO_DONNEES=$d' in b and 'backend/app/main.py' in b
    # gpgv et gpg viennent du socle
    assert not re.search(r'^PAQUETS=.*\bgpgv?\b', b, re.M) and 'collecteurs' not in b


def test_visa_des_validations(env, tmp_path):  # noqa: F811
    """Clé du visa sur le disque système : créée à la première validation, jamais rendue ; disque système neuf : visas
    d'avant refusés ; partition absente : rien n'est signé."""
    m, s, t = env
    v = m.op('plan_viser', texte='[1, "abc"]')['visa']
    cle = t / 'run' / 'conf' / 'sceaux' / 'plans'
    assert cle.is_file() and cle.read_text() != v and len(v) == 64
    assert m.op('plan_viser', texte='[1, "abc"]', visa=v) == {'ok': True}
    for texte, visa in (('[2, "abc"]', v), ('[1, "abc"]', '0' * 64), ('[1, "abc"]', 'é')):
        assert m.op('plan_viser', texte=texte, visa=visa) == {'ok': False}
    for mauvais in ({'texte': ''}, {'texte': 'x' * 2001}, {'texte': 1}, {'texte': 'a', 'visa': 1}):
        with pytest.raises(ValueError):
            m.op('plan_viser', **mauvais)
    cle.unlink()
    assert m.op('plan_viser', texte='[1, "abc"]', visa=v) == {'ok': False} and not cle.exists()
    s.sceaux_possibles = lambda: False
    with pytest.raises(RuntimeError):
        m.op('plan_viser', texte='a')


def test_service_peut_lancer_gpg_et_gpgv():
    """NoExecPaths=/ : gpg et gpgv (signatures des paquets, backend/app/signature.py) explicitement exécutables ; dpkg-query :
    paquets du système pour la page Sécurité ; rien d'autre de /usr/bin."""
    s = unite('kuvago.service')['Service']
    chemins = s['ExecPaths'].split()
    assert {c for c in chemins if c.startswith('/usr/bin')} == {'/usr/bin/python3', '/usr/bin/python3.13', '/usr/bin/gpg', '/usr/bin/gpgv',
                                                                '/usr/bin/dpkg-query'}
    assert '/' not in chemins and s['NoExecPaths'].split()[0] == '/'


def test_plan_jamais_tenu_pour_bloque():
    assert D.travaux['plan'].duree is None and D.reports_max == 36 and D.actions == ('plan_viser',) and D.intouchables == ('plan',)
    from ksocle.appliance import voie
    assert voie.INTOUCHABLE_MAX == 4 * 3600                 # tests/test_executeur.py : plus que la plus longue étape
