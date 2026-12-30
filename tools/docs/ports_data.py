# SPDX-License-Identifier: AGPL-3.0-or-later
"""Flux réseau de kuvago (source unique de la page Ports : schémas, tableau, docs, écran Infrastructure › Ports).

Relevé (2026-12-28) : Dockerfile (uvicorn 8080), deploiement/docker-compose.yml (KUVAGO_PORT_HTTP=8105 → 8080),
appliance/nftables.conf (appliance : 443 → 8443 seulement, aucun port 80 ; sortie non filtrée), backend/app/pilotes/
(Redfish sur 443 vers les BMC : inventaire, envoi des paquets, tâches, redémarrage ; API vSphere SOAP sur 443 ;
Proxmox VE sur 8006 ; WinRM HTTPS 5986 vers les nœuds Hyper-V), backend/app/_vendor/ksocle (OIDC, AD, alertes SMTP,
sauvegarde SMB / NFS / SFTP, mises à jour GitHub, suivi Debian + OSV, syslog). Les paquets de micrologiciels sont
envoyés depuis le navigateur (443) ; kuvago ne télécharge rien chez les constructeurs. Adresses : exemples RFC 5737
uniquement.
"""

NAV = {'fr': 'Navigateur', 'en': 'Browser'}
CONT = {'fr': 'Conteneur kuvago', 'en': 'kuvago container'}
APP = {'fr': 'kuvago', 'en': 'kuvago'}
CIBLES = {'fr': 'BMC et hyperviseurs', 'en': 'BMCs and hypervisors'}
AD = {'fr': 'Contrôleurs AD', 'en': 'AD domain controllers'}
IDP = {'fr': 'Fournisseur OIDC', 'en': 'OIDC provider'}
SMTP = {'fr': 'Serveur SMTP', 'en': 'SMTP server'}
NAS = {'fr': 'NAS / serveur de sauvegarde', 'en': 'NAS / backup server'}
# Icône en trait 24×24 : trois vagues superposées (mise à jour par vagues).
ICONE_KUVAGO = ('M3 8c2-2 4-2 6 0s4 2 6 0 4-2 6 0 '
                'M3 13c2-2 4-2 6 0s4 2 6 0 4-2 6 0 '
                'M3 18c2-2 4-2 6 0s4 2 6 0 4-2 6 0')


def _note(fr, en):
    return {'fr': fr, 'en': en}


DONNEES = {
    'id': 'kuvago',
    'name': 'kuvago',
    'icon_app': ICONE_KUVAGO,
    'intro': {
        'fr': "kuvago lit l'inventaire des micrologiciels des serveurs et leur envoie les paquets par l'API Redfish de "
              "leur BMC (HTTPS, certificat approuvé), et met l'hôte en maintenance par l'API de son hyperviseur "
              "(vCenter / ESXi, Proxmox VE, WinRM HTTPS pour Hyper-V). Aucun agent. Appliance : 443 seulement ; "
              "conteneur : HTTP sur 8080 derrière un reverse proxy TLS.",
        'en': "kuvago reads the servers' firmware inventory and sends them packages through their BMC Redfish API "
              "(HTTPS, approved certificate), and puts the host into maintenance through its hypervisor API "
              "(vCenter / ESXi, Proxmox VE, WinRM HTTPS for Hyper-V). No agent. Appliance: 443 only; container: HTTP "
              "on 8080 behind a TLS reverse proxy.",
    },
    'flows': [
        {'id': 'acces-ssh', 'src': {'fr': "Poste de l'administrateur", 'en': "Administrator's computer"}, 'dst': {'fr': 'kuvago', 'en': 'kuvago'},
         'port': '22', 'proto': 'TCP', 'required': False,
         'note': {'fr': "appliance : accès système, fermé d'usine, ouvert pour une durée",
                  'en': 'appliance: system access, closed by default, opened for a set time'}},
        # entrants
        {'id': 'ui', 'src': NAV, 'dst': APP, 'port': '443', 'proto': 'TCP', 'required': True,
         'note': _note('interface et API en HTTPS, envoi des paquets de micrologiciels au dépôt',
                       'UI and API over HTTPS, firmware package upload to the repository')},
        {'id': 'ui-http', 'src': {'fr': 'Reverse proxy (conteneur)', 'en': 'Reverse proxy (container)'},
         'dst': CONT, 'port': '8105 → 8080', 'proto': 'TCP', 'required': True,
         'note': _note('conteneur : interface et API en HTTP', 'container: UI and API over HTTP')},
        # sortants vers les BMC et les hyperviseurs
        {'id': 't-bmc', 'src': APP, 'dst': {'fr': 'BMC (iDRAC, iLO, XCC)', 'en': 'BMCs (iDRAC, iLO, XCC)'},
         'port': '443', 'proto': 'TCP', 'required': True,
         'note': _note('Redfish : inventaire, envoi des paquets, tâches, redémarrage',
                       'Redfish: inventory, package upload, tasks, restart')},
        {'id': 't-vsphere', 'src': APP, 'dst': 'vCenter / ESXi', 'port': '443', 'proto': 'TCP', 'required': False,
         'note': _note('API vSphere (SOAP) : entrée et sortie du mode maintenance',
                       'vSphere API (SOAP): enter and exit maintenance mode')},
        {'id': 't-pve', 'src': APP, 'dst': 'Proxmox VE', 'port': '8006', 'proto': 'TCP', 'required': False,
         'note': _note('API Proxmox VE (jeton) : maintenance HA, migration des invités',
                       'Proxmox VE API (token): HA maintenance, guest migration')},
        {'id': 't-winrm', 'src': APP, 'dst': {'fr': 'Nœuds Hyper-V', 'en': 'Hyper-V nodes'}, 'port': '5986',
         'proto': 'TCP', 'required': False,
         'note': _note('WinRM HTTPS : pause avec drainage et reprise du nœud ; jamais HTTP 5985',
                       'WinRM HTTPS: node pause with drain and resume; never HTTP 5985')},
        # communs du socle
        {'id': 'smtp', 'src': APP, 'dst': SMTP, 'port': '587 / 465 / 25', 'proto': 'TCP', 'required': False,
         'note': _note('alertes par e-mail', 'e-mail alerts')},
        {'id': 'oidc-nav', 'src': NAV, 'dst': IDP, 'port': '443', 'proto': 'TCP', 'required': False},
        {'id': 'oidc-srv', 'src': APP, 'dst': IDP, 'port': '443', 'proto': 'TCP', 'required': False},
        {'id': 'ad', 'src': APP, 'dst': AD, 'port': '636 / 389', 'proto': 'TCP', 'required': False,
         'note': _note('connexion par l\'AD : LDAPS, ou LDAP + StartTLS', 'AD sign-in: LDAPS, or LDAP + StartTLS')},
        {'id': 'appbackup-smb', 'src': APP, 'dst': NAS, 'port': '445', 'proto': 'TCP', 'required': False,
         'note': _note('sauvegarde de l\'application vers un partage SMB 2/3', 'application backup to an SMB 2/3 share')},
        {'id': 'appbackup-nfs', 'src': APP, 'dst': NAS, 'port': '111 / 2049 + mountd', 'proto': 'TCP', 'required': False,
         'note': _note('sauvegarde vers un export NFS v3', 'backup to an NFS v3 export')},
        {'id': 'appbackup-sftp', 'src': APP, 'dst': NAS, 'port': '22', 'proto': 'TCP', 'required': False,
         'note': _note('sauvegarde vers un serveur SFTP (clé d\'hôte épinglée)', 'backup to an SFTP server (pinned host key)')},
        {'id': 'github', 'src': APP, 'dst': 'github.com / api.github.com', 'port': '443', 'proto': 'TCP', 'required': False,
         'note': _note('mises à jour de kuvago (images signées de l\'appliance)', 'kuvago updates (signed appliance images)')},
        {'id': 'securite', 'src': APP, 'dst': 'security-tracker.debian.org, api.osv.dev', 'port': '443', 'proto': 'TCP',
         'required': False, 'note': _note('suivi des vulnérabilités', 'vulnerability tracking')},
        {'id': 'ntp', 'src': APP, 'dst': {'fr': 'Serveurs NTP', 'en': 'NTP servers'}, 'port': '123', 'proto': 'UDP',
         'required': False, 'note': _note('appliance', 'appliance')},
        {'id': 'dns', 'src': APP, 'dst': {'fr': 'Serveurs DNS', 'en': 'DNS servers'}, 'port': '53', 'proto': 'UDP',
         'required': True, 'note': _note('résolution des noms des BMC et des hyperviseurs', 'BMC and hypervisor name resolution')},
        {'id': 'syslog', 'src': APP, 'dst': {'fr': 'Serveur syslog', 'en': 'Syslog server'}, 'port': '514', 'proto': 'UDP',
         'required': False, 'note': _note('renvoi des journaux (option)', 'log forwarding (option)')},
    ],
    'notes': [
        {'fr': "Aucun agent sur les serveurs : kuvago parle au BMC (Redfish) et à l'hyperviseur avec des comptes dédiés. "
               "Le BMC reçoit le paquet par l'API (MultipartHttpPushUri) : il n'a besoin d'aucun accès vers kuvago ni "
               "vers Internet.",
         'en': 'No agent on the servers: kuvago talks to the BMC (Redfish) and to the hypervisor with dedicated '
               'accounts. The BMC receives the package through the API (MultipartHttpPushUri): it needs no access to '
               'kuvago nor to the Internet.'},
        {'fr': "Les paquets sont téléchargés chez le constructeur par l'administrateur puis envoyés au dépôt de kuvago "
               "depuis le navigateur : kuvago ne contacte aucun site de constructeur.",
         'en': "Packages are downloaded from the vendor by the administrator, then uploaded to the kuvago repository "
               "from the browser: kuvago contacts no vendor site."},
        {'fr': "Aucune écriture sur un équipement hors de l'exécution d'un plan validé par un administrateur.",
         'en': 'No write to a device outside the execution of a plan approved by an administrator.'},
        {'fr': "Appliance immuable : seul 443/TCP est ouvert (ping et réponse DHCP en plus) ; aucun port 80, SSH fermé d'usine (accès système). "
               "Le service écoute sur 8443, joignable seulement au travers de la redirection du pare-feu.",
         'en': 'Immutable appliance: only 443/TCP is open (plus ping and DHCP replies); no port 80, SSH closed by default (system access). The service '
               'listens on 8443, reachable only through the firewall redirection.'},
    ],
    'deployments': [
        {'id': 'appliance', 'title': {'fr': 'Appliance immuable (.ova ou .iso)', 'en': 'Immutable appliance (.ova or .iso)'},
         'desc': {'fr': 'VM sur VMware, Proxmox, Hyper-V, XCP-ng ou KVM, ou serveur physique : interface en HTTPS sur 443, '
                        'connexions sortantes vers les équipements inventoriés et les services.',
                  'en': 'VM on VMware, Proxmox, Hyper-V, XCP-ng or KVM, or physical server: UI over HTTPS on 443, '
                        'outbound connections to the inventoried devices and services.'},
         'nodes': [
             {'id': 'nav', 'col': 0, 'row': 0, 'rows': 2, 'icon': 'navigateur', 'label': NAV, 'sub': ['192.0.2.50']},
             {'id': 'dns', 'col': 0, 'row': 2, 'rows': 2, 'icon': 'dns', 'label': 'DNS', 'sub': ['192.0.2.53']},
             {'id': 'ntp', 'col': 0, 'row': 4, 'rows': 2, 'icon': 'horloge', 'label': 'NTP', 'sub': ['ntp.example.org']},
             {'id': 'smtp', 'col': 0, 'row': 6, 'rows': 2, 'icon': 'mail', 'label': 'SMTP', 'sub': [{'fr': 'alertes', 'en': 'alerts'}]},
             {'id': 'idp', 'col': 0, 'row': 8, 'rows': 2, 'icon': 'annuaire', 'label': 'OIDC, AD', 'sub': [{'fr': 'connexion', 'en': 'sign-in'}]},
             {'id': 'nas', 'col': 0, 'row': 10, 'rows': 2, 'icon': 'stockage', 'label': 'NAS', 'sub': ['SMB, NFS, SFTP']},
             {'id': 'gh', 'col': 0, 'row': 12, 'rows': 2, 'icon': 'github', 'label': 'GitHub', 'sub': [{'fr': 'mises à jour', 'en': 'updates'}]},
             {'id': 'sec', 'col': 0, 'row': 14, 'rows': 2, 'icon': 'internet', 'label': 'Debian, OSV', 'sub': [{'fr': 'vulnérabilités', 'en': 'vulnerabilities'}]},
             {'id': 'slog', 'col': 0, 'row': 16, 'rows': 2, 'icon': 'journal', 'label': 'Syslog', 'sub': [{'fr': 'option', 'en': 'optional'}]},
             {'id': 'k', 'col': 1, 'row': 0, 'rows': 21, 'icon': 'self', 'label': 'kuvago',
              'sub': [{'fr': 'appliance immuable', 'en': 'immutable appliance'}, '198.51.100.30']},
             {'id': 'bmc', 'col': 2, 'row': 0, 'rows': 5, 'icon': 'bmc', 'label': 'BMC',
              'sub': ['iDRAC, iLO, XCC', 'Redfish']},
             {'id': 'vmw', 'col': 2, 'row': 5, 'rows': 5, 'icon': 'vmware', 'label': 'vCenter / ESXi', 'sub': ['vSphere API']},
             {'id': 'pve', 'col': 2, 'row': 10, 'rows': 5, 'icon': 'proxmox', 'label': 'Proxmox VE', 'sub': [{'fr': 'jeton d\'API', 'en': 'API token'}]},
             {'id': 'hv', 'col': 2, 'row': 15, 'rows': 6, 'icon': 'hyperviseur', 'label': 'Hyper-V', 'sub': ['WinRM HTTPS']},
         ],
         'links': [
             {'from': 'nav', 'to': 'k', 'port': '443', 'proto': 'tcp', 'flow': 'ui'},
             {'from': 'nav', 'to': 'k', 'port': '22', 'proto': 'tcp', 'flow': 'acces-ssh'},
             {'from': 'k', 'to': 'bmc', 'port': '443', 'proto': 'tcp', 'flow': 't-bmc'},
             {'from': 'k', 'to': 'vmw', 'port': '443', 'proto': 'tcp', 'flow': 't-vsphere'},
             {'from': 'k', 'to': 'pve', 'port': '8006', 'proto': 'tcp', 'flow': 't-pve'},
             {'from': 'k', 'to': 'hv', 'port': '5986', 'proto': 'tcp', 'flow': 't-winrm'},
             {'from': 'k', 'to': 'dns', 'port': '53', 'proto': 'udp', 'flow': 'dns'},
             {'from': 'k', 'to': 'ntp', 'port': '123', 'proto': 'udp', 'flow': 'ntp'},
             {'from': 'k', 'to': 'smtp', 'port': '587', 'proto': 'tcp', 'flow': 'smtp'},
             {'from': 'k', 'to': 'idp', 'port': '443', 'proto': 'tcp', 'flow': 'oidc-srv'},
             {'from': 'k', 'to': 'idp', 'port': '636', 'proto': 'tcp', 'flow': 'ad'},
             {'from': 'k', 'to': 'nas', 'port': '445', 'proto': 'tcp', 'flow': 'appbackup-smb'},
             {'from': 'k', 'to': 'gh', 'port': '443', 'proto': 'tcp', 'flow': 'github'},
             {'from': 'k', 'to': 'sec', 'port': '443', 'proto': 'tcp', 'flow': 'securite'},
             {'from': 'k', 'to': 'slog', 'port': '514', 'proto': 'udp', 'flow': 'syslog'},
         ]},
        {'id': 'conteneur', 'title': {'fr': 'Conteneur Docker derrière un reverse proxy TLS', 'en': 'Docker container behind a TLS reverse proxy'},
         'desc': {'fr': 'Interface par le proxy (SSO possible) ; mêmes connexions sortantes que l\'appliance.',
                  'en': 'UI through the proxy (SSO possible); same outbound connections as the appliance.'},
         'nodes': [
             {'id': 'nav', 'col': 0, 'row': 0, 'rows': 6, 'icon': 'navigateur', 'label': NAV},
             {'id': 'proxy', 'col': 1, 'row': 0, 'rows': 4, 'icon': 'reseau', 'label': 'Proxy', 'sub': ['TLS, SSO']},
             {'id': 'idp', 'col': 1, 'row': 4, 'rows': 2, 'icon': 'keycloak', 'label': 'OIDC', 'sub': ['Keycloak…']},
             {'id': 'k', 'col': 2, 'row': 0, 'rows': 14, 'icon': 'self', 'label': 'kuvago',
              'sub': ['8080', {'fr': 'hôte : 8105', 'en': 'host: 8105'}]},
             {'id': 'bmc', 'col': 3, 'row': 0, 'rows': 2, 'icon': 'bmc', 'label': 'BMC', 'sub': ['Redfish 443']},
             {'id': 'api', 'col': 3, 'row': 2, 'rows': 2, 'icon': 'vmware', 'label': 'vCenter / ESXi', 'sub': ['443']},
             {'id': 'pve', 'col': 3, 'row': 4, 'rows': 2, 'icon': 'proxmox', 'label': 'Proxmox VE', 'sub': ['8006']},
             {'id': 'hv', 'col': 3, 'row': 6, 'rows': 2, 'icon': 'hyperviseur', 'label': 'Hyper-V', 'sub': ['WinRM 5986']},
             {'id': 'smtp', 'col': 3, 'row': 8, 'rows': 2, 'icon': 'mail', 'label': 'SMTP', 'sub': [{'fr': 'alertes', 'en': 'alerts'}]},
             {'id': 'nas', 'col': 3, 'row': 10, 'rows': 2, 'icon': 'stockage', 'label': 'NAS', 'sub': ['SMB, NFS, SFTP']},
             {'id': 'gh', 'col': 3, 'row': 12, 'rows': 2, 'icon': 'github', 'label': 'GitHub', 'sub': [{'fr': 'mises à jour', 'en': 'updates'}]},
         ],
         'zones': [{'label': {'fr': 'Hôte Docker', 'en': 'Docker host'}, 'nodes': ['k']}],
         'links': [
             {'from': 'nav', 'to': 'proxy', 'port': '443', 'proto': 'tcp', 'flow': 'ui'},
             {'from': 'nav', 'to': 'idp', 'port': '443', 'proto': 'tcp', 'flow': 'oidc-nav'},
             {'from': 'proxy', 'to': 'k', 'port': '8105', 'proto': 'tcp', 'flow': 'ui-http'},
             {'from': 'k', 'to': 'bmc', 'port': '443', 'proto': 'tcp', 'flow': 't-bmc'},
             {'from': 'k', 'to': 'api', 'port': '443', 'proto': 'tcp', 'flow': 't-vsphere'},
             {'from': 'k', 'to': 'pve', 'port': '8006', 'proto': 'tcp', 'flow': 't-pve'},
             {'from': 'k', 'to': 'hv', 'port': '5986', 'proto': 'tcp', 'flow': 't-winrm'},
             {'from': 'k', 'to': 'smtp', 'port': '587', 'proto': 'tcp', 'flow': 'smtp'},
             {'from': 'k', 'to': 'nas', 'port': '2049', 'proto': 'tcp', 'flow': 'appbackup-nfs'},
             {'from': 'k', 'to': 'nas', 'port': '22', 'proto': 'tcp', 'flow': 'appbackup-sftp'},
             {'from': 'k', 'to': 'gh', 'port': '443', 'proto': 'tcp', 'flow': 'github'},
         ]},
    ],
}
