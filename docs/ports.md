# kuvago — Ports et flux réseau

kuvago lit l'inventaire des micrologiciels des serveurs et leur envoie les paquets par l'API Redfish de leur BMC (HTTPS, certificat approuvé), et met l'hôte en maintenance par l'API de son hyperviseur (vCenter / ESXi, Proxmox VE, WinRM HTTPS pour Hyper-V). Aucun agent. Appliance : 443 seulement ; conteneur : HTTP sur 8080 derrière un reverse proxy TLS.

### Appliance immuable (.ova ou .iso)

VM sur VMware, Proxmox, Hyper-V, XCP-ng ou KVM, ou serveur physique : interface en HTTPS sur 443, connexions sortantes vers les équipements inventoriés et les services.

![Appliance immuable (.ova ou .iso)](images/ports-appliance-fr.svg)

### Conteneur Docker derrière un reverse proxy TLS

Interface par le proxy (SSO possible) ; mêmes connexions sortantes que l'appliance.

![Conteneur Docker derrière un reverse proxy TLS](images/ports-conteneur-fr.svg)

_TCP ━━ · UDP ╍╍ · Autre (série, Bluetooth, local…) ┈┈ — la flèche part de qui ouvre la connexion ; pastille en tirets : optionnel._

## Flux

| Source → Destination | Port | Protocole |
|---|---|---|
| Poste de l'administrateur → kuvago _(optionnel)_ — appliance : accès système, fermé d'usine, ouvert pour une durée | 22 | TCP |
| Navigateur → kuvago — interface et API en HTTPS, envoi des paquets de micrologiciels au dépôt | 443 | TCP |
| Reverse proxy (conteneur) → Conteneur kuvago — conteneur : interface et API en HTTP | 8105 → 8080 | TCP |
| kuvago → BMC (iDRAC, iLO, XCC) — Redfish : inventaire, envoi des paquets, tâches, redémarrage | 443 | TCP |
| kuvago → vCenter / ESXi _(optionnel)_ — API vSphere (SOAP) : entrée et sortie du mode maintenance | 443 | TCP |
| kuvago → Proxmox VE _(optionnel)_ — API Proxmox VE (jeton) : maintenance HA, migration des invités | 8006 | TCP |
| kuvago → Nœuds Hyper-V _(optionnel)_ — WinRM HTTPS : pause avec drainage et reprise du nœud ; jamais HTTP 5985 | 5986 | TCP |
| kuvago → Serveur SMTP _(optionnel)_ — alertes par e-mail | 587 / 465 / 25 | TCP |
| Navigateur → Fournisseur OIDC _(optionnel)_ | 443 | TCP |
| kuvago → Fournisseur OIDC _(optionnel)_ | 443 | TCP |
| kuvago → Contrôleurs AD _(optionnel)_ — connexion par l'AD : LDAPS, ou LDAP + StartTLS | 636 / 389 | TCP |
| kuvago → NAS / serveur de sauvegarde _(optionnel)_ — sauvegarde de l'application vers un partage SMB 2/3 | 445 | TCP |
| kuvago → NAS / serveur de sauvegarde _(optionnel)_ — sauvegarde vers un export NFS v3 | 111 / 2049 + mountd | TCP |
| kuvago → NAS / serveur de sauvegarde _(optionnel)_ — sauvegarde vers un serveur SFTP (clé d'hôte épinglée) | 22 | TCP |
| kuvago → github.com / api.github.com _(optionnel)_ — mises à jour de kuvago (images signées de l'appliance) | 443 | TCP |
| kuvago → security-tracker.debian.org, api.osv.dev _(optionnel)_ — suivi des vulnérabilités | 443 | TCP |
| kuvago → Serveurs NTP _(optionnel)_ — appliance | 123 | UDP |
| kuvago → Serveurs DNS — résolution des noms des BMC et des hyperviseurs | 53 | UDP |
| kuvago → Serveur syslog _(optionnel)_ — renvoi des journaux (option) | 514 | UDP |

**À savoir**

- Aucun agent sur les serveurs : kuvago parle au BMC (Redfish) et à l'hyperviseur avec des comptes dédiés. Le BMC reçoit le paquet par l'API (MultipartHttpPushUri) : il n'a besoin d'aucun accès vers kuvago ni vers Internet.
- Les paquets sont téléchargés chez le constructeur par l'administrateur puis envoyés au dépôt de kuvago depuis le navigateur : kuvago ne contacte aucun site de constructeur.
- Aucune écriture sur un équipement hors de l'exécution d'un plan validé par un administrateur.
- Appliance immuable : seul 443/TCP est ouvert (ping et réponse DHCP en plus) ; aucun port 80, SSH fermé d'usine (accès système). Le service écoute sur 8443, joignable seulement au travers de la redirection du pare-feu.

_Logos : Simple Icons (CC0). Les noms et logos cités sont des marques de leurs propriétaires respectifs, utilisés pour désigner les produits._

_Généré par tools/docs/schema-ports.py à partir de tools/docs/ports_data.py._
