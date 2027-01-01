#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Réglages de l'image de l'appli kuvago, exécutés dans la racine de construction (chroot, socle dessous) par
# build-appli.sh. Usage : configurer-systeme.sh <version>
# Tout ce qui est écrit ici part dans l'image de l'appli : seulement des fichiers à elle. Les fichiers du socle qu'elle
# remplace sont ceux de socle/repris ; nom, fuseau, réseau et /etc/hosts viennent de la configuration signée, appliquée
# à chaque démarrage (kuvago-socle-config). Comptes : sysusers.d/kuvago.conf (service kuvago, uid/gid 973, sans shell ni
# mot de passe).
set -e
V="$1"
chown -R root:root /usr/lib/kuvago /usr/lib/kuvago-socle /etc/nftables.conf
chmod -R u=rwX,go=rX /usr/lib/kuvago /usr/lib/kuvago-socle
chmod 644 /etc/nftables.conf
systemd-sysusers /usr/lib/sysusers.d/kuvago.conf
# état de l'appli (persistant : disque de données, SOCLE_PERSISTE) ; droits remis à chaque démarrage par kuvago-premier
mkdir -p /etc/kuvago /var/lib/kuvago /var/lib/kuvago-coupure
chmod 700 /etc/kuvago /var/lib/kuvago-coupure
chmod 755 /var/lib/kuvago
# unités communes (service, moteur root, configuration, coupure sur faille) fabriquées par ksocle : la commande rend celles à activer
UNITES="$(kuvago-ctl unites /etc/systemd/system)"
systemctl enable $UNITES nftables.service
chown root:root /etc/systemd/system/kuvago*
chmod 644 /etc/systemd/system/kuvago*.service /etc/systemd/system/kuvago*.path /etc/systemd/system/kuvago*.timer
# bannière : /etc/issue minimal, le détail (adresse, empreinte, compte, code de premier accès, secours) est écrit par
# kuvago-premier dans /etc/issue.d/kuvago.issue
# sans numéro de version : /etc n'est pas remplacé par la voie « services », un fichier changé ici l'écarterait à chaque version
printf '\nkuvago \\l\n' > /etc/issue
mkdir -p /etc/issue.d
printf '\nInterface : https://\\4/\n\n' > /etc/issue.d/kuvago.issue
echo "$V" > /usr/lib/kuvago/VERSION
