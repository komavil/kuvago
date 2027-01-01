# SPDX-License-Identifier: AGPL-3.0-or-later
"""Appliance immuable kuvago : ce qui lui est propre. Le moteur root (configuration signée, premier démarrage, socket de la page
« Système immuable », mises en service, console) est commun : ksocle.appliance, jamais recopié ici.

Un seul port public, 443 (interface et API). Une action propre, `plan_viser` : le visa des validations de plans, dont la clé
reste sur le disque système. La clé maîtresse du coffre (identifiants des équipements) est créée par le service dans son dossier
de données (secrets/, 0600) et suit la sauvegarde .kbak."""
import hashlib
import hmac
import secrets

from ksocle.appliance import Travail, declarer


def op(action: str, a: dict, confirmer):
    """`plan_viser` : visa d'une validation de plan (HMAC-SHA256), ou contrôle d'un visa. La clé reste sur la partition de
    configuration du disque système : un plan « validé » ou « planifié » écrit dans la base machine éteinte n'a pas de visa
    et ne part jamais seul. Disque système neuf : clé neuve, les validations en attente sont à refaire."""
    from ksocle.appliance import moteur as m
    texte, visa = a.get('texte'), a.get('visa')
    if not isinstance(texte, str) or not 0 < len(texte) <= 2000 or not (visa is None or isinstance(visa, str)):
        raise ValueError('visa : texte invalide')
    s = m.socle()
    if not s.sceaux_possibles():
        raise RuntimeError('partition de configuration absente : validation non signée')
    cle = s.sceau_lire('plans')
    if cle is None:
        if visa is not None:
            return {'ok': False}
        cle = secrets.token_hex(32).encode()
        s.sceller('plans', cle)
    attendu = hmac.new(cle, texte.encode(), hashlib.sha256).hexdigest()
    return {'visa': attendu} if visa is None else {'ok': hmac.compare_digest(attendu.encode(), visa.encode())}


declarer(
    nom='kuvago', uid=973, depot='komavil/kuvago', actions=('plan_viser',), op=op,
    # un plan envoie des micrologiciels à des serveurs : jamais tenu pour bloqué (None), l'abandonner au milieu est à la personne
    # de le décider ; il retarde le nettoyage planifié de 6 h au plus (36 essais de 10 min, la limite du socle), puis passe en
    # pause au redémarrage et un administrateur le reprend (le BMC finit seul une écriture commencée)
    travaux={'plan': Travail('mise à jour de micrologiciels en cours', 'firmware update in progress', None),
             'sauvegarde': Travail('sauvegarde en cours', 'backup in progress', 6 * 3600)}, reports_max=36,
    # ni redémarrage ni extinction demandés au milieu, même forcés ; sans durée déclarée : 4 h sans étape franchie (ksocle), plus que la plus
    # longue (2 h, executeur.DELAIS) ; la pause entre deux vagues peut durer davantage, rien n'est alors en cours sur un serveur
    intouchables=('plan',))
