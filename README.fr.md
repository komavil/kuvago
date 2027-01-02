<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo/kuvago-logo-sombre.svg">
    <img alt="kuvago" src="docs/logo/kuvago-logo-clair.svg" height="64">
  </picture>
</h1>

**by [Komavil](https://komavil.eu)** · [GitHub](https://github.com/komavil) · [YouTube](https://www.youtube.com/@komavil)

**Met à jour les micrologiciels des serveurs**, par petits groupes, avec arrêt au premier échec.
Version 0.0.1-alpha. *[English](README.md)*

| Tableau de bord | Plan de mise à jour |
|---|---|
| ![Tableau de bord](docs/images/dashboard-fr-dark.png) | ![Plan de mise à jour](docs/images/plan-fr-dark.png) |

## Installation

[Dernière version](https://github.com/komavil/kuvago/releases)

| Système | Fichier |
|---|---|
| VMware | `kuvago-<version>.ova` |
| Proxmox VE, Hyper-V, XCP-ng, KVM, serveur | `kuvago-<version>-amd64.iso` |
| Clé USB, sans installation | `kuvago-<version>-usb-amd64.img.xz` |
| Docker | `ghcr.io/komavil/kuvago` |

```sh
git clone https://github.com/komavil/kuvago && cd kuvago/deploiement && cp .env.exemple .env && docker compose up -d
```

## Fonctions

- **Inventaire** des versions
- **Paquets** vérifiés avant installation
- **Compatibilité** avec l'hyperviseur
- **Vagues** : un serveur pilote, puis les autres
- **Maintenance** des hôtes automatique
- **Validation** par un administrateur
- **Retour arrière** proposé
- **Connexion** : comptes locaux, double authentification, Active Directory, Keycloak
- **Sauvegarde** chiffrée, à la main ou planifiée
- **Mises à jour** depuis l'interface
- **Thème** : clair ou sombre
- **Langues** : français, anglais

## Compatible avec

Dell iDRAC 9 et 10, HPE iLO 7, Lenovo XCC2 et XCC3, sous VMware vSphere, Proxmox VE ou cluster Hyper-V.

Essayé en simulation seulement, pas encore sur de vrais serveurs.

## Documentation

[Ports réseau](docs/ports.md) · [Construction](docs/building.md) · [Versions](CHANGELOG.md)

## Licence

[AGPL-3.0-or-later](LICENSE) — Gregory Roche et Claude Code.

> **L'intelligence artificielle est formidable, ne lui faites pas confiance.** Écrit avec l'aide d'une IA : vérifiez vos sauvegardes 😊
