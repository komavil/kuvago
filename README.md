<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo/kuvago-logo-sombre.svg">
    <img alt="kuvago" src="docs/logo/kuvago-logo-clair.svg" height="64">
  </picture>
</h1>

**by [Komavil](https://komavil.eu)** · [GitHub](https://github.com/komavil) · [YouTube](https://www.youtube.com/@komavil)

**Updates server firmware**, in small groups, and stops at the first failure.
Version 0.0.1-alpha. *[Français](README.fr.md)*

| Dashboard | Update plan |
|---|---|
| ![Dashboard](docs/images/dashboard-en-dark.png) | ![Update plan](docs/images/plan-en-dark.png) |

## Install

[Latest release](https://github.com/komavil/kuvago/releases)

| System | File |
|---|---|
| VMware | `kuvago-<version>.ova` |
| Proxmox VE, Hyper-V, XCP-ng, KVM, server | `kuvago-<version>-amd64.iso` |
| USB drive, no installation | `kuvago-<version>-usb-amd64.img.xz` |
| Docker | `ghcr.io/komavil/kuvago` |

```sh
git clone https://github.com/komavil/kuvago && cd kuvago/deploiement && cp .env.exemple .env && docker compose up -d
```

## Features

- **Inventory** of versions
- **Packages** checked before installation
- **Compatibility** with the hypervisor
- **Waves**: one pilot server, then the others
- **Host maintenance**, automatic
- **Approval** by an administrator
- **Rollback** offered
- **Sign-in**: local accounts, two-factor codes, Active Directory, Keycloak
- **Backup**, encrypted, by hand or scheduled
- **Updates** from the interface
- **Theme**: light or dark
- **Languages**: English, French

## Works with

Dell iDRAC 9 and 10, HPE iLO 7, Lenovo XCC2 and XCC3, running VMware vSphere, Proxmox VE or a Hyper-V cluster.

Tried in simulation only, not yet on real servers.

## Documentation

[Network ports](docs/ports.en.md) · [Build](docs/building.md) · [Changelog](CHANGELOG.md)

## License

[AGPL-3.0-or-later](LICENSE) — Gregory Roche and Claude Code.

> **Artificial intelligence is amazing — don't trust it.** Written with the help of an AI: check your backups 😊
