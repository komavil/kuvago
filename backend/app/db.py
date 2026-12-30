# SPDX-License-Identifier: AGPL-3.0-or-later
"""Base SQLite de kuvago (<données>/kuvago.sqlite, mode WAL) : cibles (BMC Redfish, hyperviseurs), serveurs et leurs
composants (inventaire des micrologiciels), dépôt des paquets de micrologiciels, clés de signature des constructeurs,
matrices de compatibilité, plans de mise à jour par vagues et leur journal.

Les tables du socle d'administration (comptes, jetons, audit, réglages) sont dans <données>/socle.sqlite (ksocle).
Toutes les requêtes sont paramétrées ; les seuls fragments assemblés sont des noms de colonnes fixés par le code.

Classe `Base`, fonctions `maintenant`, `j`, `dj` : copie de kartovia (même auteur, même licence)."""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path

SCHEMA_VERSION = 2

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (cle TEXT PRIMARY KEY, valeur TEXT);
CREATE TABLE IF NOT EXISTS cibles (
  id INTEGER PRIMARY KEY,
  nom TEXT NOT NULL UNIQUE,
  type TEXT NOT NULL,                 -- redfish | vsphere | proxmox | winrm_hyperv
  role TEXT NOT NULL,                 -- bmc | hyperviseur
  hote TEXT NOT NULL,
  port INTEGER,
  verification TEXT NOT NULL DEFAULT 'epingle',  -- TLS : epingle | autorite
  empreinte TEXT,                     -- TLS : certificat approuvé (mode epingle)
  autorites_pem TEXT,
  secret BLOB,                        -- identifiants chiffrés (coffre)
  options TEXT NOT NULL DEFAULT '{}',
  actif INTEGER NOT NULL DEFAULT 1,
  cree REAL NOT NULL,
  modifie REAL NOT NULL,
  derniere_lecture REAL,
  etat TEXT NOT NULL DEFAULT 'jamais', -- jamais | ok | erreur
  erreur_cle TEXT,
  erreur TEXT
);
CREATE TABLE IF NOT EXISTS serveurs (
  id INTEGER PRIMARY KEY,
  nom TEXT NOT NULL UNIQUE,           -- nom retapé par l'administrateur à la validation d'un plan
  bmc_id INTEGER NOT NULL REFERENCES cibles(id) ON DELETE RESTRICT,
  systeme TEXT NOT NULL DEFAULT '',   -- ressource Redfish du système (/redfish/v1/Systems/…), relevée
  hyperviseur_id INTEGER REFERENCES cibles(id) ON DELETE SET NULL,
  noeud TEXT NOT NULL DEFAULT '',     -- nom de l'hôte dans l'hyperviseur (ESXi dans vCenter, nœud Proxmox, nœud du
                                      -- cluster de basculement) ; vide = hôte sans hyperviseur déclaré
  groupe TEXT NOT NULL DEFAULT '',    -- cluster : jamais plus de N serveurs du même groupe dans une vague
  constructeur TEXT NOT NULL DEFAULT '',   -- dell | hpe | lenovo | autre (relevé)
  modele TEXT NOT NULL DEFAULT '',
  serie TEXT NOT NULL DEFAULT '',
  bmc_modele TEXT NOT NULL DEFAULT '',
  hyperviseur_version TEXT NOT NULL DEFAULT '',   -- produit et version relevés (ex. « ESXi 8.0.3 »)
  hyperviseur_produit TEXT NOT NULL DEFAULT '',   -- esxi | proxmox | hyperv
  hyperviseur_etat TEXT NOT NULL DEFAULT '{}',    -- relevé au dernier inventaire : {autonome (hôte hors cluster, sans
                                      -- mode maintenance), invites (VM et conteneurs en marche)} ; schéma 2
  maj TEXT NOT NULL DEFAULT '{}',     -- service de mise à jour relevé : {multipart, push, simple_update, protocoles,
                                      -- apply_time, taille_max}
  notes TEXT NOT NULL DEFAULT '',
  actif INTEGER NOT NULL DEFAULT 1,
  cree REAL NOT NULL,
  dernier_inventaire REAL,
  etat TEXT NOT NULL DEFAULT 'jamais',
  erreur_cle TEXT,
  erreur TEXT
);
CREATE TABLE IF NOT EXISTS composants (
  id INTEGER PRIMARY KEY,
  serveur_id INTEGER NOT NULL REFERENCES serveurs(id) ON DELETE CASCADE,
  ref TEXT NOT NULL,                  -- @odata.id de l'élément de FirmwareInventory
  nom TEXT NOT NULL,
  famille TEXT NOT NULL,              -- bmc | bios | nic | stockage | disque | cpld | alimentation | autre
  version TEXT NOT NULL DEFAULT '',
  software_id TEXT NOT NULL DEFAULT '',
  modifiable INTEGER NOT NULL DEFAULT 0,   -- Updateable
  precedente TEXT,                    -- version précédente gardée par le BMC (Dell « Previous-… »), si exposée
  precedente_ref TEXT,
  vu REAL NOT NULL,
  UNIQUE (serveur_id, ref)
);
CREATE TABLE IF NOT EXISTS cles (
  id INTEGER PRIMARY KEY,
  constructeur TEXT NOT NULL,
  nom TEXT NOT NULL,
  empreinte TEXT NOT NULL UNIQUE,     -- empreinte OpenPGP (40 ou 64 caractères hexadécimaux, majuscules)
  armure TEXT NOT NULL,               -- clé publique, armure ASCII
  ajoutee_par TEXT NOT NULL,
  cree REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS paquets (
  id INTEGER PRIMARY KEY,
  fichier TEXT NOT NULL,              -- nom d'origine (affiché ; jamais utilisé comme chemin)
  taille INTEGER NOT NULL,
  sha256 TEXT NOT NULL UNIQUE,        -- empreinte calculée ; le fichier est rangé sous ce nom
  sha256_attendu TEXT NOT NULL,       -- empreinte publiée par le constructeur, saisie : doit être égale
  constructeur TEXT NOT NULL,
  famille TEXT NOT NULL,
  version TEXT NOT NULL,
  modeles TEXT NOT NULL DEFAULT '[]', -- modèles de serveur visés (vide = tous ceux du constructeur)
  software_ids TEXT NOT NULL DEFAULT '[]',  -- SoftwareId des composants visés (vide = par famille)
  signature TEXT NOT NULL,            -- verifiee | embarquee
  signature_cle TEXT,                 -- empreinte de la clé qui a signé (signature détachée vérifiée)
  signature_detail TEXT NOT NULL DEFAULT '',
  notes TEXT NOT NULL DEFAULT '',
  depose_par TEXT NOT NULL,
  cree REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS matrices (
  id INTEGER PRIMARY KEY,
  nom TEXT NOT NULL UNIQUE,
  source TEXT NOT NULL,               -- d'où vient la matrice (page constructeur, guide de compatibilité…)
  version TEXT NOT NULL DEFAULT '',
  sha256 TEXT NOT NULL,
  entrees TEXT NOT NULL,              -- liste JSON contrôlée (compat.lire_matrice)
  importee_par TEXT NOT NULL,
  cree REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS plans (
  id INTEGER PRIMARY KEY,
  nom TEXT NOT NULL,
  nature TEXT NOT NULL DEFAULT 'mise_a_jour',   -- mise_a_jour | retour (retour arrière d'un plan arrêté)
  origine_id INTEGER REFERENCES plans(id) ON DELETE SET NULL,
  etat TEXT NOT NULL,                 -- brouillon | propose | valide | planifie | en_cours | pause | fini | arrete |
                                      -- annule | refuse
  definition TEXT NOT NULL,           -- serveurs, paquets, vagues, réglages du plan
  apercu TEXT,                        -- aperçu complet (contrôles compris) : la validation porte sur lui
  sceau TEXT,                         -- SHA-256 de l'aperçu canonique
  demandeur TEXT NOT NULL,
  valideur TEXT,
  valide_le REAL,
  visa TEXT,                          -- appliance : validation signée par le moteur root (plans._viser)
  lance_par TEXT,
  debut REAL,
  fin REAL,
  vague_courante INTEGER NOT NULL DEFAULT 0,
  arret_demande INTEGER NOT NULL DEFAULT 0,
  attente TEXT,                       -- raison d'une pause (confirmation entre vagues, identité à réapprouver…)
  erreur_cle TEXT,
  erreur TEXT,
  cree REAL NOT NULL,
  modifie REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS plan_serveurs (
  plan_id INTEGER NOT NULL REFERENCES plans(id) ON DELETE CASCADE,
  serveur_id INTEGER NOT NULL REFERENCES serveurs(id) ON DELETE RESTRICT,
  vague INTEGER NOT NULL,
  ordre INTEGER NOT NULL,
  etat TEXT NOT NULL DEFAULT 'attente',     -- attente | en_cours | fait | echec | saute
  etape TEXT,
  etapes TEXT NOT NULL DEFAULT '{}',
  versions_avant TEXT NOT NULL DEFAULT '{}',
  versions_apres TEXT NOT NULL DEFAULT '{}',
  retour TEXT,                        -- proposition de retour arrière (après un échec)
  debut REAL,
  fin REAL,
  erreur_cle TEXT,
  erreur TEXT,
  PRIMARY KEY (plan_id, serveur_id)
);
CREATE TABLE IF NOT EXISTS journal (
  id INTEGER PRIMARY KEY,
  plan_id INTEGER NOT NULL REFERENCES plans(id) ON DELETE CASCADE,
  t REAL NOT NULL,
  serveur TEXT NOT NULL DEFAULT '',
  niveau TEXT NOT NULL DEFAULT 'info',      -- info | avert | erreur
  etape TEXT NOT NULL DEFAULT '',
  message TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS journal_plan ON journal(plan_id, id);
"""

_verrou = threading.RLock()


def chemin(donnees: Path) -> Path:
    return donnees / "kuvago.sqlite"


class Base:
    def __init__(self, fichier: Path):
        self.fichier = Path(fichier)
        self.fichier.parent.mkdir(parents=True, exist_ok=True)
        with self.connexion() as c:
            c.executescript(SCHEMA)
            # schéma 1 (0.0.1) → 2 : colonne ajoutée à une base existante
            if "hyperviseur_etat" not in {r["name"] for r in c.execute("PRAGMA table_info(serveurs)")}:
                c.execute("ALTER TABLE serveurs ADD COLUMN hyperviseur_etat TEXT NOT NULL DEFAULT '{}'")
            if "visa" not in {r["name"] for r in c.execute("PRAGMA table_info(plans)")}:
                c.execute("ALTER TABLE plans ADD COLUMN visa TEXT")
            c.execute("INSERT INTO meta (cle, valeur) VALUES ('schema', ?) ON CONFLICT(cle) DO UPDATE SET "
                      "valeur=excluded.valeur", (str(SCHEMA_VERSION),))
        try:
            os.chmod(self.fichier, 0o600)
        except OSError:
            pass

    @contextmanager
    def connexion(self):
        c = sqlite3.connect(self.fichier, timeout=30, isolation_level=None)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA foreign_keys=ON")
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("PRAGMA busy_timeout=30000")
        try:
            yield c
        finally:
            c.close()

    @contextmanager
    def transaction(self):
        with _verrou, self.connexion() as c:
            c.execute("BEGIN IMMEDIATE")
            try:
                yield c
                c.execute("COMMIT")
            except BaseException:
                c.execute("ROLLBACK")
                raise

    def lire(self, sql: str, p=()) -> list[dict]:
        with self.connexion() as c:
            return [dict(r) for r in c.execute(sql, p).fetchall()]

    def un(self, sql: str, p=()) -> dict | None:
        r = self.lire(sql, p)
        return r[0] if r else None

    def ecrire(self, sql: str, p=()) -> int:
        with self.transaction() as c:
            cur = c.execute(sql, p)
            return cur.lastrowid if sql.lstrip().upper().startswith("INSERT") else cur.rowcount


def maintenant() -> float:
    return time.time()


def j(v) -> str:
    return json.dumps(v, ensure_ascii=False, separators=(",", ":"), sort_keys=True)


def dj(v, defaut=None):
    if v is None or v == "":
        return defaut
    try:
        return json.loads(v)
    except ValueError:
        return defaut
