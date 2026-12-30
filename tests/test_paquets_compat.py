# SPDX-License-Identifier: AGPL-3.0-or-later
"""Dépôt des paquets (empreinte publiée exigée, signature OpenPGP détachée vérifiée par gpgv contre les clés
approuvées, fichier recontrôlé avant chaque envoi) et matrices de compatibilité (import contrôlé, verdicts)."""
import hashlib
import json
import os

import pytest
from app import compat, signature
from app.paquets import ErreurPaquet

from aides import CleTest, Monde


@pytest.fixture
def monde(tmp_path):
    return Monde(tmp_path, accepter_signature_embarquee=False)


@pytest.fixture(scope="module")
def cle(tmp_path_factory):
    return CleTest(tmp_path_factory.mktemp("gpg"))


def _recu(monde, contenu: bytes):
    f = monde.depot.fichier_temporaire()
    f.write_bytes(contenu)
    return f, hashlib.sha256(contenu).hexdigest(), len(contenu)


META = {"constructeur": "dell", "famille": "bios", "version": "1.12.0", "fichier": "BIOS_1.12.0.EXE"}


# ---------------------------------------------------------------- empreinte publiée
def test_empreinte_differente_refusee_et_fichier_efface(monde):
    f, sha, n = _recu(monde, b"contenu")
    with pytest.raises(ErreurPaquet) as e:
        monde.depot.ajouter(f, sha, n, META | {"sha256_attendu": "0" * 64}, None, "admin")
    assert e.value.cle == "paquet.empreinte_differente" and not f.exists()
    assert monde.base.lire("SELECT * FROM paquets") == []


def test_empreinte_publiee_obligatoire(monde):
    f, sha, n = _recu(monde, b"contenu")
    with pytest.raises(ErreurPaquet) as e:
        monde.depot.ajouter(f, sha, n, META, None, "admin")
    assert e.value.cle == "paquet.sha_attendu"


def test_sans_signature_refuse_par_defaut(monde):
    f, sha, n = _recu(monde, b"contenu")
    with pytest.raises(ErreurPaquet) as e:
        monde.depot.ajouter(f, sha, n, META | {"sha256_attendu": sha}, None, "admin")
    assert e.value.cle == "paquet.signature_requise"


def test_signature_embarquee_admise_seulement_par_reglage(monde):
    monde.r["accepter_signature_embarquee"] = True
    p = monde.paquet()
    assert p["signature"] == "embarquee"
    monde.r["accepter_signature_embarquee"] = False
    with pytest.raises(ErreurPaquet) as e:
        monde.depot.controler(p["id"])                       # réglage coupé depuis : envoi refusé
    assert e.value.cle == "paquet.signature_requise"


# ---------------------------------------------------------------- signature OpenPGP
def _ajouter_cle(monde, cle):
    info = signature.lire_cle(cle.armure)
    assert info["empreinte"] == cle.empreinte.upper()
    monde.base.ecrire("INSERT INTO cles (constructeur, nom, empreinte, armure, ajoutee_par, cree) VALUES "
                      "('dell','test',?,?,'admin',0)", (info["empreinte"], cle.armure))


def test_signature_detachee_verifiee(monde, cle, tmp_path):
    _ajouter_cle(monde, cle)
    src = tmp_path / "BIOS.EXE"
    src.write_bytes(b"micrologiciel signe")
    sig = cle.signer(src)
    f, sha, n = _recu(monde, src.read_bytes())
    p = monde.depot.ajouter(f, sha, n, META | {"sha256_attendu": sha}, sig, "admin")
    assert p["signature"] == "verifiee" and p["signature_cle"] == cle.empreinte.upper()
    assert oct(os.stat(monde.depot.chemin(sha)).st_mode & 0o777) == "0o400"


def test_signature_en_armure_verifiee(monde, cle, tmp_path):
    _ajouter_cle(monde, cle)
    src = tmp_path / "BIOS2.EXE"
    src.write_bytes(b"autre micrologiciel")
    sig = cle.signer(src, armure=True)
    f, sha, n = _recu(monde, src.read_bytes())
    assert monde.depot.ajouter(f, sha, n, META | {"sha256_attendu": sha}, sig, "admin")["signature"] == "verifiee"


def test_fichier_modifie_apres_signature_refuse(monde, cle, tmp_path):
    _ajouter_cle(monde, cle)
    src = tmp_path / "BIOS.EXE"
    src.write_bytes(b"original")
    sig = cle.signer(src)
    f, sha, n = _recu(monde, b"modifie!")
    with pytest.raises(ErreurPaquet) as e:
        monde.depot.ajouter(f, sha, n, META | {"sha256_attendu": sha}, sig, "admin")
    assert e.value.cle == "signature.mauvaise" and not f.exists()


def test_cle_non_approuvee_refusee(monde, cle, tmp_path):
    autre = CleTest(tmp_path / "autre", "Autre <autre@exemple.test>")
    _ajouter_cle(monde, cle)
    src = tmp_path / "BIOS.EXE"
    src.write_bytes(b"signe par une autre cle")
    sig = autre.signer(src)
    f, sha, n = _recu(monde, src.read_bytes())
    with pytest.raises(ErreurPaquet) as e:
        monde.depot.ajouter(f, sha, n, META | {"sha256_attendu": sha}, sig, "admin")
    assert e.value.cle in ("signature.cle_inconnue", "signature.invalide")


def test_cle_d_un_autre_constructeur_ignoree(monde, cle, tmp_path):
    _ajouter_cle(monde, cle)                                 # clé approuvée pour Dell seulement
    src = tmp_path / "SPP.fwpkg"
    src.write_bytes(b"hpe")
    sig = cle.signer(src)
    f, sha, n = _recu(monde, src.read_bytes())
    with pytest.raises(ErreurPaquet) as e:
        monde.depot.ajouter(f, sha, n, META | {"constructeur": "hpe", "sha256_attendu": sha}, sig, "admin")
    assert e.value.cle == "signature.aucune_cle"


def test_texte_qui_n_est_pas_une_cle_publique_refuse():
    with pytest.raises(signature.ErreurSignature) as e:
        signature.lire_cle("ceci n'est pas une clé")
    assert e.value.cle == "signature.cle_invalide"


def test_deux_cles_dans_un_fichier_refusees(cle, tmp_path):
    autre = CleTest(tmp_path / "deux", "Deux <deux@exemple.test>")
    with pytest.raises(signature.ErreurSignature) as e:
        signature.lire_cle(cle.armure + "\n" + autre.armure)
    assert e.value.cle == "signature.cle_invalide"


# ---------------------------------------------------------------- fichier recontrôlé
def test_fichier_altere_sur_le_disque_jamais_envoye(tmp_path):
    m = Monde(tmp_path)
    p = m.paquet()
    f = m.depot.chemin(p["sha256"])
    os.chmod(f, 0o600)
    f.write_bytes(b"remplace")
    with pytest.raises(ErreurPaquet) as e:
        m.depot.controler(p["id"])
    assert e.value.cle == "paquet.altere"
    f.unlink()
    with pytest.raises(ErreurPaquet) as e:
        m.depot.controler(p["id"])
    assert e.value.cle == "paquet.fichier_absent"


def test_doublon_refuse(tmp_path):
    m = Monde(tmp_path)
    m.paquet(contenu=b"x")
    with pytest.raises(ErreurPaquet) as e:
        m.paquet(contenu=b"x")
    assert e.value.cle == "paquet.existe"


def test_paquet_d_un_plan_actif_non_supprimable(tmp_path):
    m = Monde(tmp_path)
    sid = m.serveur("esx01", hv=m.cible("vc", "vsphere"))
    p = m.paquet()
    autre = m.paquet(version="1.13.0")
    m.plans.proposer(m.definition([sid], [p["id"]]), "op")
    with pytest.raises(ErreurPaquet) as e:
        m.depot.supprimer(p["id"])
    assert e.value.cle == "paquet.utilise"
    m.depot.supprimer(autre["id"])                          # identifiant voisin : pas confondu
    assert not m.depot.chemin(autre["sha256"]).exists()


@pytest.mark.parametrize("meta,cle_attendue", [
    ({"constructeur": "acme"}, "paquet.invalide"), ({"famille": "gpu"}, "paquet.invalide"),
    ({"version": "../1"}, "paquet.invalide"), ({"fichier": "../../etc/passwd"}, "paquet.invalide"),
])
def test_meta_invalides(tmp_path, meta, cle_attendue):
    m = Monde(tmp_path)
    with pytest.raises(ErreurPaquet) as e:
        m.paquet(**meta)
    assert e.value.cle == cle_attendue


# ---------------------------------------------------------------- matrices
def _matrice(**e):
    entree = {"constructeur": "dell", "famille": "bios", "modeles": ["PowerEdge R650"], "version_min": "1.10.0",
              "version_max": "1.13.0", "hyperviseur": "esxi", "hyperviseur_versions": ["8.0"], "verdict": "supporte",
              "reference": "Dell R650 BIOS 1.12.0 — notes de version"} | e
    return json.dumps({"format": "kuvago-matrice", "version": 1, "nom": "Dell / ESXi 8", "source": "dell.com",
                       "entrees": [entree]}).encode()


def test_import_matrice_et_verdicts():
    m = compat.lire_matrice(_matrice())
    mats = [{"nom": m["nom"], "entrees": m["entrees"]}]
    srv = {"hyperviseur_produit": "esxi", "hyperviseur_version": "8.0.3", "modele": "PowerEdge R650"}
    paquet = {"constructeur": "dell", "famille": "bios", "version": "1.12.0"}
    assert compat.verdict(mats, srv, paquet)["verdict"] == "compatible"
    assert compat.verdict(mats, srv | {"hyperviseur_version": "7.0.3"}, paquet)["verdict"] == "inconnu"
    assert compat.verdict(mats, srv, paquet | {"version": "1.14.0"})["verdict"] == "inconnu"
    assert compat.verdict(mats, srv | {"hyperviseur_produit": ""}, paquet)["verdict"] == "sans_objet"
    nm = compat.lire_matrice(_matrice(verdict="non_supporte", version_min=None, version_max=None,
                                      versions=["1.12.0"]))
    mats.append({"nom": "kb", "entrees": nm["entrees"]})
    assert compat.verdict(mats, srv, paquet)["verdict"] == "incompatible"   # un « non supporté » l'emporte


@pytest.mark.parametrize("brut", [
    b"pas du json", json.dumps({"format": "autre", "version": 1}).encode(),
    _matrice(hyperviseur="xen"), _matrice(champ_inconnu=1), _matrice(verdict="peut-etre"),
    _matrice(hyperviseur_versions=[]), _matrice(version_min=None, version_max=None),
])
def test_matrices_invalides_refusees(brut):
    with pytest.raises(compat.ErreurMatrice):
        compat.lire_matrice(brut)


def test_matrice_trop_grosse(monkeypatch):
    monkeypatch.setattr(compat, "LIMITE_FICHIER", 100)
    with pytest.raises(compat.ErreurMatrice) as e:
        compat.lire_matrice(_matrice())
    assert e.value.cle == "matrice.trop_gros"


def test_fichier_absent_apres_restauration_se_redepose(tmp_path):
    m = Monde(tmp_path)
    p = m.paquet(contenu=b"bios d'origine")
    f = m.depot.chemin(p["sha256"])
    os.chmod(f, 0o600)
    f.unlink()                                             # restauration : la fiche revient, pas le fichier
    q = m.paquet(contenu=b"bios d'origine")
    assert q["id"] == p["id"] and m.depot.controler(p["id"])["sha256"] == p["sha256"]


def test_orphelins_effaces(tmp_path):
    m = Monde(tmp_path)
    p = m.paquet(contenu=b"garde")
    orphelin = m.depot.dossier / ("e" * 64)
    orphelin.write_bytes(b"sans fiche")
    assert m.depot.nettoyer_orphelins() == 1
    assert not orphelin.exists() and m.depot.chemin(p["sha256"]).exists()


def test_paquets_hors_des_sauvegardes(tmp_path, monkeypatch):
    from ksocle.admin.sauvegarde import lister
    m = Monde(tmp_path)
    m.paquet()
    assert any(r.startswith("paquets/") for r in lister(tmp_path))
    assert not any(r.startswith("paquets/") for r in lister(tmp_path, ("paquets/*",)))
