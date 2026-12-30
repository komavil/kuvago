# SPDX-License-Identifier: AGPL-3.0-or-later
"""Interface web (backend/app/static) : textes en français et en anglais, aucun texte en dur, aucune clé d'erreur
de l'API sans traduction, fichiers référencés par index.html présents, CSP stricte (aucun script ni style en
ligne, aucun gestionnaire on*= dans le HTML), en-tête SPDX, thème clair et sombre, aucune mention d'un produit dont
l'interface se serait inspirée (les noms de produits n'apparaissent que comme cibles réelles), aucune trace de
l'appli d'origine du gabarit, et gestes sensibles derrière la ré-authentification."""
import json
import re
import subprocess
from html.parser import HTMLParser
from pathlib import Path

import pytest

RACINE = Path(__file__).resolve().parents[1]
APPLI = RACINE / "backend" / "app"
STATIC = APPLI / "static"
VENDOR = APPLI / "_vendor" / "ksocle" / "web"
APP = (STATIC / "app.js").read_text(encoding="utf-8")
LIT = r"'((?:[^'\\\n]|\\.)*)'"


def _node(code: str) -> str:
    return subprocess.run(["node", "-e", code], check=True, capture_output=True, text=True, timeout=30).stdout


@pytest.fixture(scope="module")
def dico():
    """Dictionnaires I18N après chargement de i18n.js (kuvago), socle/i18n.js et immuable.js, comme le navigateur."""
    fichiers = [STATIC / "i18n.js", VENDOR / "socle" / "i18n.js"]
    code = ("global.document={documentElement:{lang:'fr',dataset:{appli:'kuvago'}},addEventListener(){},querySelector(){return null}};"
            "global.window=global;global.localStorage={getItem(){return null},setItem(){}};const fs=require('fs');"
            + "const imm=fs.readFileSync(" + json.dumps(str(VENDOR / "appliance" / "immuable.js")) + ",'utf8');"
            + "eval([" + ",".join(f"fs.readFileSync({json.dumps(str(f))},'utf8')" for f in fichiers) + "].join('\\n')"
            + "+'\\n'+imm.slice(0, imm.indexOf('const IMMUABLE'))"
            + "+';process.stdout.write(JSON.stringify(I18N));');")
    try:
        return json.loads(_node(code))
    except FileNotFoundError:
        pytest.skip("node absent")


def test_cles_fr_en_identiques(dico):
    fr, en = set(dico["fr"]), set(dico["en"])
    assert not fr - en, f"sans anglais : {sorted(fr - en)[:20]}"
    assert not en - fr, f"sans français : {sorted(en - fr)[:20]}"
    vides = [k for l in ("fr", "en") for k, v in dico[l].items() if not str(v).strip()]
    assert not vides, vides


def test_cles_utilisees_definies(dico):
    """Chaque t('clé') / tn('clé', …) littéral de app.js, noyau.js et immuable.js, et chaque data-i18n de index.html,
    existe dans les deux langues."""
    manquantes, vues = set(), 0
    for f in ("app.js", "noyau.js", "immuable.js"):
        src = (VENDOR / "appliance" / f if f == "immuable.js" else STATIC / f).read_text(encoding="utf-8")
        for m in re.findall(r"(?<![\w.$])tn?\(\s*" + LIT, src):
            if "${" in m or m.endswith((".", "_")):     # préfixe d'une famille lue par construction
                continue
            vues += 1
            for l in ("fr", "en"):
                if m not in dico[l] and not (m + ".1" in dico[l] and m + ".n" in dico[l]):
                    manquantes.add((f, l, m))
        # t(condition ? 'a' : 'b') : les deux branches
        for a, b in re.findall(r"(?<![\w.$])tn?\([^()'\"`]*\?\s*" + LIT + r"\s*:\s*" + LIT, src):
            for m in (a, b):
                for l in ("fr", "en"):
                    if m not in dico[l]:
                        manquantes.add((f, l, m))
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    for m in re.findall(r'data-i18n="([^"]+)"', html) + re.findall(r":([a-z_]+\.[a-z0-9_.]+)", " ".join(re.findall(r'data-i18n-attr="([^"]+)"', html))):
        vues += 1
        for l in ("fr", "en"):
            if m not in dico[l]:
                manquantes.add(("index.html", l, m))
    assert vues > 500, f"extraction des clés cassée ({vues} vues)"
    assert not manquantes, sorted(manquantes)[:30]


def test_familles_par_construction(dico):
    """Les familles lues par construction (t('etat.' + x)…) ont leurs valeurs connues, relevées dans le moteur."""
    vag = (APPLI / "vagues.py").read_text(encoding="utf-8")
    paq = (APPLI / "paquets.py").read_text(encoding="utf-8")
    etats = re.search(r"ETATS_PLAN = \(([^)]*)\)", vag)[1].replace('"', "").replace(" ", "").replace("\n", "").split(",")
    etapes = re.findall(r'"([a-z_]+)"', re.search(r"^ETAPES = \(([^)]*)\)", vag, re.M)[1])
    familles = re.search(r"FAMILLES = \(([^)]*)\)", paq)[1].replace('"', "").replace(" ", "").replace("\n", "").split(",")
    constructeurs = re.search(r"CONSTRUCTEURS = \(([^)]*)\)", paq)[1].replace('"', "").replace(" ", "").replace("\n", "").split(",")
    assert len(etats) >= 9 and len(familles) >= 6 and len(constructeurs) >= 3, (etats, familles, constructeurs)
    attendues = {
        "etat.": [e for e in etats if e],
        "fam.": [f for f in familles if f],
        "cons.": [c for c in constructeurs if c],
        "etp.": ["controle", "maintenance", "envoi", "installation", "redemarrage", "retour", "verification", "sortie", "sante"],
        "ps.": ["attente", "en_cours", "fait", "echec", "saute"],
        "ee.": ["attente", "encours", "fait", "sans_objet", "echec"],
        "type.": ["redfish", "vsphere", "proxmox", "winrm_hyperv"],
        "hv.": ["esxi", "proxmox", "hyperv"],
        "att.": ["confirmation", "identite", "redemarrage", "autre"],
        "attx.": ["confirmation", "identite", "redemarrage", "autre"],
        "verdict.": ["compatible", "incompatible", "inconnu", "sans_objet"],
        "mxv.": ["supporte", "non_supporte"],
        "sens.": ["mise_a_jour", "retrogradation", "mixte", "retour", "a_jour"],
        "meth.": ["paquet", "precedente_bmc", "impossible"],
        "conf.": ["apres_pilote", "chaque_vague", "jamais"],
        "niv.": ["info", "avert", "erreur"],
        "pb.": ["cibles_erreur", "identite", "plans_arretes", "plans_pause", "a_valider"],
        "reg.c_": ["securite", "inventaire", "plans", "conservation"],
        "srv.maint_": ["esxi", "proxmox", "hyperv", "autre"],
        "cible.hote_aide_": ["redfish", "vsphere", "proxmox", "winrm_hyperv"],
        "cible.ident_lead_": ["redfish", "vsphere", "proxmox", "winrm_hyperv"],
        "cible.utilisateur_aide_": ["redfish", "vsphere", "proxmox", "winrm_hyperv"],
    }
    assert len(etapes) == 9, etapes
    attendues["etp."] = etapes
    for prefixe, valeurs in attendues.items():
        for v in valeurs:
            for l in ("fr", "en"):
                assert prefixe + v in dico[l], (l, prefixe + v)
    for ty in attendues["type."]:
        for l in ("fr", "en"):
            assert "type." + ty + "_d" in dico[l], (l, ty)
    # chaque réglage du serveur a son libellé et son aide ; chaque choix énuméré a son libellé
    surv = (APPLI / "surveillance.py").read_text(encoding="utf-8")
    schema = surv[surv.index("SCHEMA_REGLAGES"):]
    schema = schema[:schema.index("\n}\n")]
    reglages = re.findall(r'^\s+"([a-z_]+)": \{"type"', schema, re.M)
    assert len(reglages) >= 8, reglages
    for k in reglages:
        for l in ("fr", "en"):
            assert "reg." + k in dico[l] and "reg." + k + "_aide" in dico[l], (l, k)
            assert f"'{k}'" in APP, k                                   # présent dans l'écran Réglages
    for k, enum in re.findall(r'"([a-z_]+)": \{"type": "string", "enum": \[([^\]]*)\]', schema):
        for v in enum.replace('"', "").replace(" ", "").split(","):
            for l in ("fr", "en"):
                assert f"reg.{k}_{v}" in dico[l], (l, k, v)


def test_cles_erreur_api_traduites(dico):
    """Chaque clé d'erreur `key` levée ou enregistrée par le moteur a son texte : err.<clé>, sinon (connecteurs, dont
    le type figure dans la clé) err.connecteur.<cas>. Les clés auth.* du socle arrivent déjà traduites."""
    src = "".join(p.read_text(encoding="utf-8") for p in APPLI.rglob("*.py") if "_vendor" not in p.parts)
    cles = {f"{a}.{b}" for a, b in re.findall(r"[\"'](kv|plan|etape|paquet|signature|matrice|connecteur|reglages|acces)"
                                              r"\.([a-z_0-9.{}]+)[\"']", src)}
    cas = set(re.findall(r"\berreur\((?:self\.t|T|self\.type|type_|self\.T), \"([a-z_]+)\"", src))
    cas |= set(re.findall(r"\b_erreur\(\"([a-z_]+)\"", src))
    cas |= set(re.findall(r"connecteur\.\{[A-Za-z_.]+\}\.([a-z_]+)", src))
    # étapes attendues par l'exécuteur (etape.delai.<quoi>)
    delais = set(re.findall(r'attendre\("([a-z_]+)"', (APPLI / "executeur.py").read_text(encoding="utf-8")))
    journal = {"plan.cancel", "plan.propose", "plan.propose_rollback", "plan.stop"}      # événements d'audit
    manquantes = []
    for cle in sorted(cles):
        if cle in journal or "{" in cle or cle.endswith((".", "_")):
            continue
        repli = "err.connecteur." + cle.split(".")[-1] if cle.count(".") >= 2 and cle.startswith("connecteur.") else None
        for l in ("fr", "en"):
            if "err." + cle not in dico[l] and (repli is None or repli not in dico[l]):
                manquantes.append((l, cle))
    for c in sorted(cas):
        for l in ("fr", "en"):
            if "err.connecteur." + c not in dico[l]:
                manquantes.append((l, "connecteur.*." + c))
    for q in sorted(delais):
        for l in ("fr", "en"):
            if "err.etape.delai." + q not in dico[l]:
                manquantes.append((l, "etape.delai." + q))
    assert len(cas) >= 15, f"extraction des cas des connecteurs cassée : {sorted(cas)}"
    assert len(delais) >= 5, delais
    assert not manquantes, manquantes
    for l in ("fr", "en"):
        for k in ("err.inconnue", "err.connecteur", "err.plan", "err.etape", "err.paquet", "err.signature", "err.kv"):
            assert k in dico[l], (l, k)


def test_anglais_sans_francais(dico):
    """Aucune traduction anglaise ne garde des mots français évidents."""
    mots = re.compile(r"\b(le|la|les|des|une|avec|pour|sans|est|sont|aucun|cible|serveur|paquet|vague|objet|étape)\b", re.I)
    fautifs = [(k, v) for k, v in dico["en"].items() if mots.search(str(v)) and not k.startswith(("lang.", "langue."))]
    assert not fautifs, fautifs[:15]


def test_aucun_texte_en_dur_dans_app_js():
    """Les textes visibles passent par t() : aucun littéral de phrase en paramètre de h(), textContent, title,
    aria-label, toast() ou confirmer()."""
    fautes = []
    for n, ligne in enumerate(APP.splitlines(), 1):
        code = ligne.split("//")[0]
        for m in re.finditer(r"(?:textContent\s*=|title:|'aria-label':|toast\(|confirmer\()\s*" + LIT, code):
            if re.search(r"[A-Za-zÀ-ÿ]{3,}\s+[A-Za-zÀ-ÿ]{2,}", m[1]):
                fautes.append((n, m[1]))
        for m in re.finditer(r"\bh\('[a-z0-9]+',\s*(?:null|\{[^{}]*\}),\s*" + LIT, code):
            if re.search(r"[a-zà-ÿ]{3,}", m[1]) and not re.fullmatch(r"[\w.:/#-]+", m[1]):
                fautes.append((n, m[1]))
    assert not fautes, fautes[:20]


class _Refs(HTMLParser):
    def __init__(self):
        super().__init__()
        self.refs, self.scripts_ligne, self.styles, self.on = [], 0, 0, []
        self._script = False

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "script":
            if a.get("src"):
                self.refs.append(a["src"])
            elif a.get("type") != "application/json":
                self._script = True
        if tag == "link" and a.get("href"):
            self.refs.append(a["href"])
        if tag == "img" and a.get("src"):
            self.refs.append(a["src"])
        if tag == "style":
            self.styles += 1
        if "style" in a:
            self.styles += 1
        self.on += [k for k in a if k.startswith("on")]

    def handle_data(self, data):
        if self._script and data.strip():
            self.scripts_ligne += 1

    def handle_endtag(self, tag):
        if tag == "script":
            self._script = False


def _index():
    p = _Refs()
    p.feed((STATIC / "index.html").read_text(encoding="utf-8"))
    return p


def test_index_fichiers_presents():
    manquants = []
    for ref in _index().refs:
        if ref.startswith(("http:", "https:", "data:")):
            manquants.append(("externe", ref))
            continue
        chemin = ref.split("?")[0].lstrip("/")
        if chemin.startswith("ksocle/"):
            cible = VENDOR / chemin.removeprefix("ksocle/")
        elif chemin.startswith(("socle/", "charte/")) or chemin == "ports-view.js":
            cible = VENDOR / chemin
        else:
            cible = STATIC / chemin
        if not cible.is_file():
            manquants.append(("absent", ref))
    assert not manquants, manquants


def test_csp_rien_en_ligne():
    p = _index()
    assert p.scripts_ligne == 0, "script en ligne dans index.html"
    assert p.styles == 0, "style en ligne dans index.html"
    assert not p.on, f"gestionnaires en ligne : {p.on}"
    for f in ("app.js", "noyau.js"):      # immuable.js : fichier commun des appliances, gabarits échappés par esc()
        src = (STATIC / f).read_text(encoding="utf-8")
        # innerHTML seulement pour le HTML produit par le socle (libellés échappés par esc())
        propre = re.sub(r"\.innerHTML = (htmlTuileSauvegarde|socleNavAdmin)\(\)", "", src).replace("innerHTML = ''", "")
        assert not re.search(r"\beval\(|new Function\(|\.innerHTML\s*=", propre), f
        assert not re.search(r"setAttribute\('on|\.style\.cssText|setAttribute\('style'", src), f


def test_ordre_des_scripts_du_socle():
    """aide.js avant socle.js (menu d'aide), noyau.js avant socle.js, app.js en dernier, prefs.js dans <head>."""
    refs = [r for r in _index().refs if r.endswith(".js")]
    pos = {r: i for i, r in enumerate(refs)}
    assert pos["/socle/aide.js"] < pos["/socle/socle.js"]
    assert pos["/noyau.js"] < pos["/socle/socle.js"]
    assert pos["/i18n.js"] < pos["/socle/i18n.js"]
    assert pos["/ports-data.js"] < pos["/ports-view.js"] < pos["/app.js"]
    assert refs[-1] == "/app.js"
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    assert html.index("/socle/prefs.js") < html.index("</head>")
    assert 'data-appli="kuvago"' in html


def test_menu_dans_l_ordre():
    """Menu gauche : sections métier dans l'ordre demandé, puis Infrastructure et Administration (socle)."""
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    routes = re.findall(r'data-route="([^"]*)"', html)
    assert routes == ["", "servers", "targets", "packages", "keys", "matrices", "plans"], routes
    assert html.index('id="nav-admin"') > html.index('data-route="plans"')


def test_en_tete_spdx():
    for f in sorted(STATIC.iterdir()):
        if f.suffix not in (".js", ".css", ".html") or f.name == "ports-data.js":   # logos .svg : copies de docs/logo
            continue
        debut = f.read_text(encoding="utf-8")[:300]
        assert "SPDX-License-Identifier: AGPL-3.0-or-later" in debut, f.name
    for f in ("demo.py", "captures.py"):
        assert "SPDX-License-Identifier: AGPL-3.0-or-later" in (RACINE / "tools" / "demo" / f).read_text()[:200], f


def test_theme_clair_et_sombre():
    css = (STATIC / "app.css").read_text(encoding="utf-8")
    assert re.search(r'\[data-theme="?clair"?\]', css), "aucune variante claire dans app.css"
    assert "#2dbcbe" in css.lower(), "couleur de kuvago (sarcelle) absente"
    tailles = [float(x) for x in re.findall(r"font-size:\s*([\d.]+)px", css)]
    assert tailles and min(tailles) >= 12, f"police sous 12 px : {min(tailles)}"
    for f in ("logo-sombre.svg", "logo-clair.svg", "favicon.svg"):
        assert (STATIC / f).is_file(), f


def test_faire_pas_dire():
    """Aucun texte ni commentaire ne dit que l'interface s'inspire d'un autre produit."""
    motif = re.compile(r"(inspir|façon|à la manière|look|style|charte|comme)[^\n]{0,40}\b(NSX|Clarity|vSphere Client|vCenter)\b"
                       r"|\b(NSX|Clarity|vSphere Client)\b", re.I)
    for f in list(STATIC.glob("*.js")) + list(STATIC.glob("*.css")) + list(STATIC.glob("*.html")):
        if f.name == "ports-data.js":
            continue
        m = motif.search(f.read_text(encoding="utf-8"))
        assert not m, (f.name, m[0])


def test_aucune_trace_du_gabarit():
    """L'interface a été écrite pour kuvago : aucune trace de l'appli dont le gabarit a été repris."""
    motif = re.compile(r"kartovia|konfora|kompendo|\bCMDB\b|\bSNMP|\bSSH\b|schémas?\b|\bKF_|KARTOV", re.I)
    for f in list(STATIC.glob("*.js")) + list(STATIC.glob("*.css")) + list(STATIC.glob("*.html")):
        if f.name in ("ports-data.js",):
            continue
        m = motif.search(f.read_text(encoding="utf-8"))
        assert not m, (f.name, m[0])


def test_demo_sans_adresse_reelle():
    """Données de démonstration : noms en example.org / example.net, IP des plages de documentation seulement
    (aucune adresse privée ni publique réelle)."""
    src = (RACINE / "tools" / "demo" / "demo.py").read_text(encoding="utf-8")
    for ip in re.findall(r"(?<![\w.])(\d{1,3}(?:\.\d{1,3}){3})(?![\w.])", src):
        a, b = (int(x) for x in ip.split(".")[:2])
        prive = a == 10 or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168)
        assert not prive, ip
        if a in (192, 198, 203):
            assert ip.startswith(("192.0.2.", "198.51.100.", "203.0.113.")), ip
    assert not re.search(r"\bprod[_-][a-z]", src, re.I)
    for nom in re.findall(r"\b[a-z0-9-]+(?:\.[a-z0-9-]+)+\.(?:org|net|com|eu|fr|lab)\b", src):
        assert nom.endswith((".example.org", ".example.net")) or nom in ("example.org", "example.net"), nom


def test_gestes_sensibles(dico):
    """Valider, lancer, reprendre et affaiblir un réglage passent par la ré-authentification (mot de passe, TOTP ou
    confirmation OIDC) ; valider envoie le sceau de l'aperçu et le nom retapé ; rien n'est envoyé hors d'un plan."""
    assert re.search(r"avecReauthKv\(re => api\(`/api/v1/plans/\$\{p\.id\}/approve`, \{ method: 'POST', body: Object\.assign\(\{ sceau: p\.sceau, confirmation: conf\.input\.value\.trim\(\) \}", APP)
    assert re.search(r"avecReauthKv\(re => api\(`/api/v1/plans/\$\{p\.id\}/launch`", APP)
    assert re.search(r"avecReauthKv\(re => api\(`/api/v1/plans/\$\{p\.id\}/resume`", APP)
    assert re.search(r"avecReauthKv\(v => api\('/api/v1/settings', \{ method: 'PUT'", APP)
    corps = re.search(r"async function avecReauthKv\(appel\) \{(.*?)\n\}", APP, re.S).group(1)
    assert re.search(r"e\.cle === 'auth\.reauth_oidc'\) \{\s*if \(!await demanderReauthOidc\(\)\)", corps)
    assert "const REAUTH_OIDC = '/api/v1/auth/reauth/oidc'" in APP
    oidc = re.search(r"function demanderReauthOidc\(\) \{(.*?)\n\}", APP, re.S).group(1)
    assert "window.open(" in oidc and "setInterval(suivre, 1500)" in oidc and "5 * 60 * 1000" in oidc
    # le bouton de validation reste inactif tant que le nom n'est pas retapé exactement
    conf = re.search(r"function champConfirmation\(nom, bt\) \{(.*?)\n\}", APP, re.S).group(1)
    assert "bt.disabled = !ok" in conf and "i.value.trim() === nom" in conf
    # l'aperçu du nouveau plan est un essai à blanc ; proposer exige un aperçu à jour sans contrôle bloquant
    assert "'/api/v1/proposals/preview'" in APP and "if (etat.perime || !etat.apercu) return;" in APP
    # l'identité d'une cible est approuvée avant tout identifiant
    assert "c.verification = 'epingle'; c.empreinte = id.empreinte;" in APP
    for l in ("fr", "en"):
        assert dico[l]["pl.principe"] and dico[l]["pl.garde_fous"] and dico[l]["np.principe_suite"], l
    assert "outside" in dico["en"]["pl.principe"] and "hors d’un plan validé" in dico["fr"]["pl.principe"]


def test_slogan(dico):
    assert dico["fr"]["cnx.tagline"] == "Les micrologiciels de tout le parc à jour, vague après vague, sans jamais perdre la main."
    assert dico["en"]["cnx.tagline"] == "Firmware across the whole fleet kept current, wave after wave, without ever losing control."
    for l in ("fr", "en"):
        assert dico[l]["apropos.desc"].startswith(dico[l]["cnx.tagline"]), l
        assert dico[l].get("apropos.slogan"), l                       # avertissement IA du socle
