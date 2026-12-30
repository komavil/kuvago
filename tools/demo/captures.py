# SPDX-License-Identifier: AGPL-3.0-or-later
"""Captures d'écran de l'interface sur l'instance de démonstration (données d'exemple seulement).

  1. .venv/bin/python tools/demo/demo.py <dossier jetable>                 (parc inventé, plans joués en simulation)
  2. serveur local, sur 127.0.0.1 seulement, avec une clé de passerelle :
       KUVAGO_DONNEES=<dossier jetable> KUVAGO_CLE_PASSERELLE=<clé> KUVAGO_DEPOT_MAJ= \
         .venv/bin/uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 18121
  3. <python avec playwright> tools/demo/captures.py http://127.0.0.1:18121 <clé> [dossier-copie]

Le navigateur envoie les en-têtes de passerelle X-Kuvago-Cle et Remote-User : la session est ouverte sans écran de
connexion. Quatre variantes (fr/en × clair/sombre), 1440 × 900 : tableau de bord, serveurs (liste, fiche, ajout),
cibles (liste, ajout guidé : type, adresse, et relevé + approbation du certificat avec KUVAGO_CAPTURE_TLS ; modification), dépôt de paquets (liste, dépôt), clés de signature (liste,
import), matrices (liste, détail, import), plans (liste, nouveau plan avec son aperçu, plan fini, plan arrêté sur
échec avec le retour arrière proposé, plan en pause après la vague pilote, plan à valider : aperçu scellé, journal,
fenêtre de validation, de reprise), réglages, Ports, À propos ; puis tableau de bord, serveurs, nouveau plan et plan
en pause à 1024 px. Chaque page est aussi contrôlée : aucune erreur JavaScript, aucun défilement horizontal de la page.
Images : docs/captures/<écran>-<fr|en>-<clair|sombre>.png, à relire à l'œil avant publication. Navigateur : Chromium
de Playwright (PLAYWRIGHT_CHROMIUM=<chemin> pour un navigateur déjà installé).
"""
import os
import shutil
import sys
from pathlib import Path

from playwright.sync_api import sync_playwright

RACINE = Path(__file__).resolve().parents[2]
URL = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:18121"
CLE = sys.argv[2] if len(sys.argv) > 2 else os.environ.get("KUVAGO_CLE_PASSERELLE", "")
# KUVAGO_CAPTURE_TLS=127.0.0.1:<port> : serveur TLS jetable local (certificat d'exemple) pour l'écran d'approbation
TLS = os.environ.get("KUVAGO_CAPTURE_TLS", "")
COPIE = Path(sys.argv[3]) if len(sys.argv) > 3 else None
OUT = RACINE / "docs" / "captures"
VARIANTES = [("fr", "clair"), ("fr", "sombre"), ("en", "clair"), ("en", "sombre")]
DEFAUTS = []


def prendre(page, nom, lang, theme, attente=500, entiere=False):
    page.wait_for_timeout(attente)
    largeur = page.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth")
    if largeur > 0:
        DEFAUTS.append(f"{nom}-{lang}-{theme} : défilement horizontal de {largeur} px")
    if not nom.endswith("-1024"):
        tbl = page.evaluate("[...document.querySelectorAll('.page .tbl-wrap')].filter(w => w.offsetParent && "
                            "!w.closest('.tbl-choix') && w.scrollWidth > w.clientWidth + 1).length")
        if tbl:
            DEFAUTS.append(f"{nom}-{lang}-{theme} : {tbl} tableau(x) plus large(s) que la page à 1440 px")
    page.screenshot(path=str(OUT / f"{nom}-{lang}-{theme}.png"), full_page=entiere)


def ouvrir(page, ancre, attendre=".page h1"):
    page.goto(URL + "/#/" + ancre)
    page.wait_for_selector(attendre)


def api(page, chemin):
    return page.evaluate("async (c) => fetch(c, { credentials: 'same-origin', headers: { 'X-Requested-With': "
                         "'kuvago' } }).then(x => x.json())", chemin)


def plans_demo(page):
    """Identifiants des plans de la démo, par état (le premier de chaque état)."""
    par = {}
    for p in api(page, "/api/v1/plans"):
        par.setdefault(p["etat"], p)
    return par


def fermer(page):
    page.keyboard.press("Escape")
    page.wait_for_timeout(150)


def parcours(page, lang, theme, suffixe=""):
    n = lambda x: x + suffixe  # noqa: E731
    pl = plans_demo(page)
    serveurs = api(page, "/api/v1/servers")
    ouvrir(page, "", ".kpi-db")
    prendre(page, n("tableau-de-bord"), lang, theme, 800)
    ouvrir(page, "servers", ".tbl-serveurs")
    prendre(page, n("serveurs"), lang, theme)
    ouvrir(page, "plan-new?serveurs=" + ",".join(str(s["id"]) for s in serveurs if s["groupe"] == "cluster-paris")
           + "&paquets=" + ",".join(str(p["id"]) for p in api(page, "/api/v1/packages") if p["constructeur"] == "dell"),
           ".tbl-choix-srv")
    page.fill("#np-nom", "BIOS et iDRAC — Paris")
    page.locator(".barre-action .btn-primary").first.click()
    page.wait_for_selector(".carte-apercu .k-onglets")
    page.evaluate("window.scrollTo(0, 0)")
    prendre(page, n("plan-nouveau"), lang, theme)
    if "pause" in pl:
        ouvrir(page, f"plan?id={pl['pause']['id']}", ".suivi-resume")
        prendre(page, n("plan-pause"), lang, theme)
    if suffixe:
        return
    ouvrir(page, "plan-new?serveurs=" + ",".join(str(s["id"]) for s in serveurs if s["groupe"] == "cluster-paris")
           + "&paquets=" + ",".join(str(p["id"]) for p in api(page, "/api/v1/packages") if p["constructeur"] == "dell"),
           ".tbl-choix-srv")
    page.fill("#np-nom", "BIOS et iDRAC — Paris")
    page.locator(".barre-action .btn-primary").first.click()
    page.wait_for_selector(".carte-apercu .k-onglets")
    page.locator(".carte-apercu").scroll_into_view_if_needed()
    page.locator(".carte-apercu [role=tab]").nth(1).click()
    prendre(page, "plan-nouveau-vagues", lang, theme)
    page.locator(".carte-apercu [role=tab]").nth(2).click()
    prendre(page, "plan-nouveau-actions", lang, theme)
    page.locator(".carte-apercu [role=tab]").nth(3).click()
    prendre(page, "plan-nouveau-compat", lang, theme)

    s = next(x for x in serveurs if x["nom"].startswith("esx01"))
    ouvrir(page, f"server?id={s['id']}", ".tbl-comp")
    prendre(page, "serveur", lang, theme)
    ouvrir(page, "servers", ".tbl-serveurs")
    page.locator(".ph-actions .btn-primary").click()
    page.wait_for_selector(".dlg-corps form")
    prendre(page, "serveur-ajout", lang, theme, 300)
    fermer(page)

    ouvrir(page, "targets", ".tbl-cibles")
    prendre(page, "cibles", lang, theme)
    page.locator(".ph-actions .btn-primary").click()
    page.wait_for_selector(".svc")
    prendre(page, "cible-ajout-type", lang, theme, 300)
    page.locator(".svc").first.click()
    page.wait_for_selector(".assistant input.mono")
    page.fill(".assistant input.mono", "idrac-esx05.example.org")
    page.locator(".assistant input.mono").dispatch_event("input")
    prendre(page, "cible-ajout-adresse", lang, theme, 300)
    if TLS:                                    # serveur TLS jetable sur 127.0.0.1 : relevé et approbation réels
        hote, port = TLS.rsplit(":", 1)
        page.fill(".assistant input.mono", hote)
        page.fill(".assistant input[type=number]", port)
        page.locator(".assistant .btn-primary[type=submit]").click()
        page.wait_for_selector(".approbation")
        page.locator(".approbation .btn-primary").click()
        page.wait_for_selector(".releve-carte")
        page.locator(".releve-carte input[type=checkbox]").check()
        prendre(page, "cible-ajout-identite", lang, theme, 300)
    fermer(page)
    ouvrir(page, "targets", ".tbl-cibles")
    page.locator(".tbl-cibles .td-actions .btn").first.click()
    page.wait_for_selector(".dlg-corps form")
    prendre(page, "cible-modification", lang, theme, 300)
    fermer(page)

    ouvrir(page, "packages", ".page h1")
    prendre(page, "paquets", lang, theme)
    page.locator(".ph-actions .btn-primary").click()
    page.wait_for_selector(".etapes-import")
    prendre(page, "paquet-depot", lang, theme, 300)
    fermer(page)
    ouvrir(page, "keys", ".page h1")
    prendre(page, "cles", lang, theme)
    page.locator(".ph-actions .btn-primary").click()
    page.wait_for_selector(".etapes-import")
    prendre(page, "cle-import", lang, theme, 300)
    fermer(page)
    ouvrir(page, "matrices", ".tbl-matrices")
    prendre(page, "matrices", lang, theme)
    page.locator(".ph-actions .btn-primary").click()
    page.wait_for_selector(".dlg-corps .code")
    prendre(page, "matrice-import", lang, theme, 300)
    fermer(page)
    m = api(page, "/api/v1/matrices")[0]
    ouvrir(page, f"matrix?id={m['id']}", ".tbl-entrees")
    prendre(page, "matrice", lang, theme)

    ouvrir(page, "plans", ".tbl-plans")
    prendre(page, "plans", lang, theme)
    if "fini" in pl:
        ouvrir(page, f"plan?id={pl['fini']['id']}", ".suivi-resume")
        prendre(page, "plan-fini", lang, theme)
    if "arrete" in pl:
        ouvrir(page, f"plan?id={pl['arrete']['id']}", ".suivi-resume")
        prendre(page, "plan-arrete", lang, theme)
        ouvrir(page, f"plan?id={pl['arrete']['id']}&onglet=journal", ".tbl-journal")
        prendre(page, "plan-journal", lang, theme)
    if "pause" in pl:
        ouvrir(page, f"plan?id={pl['pause']['id']}", ".suivi-resume")
        b = page.locator(".carte-validation .btn-primary")
        if b.count():
            b.first.click()
            page.wait_for_selector(".dlg-corps form")
            prendre(page, "plan-reprendre", lang, theme, 300)
            fermer(page)
    if "propose" in pl:
        retour = next((p for p in api(page, "/api/v1/plans") if p["etat"] == "propose" and p["nature"] == "mise_a_jour"),
                      pl["propose"])
        ouvrir(page, f"plan?id={retour['id']}&onglet=apercu", ".sceau-bandeau")
        prendre(page, "plan-a-valider", lang, theme)
        page.locator(".apercu [role=tab]").nth(1).click()
        prendre(page, "plan-a-valider-vagues", lang, theme)
        b = page.locator(".carte-validation .btn-primary")
        if b.count() and b.first.is_enabled():
            b.first.click()
            page.wait_for_selector(".dlg-corps form")
            page.fill(".dlg-corps input.mono", retour["nom"])
            prendre(page, "plan-valider", lang, theme, 300)
            fermer(page)
        rb = next((p for p in api(page, "/api/v1/plans") if p["etat"] == "propose" and p["nature"] == "retour"), None)
        if rb:
            ouvrir(page, f"plan?id={rb['id']}&onglet=apercu", ".sceau-bandeau")
            page.locator(".apercu [role=tab]").nth(2).click()
            prendre(page, "plan-retour", lang, theme)
    ouvrir(page, "settings", ".grille-reglages")
    prendre(page, "reglages", lang, theme)
    ouvrir(page, "ports", ".ports-vue svg")
    prendre(page, "ports", lang, theme, 900)
    ouvrir(page, "about", ".apropos")
    prendre(page, "a-propos", lang, theme, 700)


def clavier(page):
    """Onglets d'un plan au clavier : flèche droite = onglet suivant, panneau affiché."""
    pid = api(page, "/api/v1/plans")[0]["id"]
    ouvrir(page, f"plan?id={pid}&onglet=suivi", ".carte-plan .k-onglets")
    premier = page.locator(".carte-plan > .card-body > .k-onglets [role=tab]").first
    premier.focus()
    page.keyboard.press("ArrowRight")
    actif = page.evaluate("document.activeElement.getAttribute('aria-controls')")
    visible = page.evaluate("(id) => id && !document.getElementById(id).hidden", actif)
    if not actif or not actif.endswith("-p-apercu") or not visible:
        DEFAUTS.append(f"clavier : onglets ({actif}, panneau visible {visible})")


def main():
    if not CLE:
        sys.exit("clé de passerelle manquante (2e argument ou KUVAGO_CLE_PASSERELLE)")
    OUT.mkdir(parents=True, exist_ok=True)
    opts = {"executable_path": os.environ["PLAYWRIGHT_CHROMIUM"]} if os.environ.get("PLAYWRIGHT_CHROMIUM") else {}
    with sync_playwright() as p:
        nav = p.chromium.launch(**opts)
        for lang, theme in VARIANTES:
            for largeur, suffixe in ((1440, ""), (1024, "-1024")):
                ctx = nav.new_context(viewport={"width": largeur, "height": 900}, device_scale_factor=1,
                                      color_scheme="light" if theme == "clair" else "dark",
                                      locale="fr-FR" if lang == "fr" else "en-GB",
                                      extra_http_headers={"X-Kuvago-Cle": CLE, "Remote-User": "admin"})
                ctx.add_init_script(f"localStorage.setItem('kuvago.lang', '{lang}');"
                                    f"localStorage.setItem('kuvago.theme', '{theme}');")
                page = ctx.new_page()
                page.on("pageerror", lambda e, l=lang, t=theme: DEFAUTS.append(f"{l}-{t} : erreur JS {e}"))
                page.goto(URL + "/")
                page.wait_for_selector(".page h1")
                parcours(page, lang, theme, suffixe)
                if not suffixe and (lang, theme) == VARIANTES[0]:
                    clavier(page)
                ctx.close()
        nav.close()
    if COPIE:
        COPIE.mkdir(parents=True, exist_ok=True)
        for f in sorted(OUT.glob("*.png")):
            shutil.copy2(f, COPIE / f.name)
    print(f"{len(list(OUT.glob('*.png')))} captures dans {OUT}")
    print("\n".join(DEFAUTS) or "aucun défaut détecté")
    return 1 if DEFAUTS else 0


if __name__ == "__main__":
    sys.exit(main())
