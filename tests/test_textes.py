# SPDX-License-Identifier: AGPL-3.0-or-later
"""Aucun message français des moteurs dans l'interface anglaise : tous les textes levés, rangés en base ou inscrits
au journal ont leur anglais (relevé dans le code, pas dans une liste tenue à la main), la traduction est entière,
et les textes saisis par l'utilisateur ne sont jamais traduits."""
import ast
import re
from pathlib import Path

import pytest

from app import messages, textes
from app.textes_en import CATALOGUE

APP = Path(__file__).resolve().parents[1] / "backend" / "app"
# textes en deux langues à côté l'un de l'autre, contenu du dossier (langue du dossier), outils en console
HORS = {"messages.py", "textes.py", "textes_en.py", "ctl.py", "db.py", "sante.py", "contenu.py", "differences.py",
        "modele.py", "rendu_docx.py", "rendu_pdf.py", "schemas.py"}
# appels dont le texte n'atteint pas l'interface : journal du service, console, SQL, actions décrites en deux langues
MUETS = {"exception", "warning", "error", "info", "debug", "execute", "un", "lire", "RuntimeError", "add_argument",
         "Action", "_t", "compile"}
MOTS = re.compile(r"[àâçéèêëîïôûùœÀÉÈÊÇ]|\b(?:le|la|les|un|une|des|du|de|et|ou|pas|non|sans|avec|sur|dans"
                  r"|par|pour|est"
                  r"|sont|vers|deux|aucun|aucune|trop|hors|inconnu|absent|jeton|serveur|fichier|adresse|manque"
                  r"|illisible|invalides?|refus|attendue?s?|inattendue?|impossible|introuvable|injoignable|certificat"
                  r"|connexion"
                  r"|commutateur|pont|envoi|requise?|canal|objet|racine|baies|ressources|facteurs|plateforme|noms"
                  r"|interrompue?|manquante?|vague|sortie|correction|cible|collecte|au plus|commande|parmi|confirmation"
                  r"|restante?s?|restant\(s\)|constructeur)\b|\b[ldnsc]'|\S : |[«»]", re.I)
TECHNIQUE = re.compile(r"\b(?:SELECT|UPDATE|INSERT|DELETE|CREATE)\b|\$\(|/dev/null|/etc/|^ AND |^<svg"
                       r"|^(?:tr |p=|command -v|test -|for f in|if command)|SPDX")
SQL_ERREUR = re.compile(r"\berreur='((?:[^']|'')+)'")

MINIMUM = 280          # messages vus par le relevé, plancher
EXEMPLES = [
    ("plan « rack A » : vague 1 sur 3",
     "plan “rack A”: wave 1 of 3"),
    ("ouverture de session : délai dépassé",
     "sign-in: timed out"),
    ("Sortie de maintenance : en cours — hôte autonome : maintenance non demandée",
     "Host leaves maintenance: running — standalone host: maintenance not requested"),
]


def gabarit(n):
    """Texte d'une chaîne, d'une f-string ou d'une concaténation ; « {} » à la place des valeurs."""
    if isinstance(n, ast.Constant):
        return n.value if isinstance(n.value, str) else None
    if isinstance(n, ast.JoinedStr):
        return "".join(v.value if isinstance(v, ast.Constant) else "{}" for v in n.values)
    if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Add):
        a, b = gabarit(n.left), gabarit(n.right)
        return None if a is None and b is None else ("{}" if a is None else a) + ("{}" if b is None else b)
    return None


def messages_du_code(source: str) -> list[tuple[int, str]]:
    arbre = ast.parse(source)
    ignores = set()
    for n in ast.walk(arbre):
        corps = getattr(n, "body", None)
        if (isinstance(corps, list) and corps and isinstance(corps[0], ast.Expr)
                and isinstance(corps[0].value, ast.Constant)):
            ignores.add(id(corps[0].value))                                          # docstring
        deux = isinstance(n, (ast.Tuple, ast.List)) and len(n.elts) == 2 and all(gabarit(e) for e in n.elts)
        cles = [k.value for k in n.keys if isinstance(k, ast.Constant)] if isinstance(n, ast.Dict) else []
        if deux or "en" in cles or any(str(k).endswith("_en") for k in cles):    # français et anglais côte à côte
            ignores |= {id(c) for c in ast.walk(n)}
    vus = []

    def visite(n, appel):
        if id(n) in ignores or isinstance(n, ast.Compare):
            return
        if isinstance(n, ast.Call):
            # _c(clé, niveau, français, anglais) : contrôle d'un plan, déjà en deux langues
            appel = n.func.attr if isinstance(n.func, ast.Attribute) else getattr(n.func, "id", "")
            if appel in MUETS or appel == "_c":
                return
        g = gabarit(n)
        if g is None:
            for c in ast.iter_child_nodes(n):
                visite(c, appel)
            return
        if " " in g.strip() and MOTS.search(g.replace("{}", "x")) and not TECHNIQUE.search(g):
            vus.append((n.lineno, g))
        vus.extend((n.lineno, m.replace("''", "'")) for m in SQL_ERREUR.findall(g) if " " in m)
        for c in ast.walk(n):
            if isinstance(c, ast.FormattedValue):
                visite(c.value, appel)

    visite(arbre, "")
    return vus


def relever():
    for f in sorted(APP.rglob("*.py")):
        if "_vendor" not in f.parts and f.name not in HORS:
            for ligne, g in messages_du_code(f.read_text(encoding="utf-8")):
                yield f"{f.relative_to(APP)}:{ligne}", g


def test_releve_des_messages():
    """Le relevé voit une f-string, une concaténation et un message imbriqué, pas un texte donné en anglais."""
    vus = [g for _, g in messages_du_code(
        "def f(a):\n    '''aide de la fonction'''\n    x = ('la cible', 'the target')\n"
        "    log.info('service de veille prêt')\n"
        "    raise Erreur('c.x', f'réponse de {a}' + (' (tâche en cours)' if a else ''))\n")]
    assert vus == ["réponse de {}{}"]
    assert len(list(relever())) > MINIMUM, "relevé cassé"


def test_messages_des_moteurs_traduits():
    connus = {fr for fr, _ in CATALOGUE}
    sans = [(ou, g) for ou, g in relever() if g not in connus]
    assert not sans, f"{len(sans)} message(s) sans anglais dans textes_en.py : {sans[:15]}"


def test_catalogue():
    assert len({fr for fr, _ in CATALOGUE}) == len(CATALOGUE), "message en double"
    for fr, en in CATALOGUE:
        assert fr.count("{}") == en.count("{}"), fr
        assert fr.strip() and en.strip(), fr
        reste = re.sub(r"\{\}|“[^”]*”|<[^>]*>|§.*|cle-maitre|hors-ligne", "", en)
        assert not re.search(r"[éèêàçùœ]|\b(?:le|les|une|des|du|pas|avec|dans|pour|est|aucune?)\b", reste), en


def test_phrase_entiere():
    """Un message imbriqué est traduit jusqu'au bout ; un message inconnu reste tel quel, jamais à moitié."""
    for fr, en in EXEMPLES:
        assert textes.traduire(fr, "en") == en
        assert textes.traduire(fr, "fr") == fr
    for inconnu in ("phrase que personne n'a écrite", "", None, 12):
        assert textes.traduire(inconnu, "en") == inconnu


@pytest.fixture
def langue():
    from ksocle.admin.routes import LANGUE
    jeton = LANGUE.set("en")
    yield LANGUE
    LANGUE.reset(jeton)


def test_reponse_selon_la_langue(langue):
    fr, en = EXEMPLES[0]
    r = {"id": 1, "erreur": fr, "nom": fr, "liste": [{"erreur": fr, "description": fr}]}
    assert textes.reponse(r, messages.CHAMPS_MOTEUR) == {"id": 1, "erreur": en, "nom": fr,
                                                     "liste": [{"erreur": en, "description": fr}]}
    langue.set("fr")
    assert textes.reponse(r, messages.CHAMPS_MOTEUR) == r


def test_erreur_de_l_api_entierement_traduite(langue):
    """« Device API: ouverture de session … » : le détail suit la langue de la requête, comme le message."""
    messages.installer()
    fr, en = EXEMPLES[0]
    corps = messages.refus(422, "connecteur.x", fr).corps("en")
    assert en in corps["detail"] and fr not in corps["detail"], corps


def test_versions_relues_par_famille():
    """Étape « vérification » : familles écrites par l'exécuteur, toutes connues de la traduction."""
    from app import textes, vagues
    assert textes.traduire("bmc 7.10.70.00, stockage 52.30.0-6115", "en") == "bmc 7.10.70.00, storage 52.30.0-6115"
    assert textes.traduire(", ".join(f"{f} 1.0" for f in vagues.ORDRE_FAMILLES), "en") == \
        "bmc 1.0, cpld 1.0, bios 1.0, storage 1.0, nic 1.0, drive 1.0, power supply 1.0, other 1.0"
    assert textes.traduire("stockage du site B", "en") == "stockage du site B"        # texte saisi : intact
