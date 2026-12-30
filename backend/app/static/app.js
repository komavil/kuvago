// SPDX-License-Identifier: AGPL-3.0-or-later
/* ==========================================================================
   kuvago — interface web (vanilla JS, aucune dépendance externe, CSP script-src 'self').
   Routage par ancre : #/  #/servers?q=&constructeur=&groupe=&tri=  #/server?id=  #/targets?role=&ajout=1
                       #/packages  #/keys  #/matrices  #/matrix?id=  #/plans?etat=  #/plan?id=&onglet=
                       #/plan-new?serveurs=&paquets=  #/settings ; socle : #/ports, #/access, #/system, #/updates,
                       #/security, #/config, #/appbackup, #/alerts, #/audit, #/setup, #/about, #/immuable.
   Accès : au démarrage GET /api/v1/auth/methods → assistant de premier démarrage, connexion ou appli (socle.js) ;
   un 401 en cours de route ramène à la connexion puis à la même ancre.
   Rôles : lecture (consultation, essai à blanc), opérateur (+ relire un serveur, proposer un plan ou un retour arrière,
   arrêter un plan), administrateur (cibles, serveurs, dépôt, clés, matrices, réglages ; valider, lancer, reprendre).
   Rien n'est envoyé à un équipement hors de l'exécution d'un plan validé : aperçu scellé, nom du plan retapé, mot de
   passe ou code TOTP redemandé par le serveur (401 auth.reauth → demande puis nouvel essai).
   Tout texte venu de l'API passe par des nœuds texte (h() → textContent) : jamais d'innerHTML avec des données.
   ========================================================================== */
(() => {
'use strict';

/* ------------------------------------------------------------------ administration commune (socle/socle.js) */
window.SOCLE = {
  appli: 'kuvago',
  accueil: '#/',
  marque: (grand) => `<span class="marque marque-kuvago${grand ? ' marque-lg' : ''}"><img class="logo-s" src="/logo-sombre.svg" alt="" width="${grand ? 44 : 28}" height="${grand ? 44 : 28}"><img class="logo-c" src="/logo-clair.svg" alt="" width="${grand ? 44 : 28}" height="${grand ? 44 : 28}"><span class="product">kuvago</span></span>`,
  get fonctions() {
    return [['vague', 'cnx.f_vagues'], ['matrice', 'cnx.f_compat'], ['maintenance', 'cnx.f_maintenance'], ['sceau', 'cnx.f_validation']]
      .map(([i, k]) => `<svg class="ico" aria-hidden="true"><use href="#i-${i}"/></svg>${esc(t(k))}`);
  },
};

/* ------------------------------------------------------------------ état */
const K = { moi: null, types: null, reglages: null, vue: null, seq: 0, compteurs: null };
const ETATS_PLAN = ['propose', 'valide', 'planifie', 'en_cours', 'pause', 'fini', 'arrete', 'refuse', 'annule'];
const ETAPES = ['controle', 'maintenance', 'envoi', 'installation', 'redemarrage', 'retour', 'verification', 'sortie', 'sante'];
const FAMILLES = ['bmc', 'cpld', 'bios', 'stockage', 'nic', 'disque', 'alimentation', 'autre'];
const CONSTRUCTEURS = ['dell', 'hpe', 'lenovo', 'autre'];
const TYPES_CIBLE = ['redfish', 'vsphere', 'proxmox', 'winrm_hyperv'];
const ICONE_TYPE = { redfish: 'bmc', vsphere: 'vmware', proxmox: 'proxmox', winrm_hyperv: 'hyperv' };
const ICONE_HV = { esxi: 'vmware', proxmox: 'proxmox', hyperv: 'hyperv' };
const ICONE_ETAT = { propose: 'clock', valide: 'sceau', planifie: 'calendar', en_cours: 'refresh', pause: 'pause', fini: 'check', arrete: 'stop', refuse: 'ban', annule: 'x', brouillon: 'edit' };
const ICONE_PS = { attente: 'clock', en_cours: 'refresh', fait: 'check', echec: 'alert', saute: 'chev-r' };
const ICONE_EE = { attente: null, encours: 'refresh', fait: 'check', sans_objet: 'chev-r', echec: 'x' };
const PAGE = 50;

/* ------------------------------------------------------------------ DOM */
const SVGNS = 'http://www.w3.org/2000/svg';
const PROPS = new Set(['value', 'checked', 'selected', 'disabled', 'hidden', 'type', 'name', 'min', 'max', 'step', 'title', 'rows', 'htmlFor', 'id', 'required', 'readOnly', 'multiple', 'accept', 'maxLength', 'tabIndex', 'open', 'indeterminate']);
function attrs(el, a) {
  if (!a) return;
  for (const [k, v] of Object.entries(a)) {
    if (v === null || v === undefined || v === false) continue;
    if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
    else if (k === 'dataset') Object.assign(el.dataset, v);
    else if (k === 'class') el.setAttribute('class', v);
    else if (PROPS.has(k) && !(el instanceof SVGElement)) el[k] = v;
    else el.setAttribute(k, v === true ? '' : String(v));
  }
}
function ajouter(el, ...kids) {
  for (const k of kids) {
    if (k === null || k === undefined || k === false || k === true) continue;
    if (Array.isArray(k)) ajouter(el, ...k);
    else if (k instanceof Node) el.appendChild(k);
    else el.appendChild(document.createTextNode(String(k)));
  }
}
function h(tag, a, ...kids) { const el = document.createElement(tag); attrs(el, a); ajouter(el, kids); return el; }
function put(el, ...kids) { el.replaceChildren(); ajouter(el, kids); return el; }
function ic(nom, cls = '') {
  const e = document.createElementNS(SVGNS, 'svg');
  e.setAttribute('class', 'ico' + (cls ? ' ' + cls : ''));
  e.setAttribute('aria-hidden', 'true');
  const u = document.createElementNS(SVGNS, 'use');
  u.setAttribute('href', '#i-' + nom);
  e.appendChild(u);
  return e;
}
function bouton(lib, { ico = null, cls = '', onclick = null, type = 'button', titre = null, disabled = false } = {}) {
  return h('button', { class: 'btn' + (cls ? ' ' + cls : ''), type, onclick, title: titre, disabled }, ico ? ic(ico) : null, lib);
}
function carte(titre, icone, corps, { actions = null, flush = false, cls = '' } = {}) {
  return h('section', { class: 'card' + (cls ? ' ' + cls : '') },
    h('div', { class: 'card-head' }, icone ? ic(icone) : null, h('h2', { class: 'card-title' }, titre), actions ? h('div', { class: 'card-actions' }, actions) : null),
    h('div', { class: 'card-body' + (flush ? ' flush' : '') }, corps));
}
function entete(titre, sous = null, actions = null) {
  return h('div', { class: 'ph' }, h('div', { class: 'ph-txt' }, h('h1', null, titre), sous ? h('div', { class: 'sub' }, sous) : null),
    actions ? h('div', { class: 'ph-actions' }, actions) : null);
}
function vide(txt, ico = 'info') { return h('div', { class: 'vide-bloc' }, ic(ico), h('span', null, txt)); }
function videGrand(ico, titre, texte, action = null) { return h('div', { class: 'vide-grand' }, ic(ico), h('h2', null, titre), h('p', null, texte), action); }
function chargement() { return h('div', { class: 'chargement' }, h('span', { class: 'roue' }), t('commun.chargement')); }
function blocErreur(e) { return h('div', { class: 'erreur-carte', role: 'alert' }, ic('alert'), h('span', null, e && e.message ? e.message : String(e))); }
function champ(lib, entree_, aide = null, { id = null } = {}) {
  const i = id || entree_.id || ('c-' + Math.random().toString(36).slice(2, 9));
  entree_.id = i;
  const a = aide ? h('div', { class: 'aide', id: i + '-aide' }, aide) : null;
  if (a) entree_.setAttribute('aria-describedby', i + '-aide');
  return h('div', { class: 'champ' }, h('label', { for: i }, lib), entree_, a);
}
function entree(a = {}) { return h('input', Object.assign({ class: 'input', type: 'text', autocomplete: 'off', spellcheck: 'false' }, a)); }
function choix(options, valeur, a = {}) {
  const e = h('select', Object.assign({ class: 'input' }, a));
  for (const [v, lib] of options) e.appendChild(h('option', { value: String(v), selected: String(v) === String(valeur) }, lib));
  return e;
}
function caseACocher(lib, coche, a = {}) {
  const i = h('input', Object.assign({ type: 'checkbox', checked: !!coche }, a));
  return { el: h('label', { class: 'case' }, i, h('span', null, lib)), input: i };
}
function mono(txt, cls = '') { return h('span', { class: 'mono' + (cls ? ' ' + cls : '') }, txt); }
function aCle(k) { return Object.prototype.hasOwnProperty.call(I18N.fr, k) && Object.prototype.hasOwnProperty.call(I18N.en, k); }
const estAdmin = () => aLeRole('admin');
const estOperateur = () => aLeRole('operator');
const groupes2 = v => String(v || '').toUpperCase().replace(/(.{2})(?=.)/g, '$1:');
const groupes4 = v => String(v || '').toUpperCase().replace(/(.{4})(?=.)/g, '$1 ');
const txt = o => (o && typeof o === 'object' ? (o[LANGUE] || o.fr || o.en || '') : String(o === null || o === undefined ? '' : o));
const courte = e => (e ? groupes2(e).slice(0, 23) + '…' : '—');
const normHex = v => String(v || '').replace(/[^0-9a-fA-F]/g, '').toUpperCase();

/* ------------------------------------------------------------------ libellés */
function libEtat(e) { return aCle('etat.' + e) ? t('etat.' + e) : String(e || '—'); }
function pastilleEtat(e) {
  return h('span', { class: 'pill pl pl-' + (ETATS_PLAN.includes(e) ? e : 'propose') }, ic(ICONE_ETAT[e] || 'clock', e === 'en_cours' ? 'tourne' : ''), libEtat(e));
}
function libPs(e) { return aCle('ps.' + e) ? t('ps.' + e) : String(e || '—'); }
function pastillePs(e) { return h('span', { class: 'pill ps ps-' + (ICONE_PS[e] ? e : 'attente') }, ic(ICONE_PS[e] || 'clock', e === 'en_cours' ? 'tourne' : ''), libPs(e)); }
function libEtape(e) { return aCle('etp.' + e) ? t('etp.' + e) : String(e || '—'); }
function libFamille(f) { return aCle('fam.' + f) ? t('fam.' + f) : String(f || '—'); }
function pastilleFamille(f) { return h('span', { class: 'pill fam fam-' + (FAMILLES.includes(f) ? f : 'autre') }, libFamille(f)); }
function libConstructeur(c) { return aCle('cons.' + c) ? t('cons.' + c) : (c ? String(c) : t('commun.inconnu')); }
function libType(ty) { return aCle('type.' + ty) ? t('type.' + ty) : String(ty || '—'); }
function libHv(p, v) { return p ? (aCle('hv.' + p) ? t('hv.' + p) : p) + (v ? ' ' + v : '') : '—'; }
function libAttente(a) { return aCle('att.' + a) ? t('att.' + a) : t('att.autre'); }
function libVerdict(v) { return aCle('verdict.' + v) ? t('verdict.' + v) : String(v || '—'); }
function pastilleVerdict(v) {
  const cls = { compatible: 'pill-ok', incompatible: 'pill-danger', inconnu: 'pill-warn', sans_objet: '' }[v] || '';
  const i = { compatible: 'check', incompatible: 'ban', inconnu: 'alert', sans_objet: 'chev-r' }[v] || 'info';
  return h('span', { class: 'pill ' + cls }, ic(i), libVerdict(v));
}
function pastilleSignature(sig, cle) {
  if (sig === 'verifiee') return h('span', { class: 'pill pill-ok', title: cle ? groupes4(cle) : null }, ic('shield'), t('sig.verifiee'));
  if (sig === 'embarquee') return h('span', { class: 'pill pill-warn' }, ic('alert'), t('sig.embarquee'));
  if (sig === 'bmc') return h('span', { class: 'pill' }, ic('bmc'), t('sig.bmc'));
  return h('span', { class: 'pill' }, '—');
}
function pastilleSens(s) {
  const cls = { mise_a_jour: 'pill-ok', retrogradation: 'pill-danger', mixte: 'pill-warn', retour: 'pill-warn', a_jour: '' }[s] || '';
  return h('span', { class: 'pill ' + cls }, aCle('sens.' + s) ? t('sens.' + s) : String(s || '—'));
}
function pastilleCible(c) {
  if (!c.actif) return h('span', { class: 'pill' }, ic('ban'), t('commun.inactif'));
  if (c.etat === 'ok') return h('span', { class: 'pill pill-ok' }, ic('check'), t('cible.e_ok'));
  if (c.etat === 'erreur') return h('span', { class: 'pill pill-danger' }, ic('alert'), t('cible.e_erreur'));
  return h('span', { class: 'pill' }, ic('clock'), t('cible.e_jamais'));
}
function pastilleIdentite(c) {
  if (c.verification === 'autorite') return h('span', { class: 'pill pill-ok' }, ic('lock'), t('cible.id_autorite'));
  if (c.empreinte) return h('span', { class: 'pill pill-ok', title: groupes2(c.empreinte) }, ic('lock'), t('cible.id_epingle'));
  return h('span', { class: 'pill pill-warn' }, ic('alert'), t('cible.id_aucune'));
}
/* message d'une clé d'erreur enregistrée (cible, serveur, plan, étape) : err.<clé>, err.connecteur.<cas>, err.<famille> */
function libErreur(cle) {
  if (!cle) return '';
  const p = String(cle).split('.');
  const essais = ['err.' + cle];
  if (p[0] === 'connecteur' && p.length >= 3) essais.push('err.connecteur.' + p[p.length - 1]);
  essais.push('err.' + p[0]);
  for (const k of essais) if (aCle(k)) return t(k);
  return t('err.inconnue');
}

/* ------------------------------------------------------------------ routage */
function lireAncre() {
  const brut = (location.hash || '#/').replace(/^#\/?/, '');
  const [chemin, qs] = brut.split('?');
  return { nom: chemin.replace(/\/$/, ''), params: new URLSearchParams(qs || '') };
}
function ancre(nom, params = {}) {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== '' && v !== null && v !== undefined) q.set(k, v);
  const x = q.toString();
  return '#/' + nom + (x ? '?' + x : '');
}
function remplacerAncre(a) { history.replaceState(null, '', location.pathname + a); }
const ECRANS = {
  '': { fn: ecranTableau, titre: 'nav.tableau' },
  servers: { fn: ecranServeurs, titre: 'nav.serveurs' },
  server: { fn: ecranServeur, titre: 'srv.titre', nav: 'servers' },
  targets: { fn: ecranCibles, titre: 'nav.cibles' },
  packages: { fn: ecranPaquets, titre: 'nav.paquets' },
  keys: { fn: ecranCles, titre: 'nav.cles' },
  matrices: { fn: ecranMatrices, titre: 'nav.matrices' },
  matrix: { fn: ecranMatrice, titre: 'mx.titre', nav: 'matrices' },
  plans: { fn: ecranPlans, titre: 'nav.plans' },
  plan: { fn: ecranPlan, titre: 'pl.titre', nav: 'plans' },
  'plan-new': { fn: ecranNouveauPlan, titre: 'np.titre', nav: 'plans', role: 'operator' },
  settings: { fn: ecranReglages, titre: 'reg.titre', role: 'admin' },
  ports: { fn: ecranPorts, titre: 'adm.ports' },
};
function marquerNav(nom) {
  $$('.sidenav .nav-item').forEach(a => {
    const r = a.dataset.route;
    a.classList.toggle('active', r === nom);
    if (r === nom) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current');
  });
}
async function router() {
  if (document.body.classList.contains('mode-plein')) return;
  const { nom, params } = lireAncre();
  const main = $('#main');
  if (K.vue && K.vue.detruire) { try { K.vue.detruire(); } catch (e) { console.error(e); } }
  K.vue = null;
  const jeton = ++K.seq;
  fermerNavMobile();
  $$('.voile-detail, .detail').forEach(x => x.remove());
  const socle = SOCLE_ECRANS[nom];
  const e = ECRANS[nom];
  if (!e && !socle) { remplacerAncre('#/'); return router(); }
  marquerNav(e && e.nav ? e.nav : nom);
  if ((e && e.role && !aLeRole(e.role)) || (socle && !aLeRole(socle.role))) { remplacerAncre('#/'); return router(); }
  if (!e) {                                             // écran du socle : (conteneur, ctx)
    const node = h('div', { class: 'page socle-page' });
    const ctrl = new AbortController();
    const nettoyages = [];
    let actif = true;
    put(main, node);
    document.title = t(socle.titre) + ' — kuvago';
    K.vue = { detruire() { actif = false; ctrl.abort(); nettoyages.forEach(fn => { try { fn(); } catch (x) { console.error(x); } }); } };
    socle.fn(node, {
      params, signal: ctrl.signal, actif: () => actif, surNettoyage: fn => nettoyages.push(fn),
      intervalle: (fn, ms) => { const id = setInterval(() => { if (actif && !document.hidden) fn(); }, ms); nettoyages.push(() => clearInterval(id)); },
    });
    window.scrollTo(0, 0);
    return;
  }
  const ctrl = new AbortController();
  put(main, h('div', { class: 'page' }, chargement()));
  try {
    const v = await e.fn(params, ctrl.signal);
    if (jeton !== K.seq) { ctrl.abort(); if (v && v.detruire) v.detruire(); return; }
    K.vue = { detruire() { ctrl.abort(); if (v.detruire) v.detruire(); } };
    put(main, v.node);
    document.title = (v.titre || t(e.titre)) + ' — kuvago';
    if (v.monte) v.monte();
    window.scrollTo(0, 0);
  } catch (ex) {
    if (jeton !== K.seq || estAnnulation(ex) || ex.status === 401) return;
    put(main, h('div', { class: 'page' }, entete(t(e.titre)), blocErreur(ex)));
  }
}

/* ------------------------------------------------------------------ onglets ARIA */
let _nOnglets = 0;
function onglets(prefixe, liste, actif, surChoix = () => {}) {
  const pre = `${prefixe}${++_nOnglets}`;
  const barre = h('div', { class: 'k-onglets', role: 'tablist', 'aria-label': t('commun.onglets') });
  const panneaux = {};
  const boutons = liste.map(([id, lib, ico, n, cls]) => {
    const b = h('button', { type: 'button', role: 'tab', id: `${pre}-t-${id}`, 'aria-controls': `${pre}-p-${id}`, 'aria-selected': String(id === actif), tabIndex: id === actif ? 0 : -1, dataset: { onglet: id } },
      ico ? ic(ico) : null, lib, n !== undefined && n !== null ? h('span', { class: 'onglet-n' + (cls ? ' ' + cls : '') }, nf(n)) : null);
    panneaux[id] = h('div', { role: 'tabpanel', id: `${pre}-p-${id}`, 'aria-labelledby': `${pre}-t-${id}`, hidden: id !== actif, tabIndex: 0, class: 'k-panneau' });
    return b;
  });
  ajouter(barre, boutons);
  function choisir(id, focus) {
    boutons.forEach(b => { const on = b.dataset.onglet === id; b.setAttribute('aria-selected', String(on)); b.tabIndex = on ? 0 : -1; if (on && focus) b.focus(); });
    Object.entries(panneaux).forEach(([k, p]) => { p.hidden = k !== id; });
    surChoix(id);
  }
  barre.addEventListener('click', ev => { const b = ev.target.closest('[role=tab]'); if (b) choisir(b.dataset.onglet, false); });
  barre.addEventListener('keydown', ev => {
    const i = boutons.findIndex(b => b === document.activeElement);
    if (i < 0) return;
    let j = null;
    if (ev.key === 'ArrowRight') j = (i + 1) % boutons.length;
    else if (ev.key === 'ArrowLeft') j = (i - 1 + boutons.length) % boutons.length;
    else if (ev.key === 'Home') j = 0;
    else if (ev.key === 'End') j = boutons.length - 1;
    if (j !== null) { ev.preventDefault(); choisir(boutons[j].dataset.onglet, true); }
  });
  return { barre, panneaux, choisir };
}
function segments(liste, actif, vers) {
  return h('div', { class: 'seg', role: 'group' }, liste.map(([v, lib, n]) => h('a', { class: 'seg-a' + (String(v) === String(actif) ? ' on' : ''), href: vers(v), 'aria-current': String(v) === String(actif) ? 'true' : null },
    lib, n !== undefined && n !== null ? h('span', { class: 'seg-n' }, nf(n)) : null)));
}

/* ------------------------------------------------------------------ fenêtres, envois */
function fenetre(titre, { large = false } = {}) { return dialogue({ titre, large }); }
function erreurForm() { return h('div', { class: 'form-erreur', role: 'alert' }); }
async function envoyer(btn, zoneErr, fn) {
  zoneErr.textContent = '';
  btn.disabled = true;
  try { return await fn(); }
  catch (e) { if (!estAnnulation(e)) zoneErr.textContent = e.message; return undefined; }
  finally { btn.disabled = false; }
}
/* ré-authentification d'un compte OIDC (401 auth.reauth_oidc) : fenêtre à part chez le fournisseur (prompt=login,
   POST /api/v1/auth/reauth/oidc), suivi par GET toutes les 1,5 s (au plus 5 min, arrêt à la fermeture du dialogue).
   Résout true quand le serveur a la preuve (valable 5 min, un seul geste), false si le dialogue est fermé avant. */
const REAUTH_OIDC = '/api/v1/auth/reauth/oidc';
function demanderReauthOidc() {
  return new Promise(res => {
    let confirme = false, minuterie = null, limite = 0, fourn = null, ouvert = true;
    const arreter = () => { if (minuterie) clearInterval(minuterie); minuterie = null; };
    const dl = dialogue({ titre: t('reoidc.titre'), surFermer: () => { ouvert = false; arreter(); res(confirme); } });
    const etat = h('div', { class: 'reoidc-etat', role: 'status', 'aria-live': 'polite' });
    const err = erreurForm();
    const bt = h('button', { class: 'btn btn-primary', type: 'button' }, ic('link'), t('reoidc.confirmer'));
    const echec = (...kids) => { arreter(); etat.replaceChildren(); put(err, ...kids); bt.disabled = false; put(bt, ic('refresh'), t('reoidc.recommencer')); bt.focus(); };
    async function suivre() {
      if (!ouvert) return;
      if (Date.now() > limite) { echec(t('reoidc.expire')); return; }
      let r;
      try { r = await api(REAUTH_OIDC); } catch (e) { if (ouvert) echec(e.message); return; }
      if (!ouvert) return;
      if (r && r.confirme) {
        arreter(); confirme = true;
        put(etat, h('span', { class: 'ok-txt' }, ic('check'), ' ', t('reoidc.confirme')));
        setTimeout(() => dl.fermer(), 400);
      } else if (r && r.echec) echec(r.detail || libErreur(r.echec));
      else if (fourn && fourn.closed) {
        fourn = null; bt.disabled = false; put(bt, ic('refresh'), t('reoidc.recommencer'));
        put(etat, h('div', { class: 'chargement' }, h('span', { class: 'roue' }), t('reoidc.fenetre_fermee')));
      }
    }
    bt.addEventListener('click', async () => {
      err.replaceChildren(); arreter();
      // fenêtre ouverte dans le geste de l'utilisateur (sinon bloquée), sans lien vers cette page (opener coupé)
      fourn = window.open('', 'kuvago-reauth-oidc', 'popup,width=560,height=720');
      if (fourn) { try { fourn.opener = null; } catch (x) { /* fenêtre déjà ailleurs */ } }
      bt.disabled = true;
      put(etat, h('div', { class: 'chargement' }, h('span', { class: 'roue' }), t('reoidc.attente')));
      let url;
      try { url = (await api(REAUTH_OIDC, { method: 'POST', body: {} })).url; }
      catch (e) { if (fourn) fourn.close(); if (ouvert) echec(e.message); return; }
      if (!ouvert) { if (fourn) fourn.close(); return; }
      if (fourn && !fourn.closed) fourn.location.href = url;
      else {
        fourn = null;
        echec(h('span', null, t('reoidc.bloquee'), ' '), h('a', { href: url, target: '_blank', rel: 'noopener noreferrer' }, t('reoidc.lien')));
        put(etat, h('div', { class: 'chargement' }, h('span', { class: 'roue' }), t('reoidc.attente')));
        bt.disabled = false;
      }
      limite = Date.now() + 5 * 60 * 1000;
      minuterie = setInterval(suivre, 1500);
    });
    put(dl.el, h('div', { class: 'form-pile' }, h('p', { class: 'dlg-texte' }, t('reoidc.texte')), h('p', { class: 'aide' }, t('reoidc.aide')), etat, err,
      h('div', { class: 'btn-ligne' }, bouton(t('commun.annuler'), { cls: 'btn-ghost', onclick: () => dl.fermer() }), bt)));
    setTimeout(() => bt.focus(), 30);
  });
}
/* geste sensible : le serveur peut demander le mot de passe ou un code TOTP (401 auth.reauth), ou une confirmation
   chez le fournisseur d'identité pour un compte OIDC (401 auth.reauth_oidc), puis le geste est rejoué */
async function avecReauthKv(appel) {
  const annule = () => { const a = new Error(t('commun.annule')); a.name = 'AbortError'; return a; };
  try { return await appel(null); }
  catch (e) {
    if (e.cle === 'auth.reauth_oidc') {
      if (!await demanderReauthOidc()) throw annule();
      return appel(null);
    }
    if (e.cle !== 'auth.reauth') throw e;
    const v = await demanderReauth();
    if (v === null) throw annule();
    return appel(v);
  }
}
/* envoi d'un fichier en flux (corps brut) avec suivi de progression : XMLHttpRequest, mêmes en-têtes que api() */
function envoyerFichier(chemin, fichier, surProgres) {
  return new Promise((res, rej) => {
    const x = new XMLHttpRequest();
    x.open('POST', chemin);
    x.withCredentials = true;
    x.setRequestHeader('Accept', 'application/json');
    x.setRequestHeader('X-Langue', LANGUE);
    x.setRequestHeader('X-Requested-With', 'kuvago');
    x.setRequestHeader('Content-Type', 'application/octet-stream');
    x.upload.addEventListener('progress', ev => { if (ev.lengthComputable && surProgres) surProgres(ev.loaded, ev.total); });
    x.addEventListener('load', () => {
      let data = null;
      try { data = JSON.parse(x.responseText); } catch (e) { data = null; }
      if (x.status >= 200 && x.status < 300) { res(data); return; }
      const cle = data && data.key ? data.key : null;
      if (x.status === 401 && (!cle || cle === 'auth.requis')) { window.KUVAGO.sessionPerdue(); rej(new ErreurApi(t('api.session'), 401, cle)); return; }
      rej(new ErreurApi(texteDetail(data, x.status), x.status, cle, data));
    });
    x.addEventListener('error', () => rej(new ErreurApi(t('api.injoignable'), 0)));
    x.addEventListener('abort', () => { const a = new Error(t('commun.annule')); a.name = 'AbortError'; rej(a); });
    x.send(fichier);
  });
}
function ligneCliquable(href, cellules, cls = '') {
  const tr = h('tr', { class: 'clic' + (cls ? ' ' + cls : '') }, cellules);
  tr.addEventListener('click', ev => { if (!ev.target.closest('a, button, input, select, label')) location.hash = href; });
  return tr;
}
function enTeteTri(colonnes, tri, aller) {
  const sens = tri.startsWith('-') ? -1 : 1, triCle = tri.replace(/^-/, '');
  return h('thead', null, h('tr', null, colonnes.map(([lib, cle, cls]) => {
    if (!cle) return h('th', { scope: 'col', class: cls || null }, lib);
    const on = triCle === cle;
    return h('th', { scope: 'col', class: 'tri' + (cls ? ' ' + cls : ''), 'aria-sort': on ? (sens > 0 ? 'ascending' : 'descending') : 'none' },
      h('button', { type: 'button', class: 'tri-btn', onclick: () => aller({ tri: on && sens > 0 ? '-' + cle : cle, page: '' }) }, lib, on ? h('span', { class: 'sens', 'aria-hidden': 'true' }, sens > 0 ? '▲' : '▼') : null));
  })));
}
function pagination(total, page, aller) {
  const pages = Math.max(1, Math.ceil(total / PAGE));
  if (pages <= 1) return null;
  return h('div', { class: 'pagination' },
    h('span', { class: 'faible' }, t('liste.plage', { a: nf(page * PAGE + 1), b: nf(Math.min(total, (page + 1) * PAGE)), n: nf(total) })),
    h('span', { class: 'spacer' }),
    bouton(t('commun.precedent'), { ico: 'chev-l', cls: 'btn-sm btn-ghost', disabled: page <= 0, onclick: () => aller({ page: page - 1 || '' }) }),
    h('span', { class: 'page-n' }, t('liste.page', { p: nf(page + 1), n: nf(pages) })),
    bouton(t('commun.suivant'), { cls: 'btn-sm btn-ghost', disabled: page + 1 >= pages, onclick: () => aller({ page: page + 1 }) }));
}
function champRecherche(id, valeur, lib, surEntree) {
  const i = entree({ type: 'search', value: valeur, 'aria-label': lib, class: 'input input-rech', id });
  const groupe = h('div', { class: 'rech-groupe' + (valeur ? ' rempli' : '') }, ic('search'), i, h('label', { class: 'indice', for: id }, lib));
  i.addEventListener('keydown', ev => { if (ev.key === 'Enter') surEntree(i.value.trim()); });
  i.addEventListener('input', () => groupe.classList.toggle('rempli', !!i.value));
  return { el: groupe, input: i };
}
/* empreinte SHA-256 lisible : coupure seulement entre deux octets */
function empreinteGrande(hex) {
  return h('code', { class: 'empreinte-grande' }, groupes2(hex).split(':').flatMap((g, i) => (i ? [':', h('wbr'), g] : [g])));
}
function shaCourt(sha) {
  return h('span', { class: 'sha' }, h('code', { class: 'mono', title: sha }, String(sha || '').slice(0, 12) + '…'),
    h('button', { type: 'button', class: 'btn btn-sm btn-ghost btn-ico', title: t('commun.copier'), 'aria-label': t('pq.copier_sha'), onclick: () => copier(sha) }, ic('copy')));
}

/* ------------------------------------------------------------------ données partagées */
async function types() {
  if (!K.types) K.types = await api('/api/v1/types');
  return K.types;
}
async function reglagesLus() {
  try { K.reglages = await api('/api/v1/settings'); } catch (e) { if (!K.reglages) K.reglages = null; }
  return K.reglages;
}
function majCompteurs(plans, d) {
  if (plans) {
    const n = e => plans.filter(p => p.etat === e).length;
    const pause = n('pause'), cours = n('en_cours'), prop = n('propose');
    const al = $('#tb-alerte');
    al.hidden = !pause;
    $('#tb-alerte-n').textContent = pause ? nf(pause) : '';
    al.title = t('tb.pause', { n: nf(pause) }); al.setAttribute('aria-label', t('tb.pause', { n: nf(pause) }));
    const ec = $('#tb-encours');
    ec.hidden = !cours;
    $('#tb-encours-n').textContent = cours ? nf(cours) : '';
    ec.title = t('tb.encours', { n: nf(cours) }); ec.setAttribute('aria-label', t('tb.encours', { n: nf(cours) }));
    const np = $('#nav-n-plans');
    np.textContent = prop ? nf(prop) : '';
    np.title = prop ? t('nav.plans_attente', { n: nf(prop) }) : '';
  }
  if (d) {
    const serveursRetard = new Set((d.en_retard || []).map(x => x.serveur_id)).size;
    const nr = $('#nav-n-retard');
    nr.textContent = serveursRetard ? nf(serveursRetard) : '';
    nr.title = serveursRetard ? t('nav.retard', { n: nf(serveursRetard) }) : '';
    $('#nav-n-paquets').textContent = d.totaux && d.totaux.paquets ? nf(d.totaux.paquets) : '';
    const pb = (d.problemes || []).find(p => p.code === 'cibles_erreur' || p.code === 'identite');
    const ko = (d.problemes || []).filter(p => p.code === 'cibles_erreur' || p.code === 'identite').reduce((s, p) => s + (p.params.n || 0), 0);
    const el = $('#nav-n-cibles');
    el.textContent = ko ? nf(ko) : '';
    el.title = pb ? t('nav.cibles_ko', { n: nf(ko) }) : '';
  }
}
async function rafraichirCompteurs() {
  try {
    const [plans, d] = await Promise.all([api('/api/v1/plans'), api('/api/v1/dashboard')]);
    majCompteurs(plans, d);
  } catch (e) { /* hors session : ignoré */ }
}

/* ================================================================== 1. Tableau de bord (#/) */
async function ecranTableau(params, signal) {
  const [d, plans] = await Promise.all([api('/api/v1/dashboard', { signal }), api('/api/v1/plans', { signal })]);
  majCompteurs(plans, d);
  const tot = d.totaux || {};
  const retard = d.en_retard || [];
  const srvRetard = new Set(retard.map(x => x.serveur_id));
  const actions = [];
  if (estOperateur()) actions.push(h('a', { class: 'btn btn-primary', href: '#/plan-new' }, ic('plus'), t('pl.nouveau')));
  const page = h('div', { class: 'page tableau' }, entete(t('nav.tableau'), t('db.resume', { s: nf(tot.serveurs || 0), c: nf(tot.cibles || 0), p: nf(tot.paquets || 0) }), actions));
  if (!tot.serveurs && !tot.cibles) {
    page.append(h('section', { class: 'card' }, h('div', { class: 'card-body' }, videGrand('serveur', t('db.vide_titre'), t('db.vide_texte'),
      estAdmin() ? h('a', { class: 'btn btn-primary', href: '#/targets?ajout=1' }, ic('plus'), t('cible.ajouter')) : null))));
    return { node: page };
  }
  // problèmes signalés par le serveur (mêmes que la page Alertes)
  for (const p of d.problemes || []) {
    const cls = p.niveau === 'danger' ? 'note-danger' : p.niveau === 'warn' ? 'note-warn' : '';
    const vers = { cibles_erreur: '#/targets', identite: '#/targets', plans_arretes: '#/plans?etat=arrete', plans_pause: '#/plans?etat=pause', a_valider: '#/plans?etat=propose' }[p.code] || '#/plans';
    page.append(h('div', { class: 'note note-bandeau ' + cls }, ic(p.niveau === 'danger' ? 'octo' : p.niveau === 'warn' ? 'alert' : 'info'),
      h('span', null, h('b', null, t('pb.' + p.code, p.params || {})), ' ', h('a', { href: vers }, t('db.voir')))));
  }
  const nEnCours = plans.filter(p => p.etat === 'en_cours').length;
  const nPause = plans.filter(p => p.etat === 'pause').length;
  const kpi = (href, ico, lib, big, sub, cls = '') => h('a', { class: 'kpi kpi-lien ' + cls, href }, h('div', { class: 'top' }, ic(ico), lib), h('div', { class: 'big' }, big), h('div', { class: 'sub' }, sub));
  page.append(h('div', { class: 'kpi-row kpi-db' },
    kpi('#/servers', 'serveur', t('db.k_serveurs'), nf(tot.serveurs || 0), t('db.k_serveurs_sub', { c: nf(tot.composants || 0) })),
    kpi('#/servers?retard=1', 'puce', t('db.k_retard'), nf(retard.length), t('db.k_retard_sub', { n: nf(srvRetard.size) }), retard.length ? 'kpi-warn' : 'kpi-ok'),
    kpi('#/plans?etat=en_cours', 'vague', t('db.k_encours'), nf(nEnCours), t('db.k_encours_sub', { n: nf(nPause) }), nPause ? 'kpi-warn' : ''),
    kpi('#/plans?etat=propose', 'sceau', t('db.k_valider'), nf(tot.a_valider || 0), t('db.k_valider_sub'), tot.a_valider ? 'kpi-att' : ''),
    kpi('#/packages', 'paquet', t('db.k_depot'), nf(tot.paquets || 0), t('db.k_depot_sub', { m: nf(tot.matrices || 0) }))));

  // composants en retard | plans récents
  const parPaquet = {};
  for (const x of retard) (parPaquet[x.paquet] = parPaquet[x.paquet] || new Set()).add(x.serveur_id);
  const lienPlan = estOperateur() && retard.length ? h('a', { class: 'btn btn-sm btn-primary', href: ancre('plan-new', { serveurs: [...srvRetard].join(','), paquets: Object.keys(parPaquet).join(',') }) }, ic('vague'), t('db.preparer')) : null;
  const tRetard = retard.length ? h('div', { class: 'tbl-wrap' }, h('table', { class: 'tbl tbl-retard' }, h('caption', { class: 'sr-only' }, t('db.retard')),
    h('thead', null, h('tr', null, [t('col.serveur'), t('col.composant'), t('col.famille'), t('col.versions')].map(x => h('th', { scope: 'col' }, x)))),
    h('tbody', null, retard.slice(0, 12).map(x => ligneCliquable(ancre('server', { id: x.serveur_id }), [
      h('td', { class: 'td-nom' }, h('a', { href: ancre('server', { id: x.serveur_id }) }, x.serveur)),
      h('td', null, x.composant), h('td', null, pastilleFamille(x.famille)),
      h('td', { class: 'nowrap' }, mono(x.actuelle), ' ', ic('fleche', 'faible'), ' ', h('b', { class: 'mono ok-txt' }, x.disponible))]))))) : vide(t('db.aucun_retard'), 'check');
  const recents = plans.slice(0, 8);
  const lPlans = recents.length ? h('ul', { class: 'liste-plans' }, recents.map(p => h('li', null,
    pastilleEtat(p.etat), h('span', { class: 'lp-txt' }, h('a', { class: 'lp-nom', href: ancre('plan', { id: p.id }) }, p.nom),
      p.attente ? h('span', { class: 'warn-txt petit' }, libAttente(p.attente)) : null),
    h('span', { class: 'faible petit nowrap' }, relatif(p.modifie))))) : vide(t('db.aucun_plan'), 'vague');
  page.append(h('div', { class: 'grille grille-db' },
    carte(t('db.retard'), 'puce', [tRetard, retard.length > 12 ? h('p', { class: 'aide note-bas' }, t('db.retard_plus', { n: nf(retard.length - 12) })) : null], { flush: !!retard.length, actions: lienPlan }),
    carte(t('db.plans'), 'vague', lPlans, { actions: h('a', { class: 'btn btn-sm', href: '#/plans' }, t('db.voir_tout')) })));

  // répartitions | sauvegarde
  const barres = (liste, lib, cle) => {
    const max = Math.max(1, ...liste.map(x => x.n));
    if (!liste.length) return vide(t('db.rien'), 'info');
    return h('ul', { class: 'barres' }, [...liste].sort((a, b) => b.n - a.n).map(x => {
      const b = h('span', { class: 'br-plein' });
      b.style.setProperty('--w', `${Math.max(3, Math.round(100 * x.n / max))}%`);
      return h('li', null, h('span', { class: 'br-lib' }, lib(x[cle])), h('span', { class: 'br-barre', 'aria-hidden': 'true' }, b), h('span', { class: 'br-n' }, nf(x.n)));
    }));
  };
  const tuileSauv = h('div');
  tuileSauv.innerHTML = htmlTuileSauvegarde();                 // HTML du socle (libellés échappés)
  page.append(h('div', { class: 'grille grille-db3' },
    carte(t('db.constructeurs'), 'serveur', barres(d.constructeurs || [], libConstructeur, 'constructeur')),
    carte(t('db.familles'), 'puce', barres(d.familles || [], libFamille, 'famille')),
    tuileSauv.firstElementChild));
  return { node: page, monte: () => remplirTuileSauvegarde($('[data-tuile-sauvegarde]', page), signal) };
}

/* ================================================================== 2. Serveurs (#/servers, #/server?id=) */
async function ecranServeurs(params, signal) {
  const f = { q: params.get('q') || '', constructeur: params.get('constructeur') || '', groupe: params.get('groupe') || '', retard: params.get('retard') || '', tri: params.get('tri') || 'groupe', page: Math.max(0, Number(params.get('page') || 0)) };
  const [serveurs, cibles, d] = await Promise.all([api('/api/v1/servers', { signal }), api('/api/v1/targets', { signal }), api('/api/v1/dashboard', { signal })]);
  majCompteurs(null, d);
  const parId = Object.fromEntries(cibles.map(c => [c.id, c]));
  const retard = {};
  for (const x of d.en_retard || []) retard[x.serveur_id] = (retard[x.serveur_id] || 0) + 1;
  const groupesL = [...new Set(serveurs.map(s => s.groupe).filter(Boolean))].sort();
  const aller = chg => { location.hash = ancre('servers', Object.assign({ q: f.q, constructeur: f.constructeur, groupe: f.groupe, retard: f.retard, tri: f.tri === 'groupe' ? '' : f.tri }, chg)); };
  const q = f.q.toLowerCase();
  let liste = serveurs.filter(s => (!q || [s.nom, s.modele, s.serie, s.groupe, s.noeud, (parId[s.bmc_id] || {}).hote].some(v => String(v || '').toLowerCase().includes(q)))
    && (!f.constructeur || s.constructeur === f.constructeur) && (!f.groupe || s.groupe === f.groupe) && (!f.retard || retard[s.id]));
  const sens = f.tri.startsWith('-') ? -1 : 1, cle = f.tri.replace(/^-/, '');
  const val = s => (cle === 'nom' ? s.nom : cle === 'modele' ? `${s.constructeur} ${s.modele}` : cle === 'inventaire' ? (s.dernier_inventaire || 0) : cle === 'retard' ? (retard[s.id] || 0) : `${s.groupe || '~'} ${s.nom}`);
  liste.sort((a, b) => { const x = val(a), y = val(b); return (x < y ? -1 : x > y ? 1 : 0) * sens; });
  const total = liste.length;
  liste = liste.slice(f.page * PAGE, (f.page + 1) * PAGE);

  const rech = champRecherche('sv-q', f.q, t('srv.recherche'), v => aller({ q: v, page: '' }));
  const sCons = choix([['', t('srv.tous_constructeurs')], ...CONSTRUCTEURS.map(c => [c, libConstructeur(c)])], f.constructeur, { 'aria-label': t('col.constructeur') });
  sCons.addEventListener('change', () => aller({ constructeur: sCons.value, page: '' }));
  const sGrp = choix([['', t('srv.tous_groupes')], ...groupesL.map(g => [g, g])], f.groupe, { 'aria-label': t('col.groupe') });
  sGrp.addEventListener('change', () => aller({ groupe: sGrp.value, page: '' }));
  const cRet = caseACocher(t('srv.seulement_retard'), !!f.retard);
  cRet.input.addEventListener('change', () => aller({ retard: cRet.input.checked ? '1' : '', page: '' }));
  const filtres = f.q || f.constructeur || f.groupe || f.retard;
  const outils = h('div', { class: 'barre-outils filtres' }, rech.el, sCons, sGrp, cRet.el, filtres ? h('a', { class: 'btn btn-ghost btn-sm', href: '#/servers' }, ic('x'), t('commun.effacer_filtres')) : null);
  const colonnes = [[t('col.serveur'), 'nom'], [t('col.materiel'), 'modele'], [t('col.bmc')], [t('col.hyperviseur')], [t('col.groupe'), 'groupe'], [t('col.retard'), 'retard', 'num'], [t('col.inventaire'), 'inventaire'], [h('span', { class: 'sr-only' }, t('col.actions'))]];
  const lignes = liste.map(s => {
    const b = parId[s.bmc_id] || {}, hv = parId[s.hyperviseur_id];
    return ligneCliquable(ancre('server', { id: s.id }), [
      h('td', { class: 'td-nom' }, h('a', { href: ancre('server', { id: s.id }) }, s.nom), s.actif ? null : h('div', { class: 'faible petit' }, t('commun.inactif'))),
      h('td', null, h('div', null, libConstructeur(s.constructeur)), h('div', { class: 'faible petit' }, s.modele || '—')),
      h('td', null, h('div', { class: 'mono petit' }, b.hote || '—'), h('div', { class: 'faible petit' }, s.bmc_modele || libType('redfish'))),
      h('td', null, hv ? [h('div', { class: 'nowrap' }, ic(ICONE_HV[s.hyperviseur_produit] || ICONE_TYPE[hv.type] || 'autre', 'ico-sm'), ' ', libHv(s.hyperviseur_produit, s.hyperviseur_version) === '—' ? libType(hv.type) : libHv(s.hyperviseur_produit, s.hyperviseur_version)), h('div', { class: 'faible petit mono' }, s.noeud || '—')] : h('span', { class: 'faible' }, t('srv.sans_hv'))),
      h('td', null, s.groupe ? h('span', { class: 'pill pill-grp' }, ic('cluster'), s.groupe) : h('span', { class: 'faible' }, '—')),
      h('td', { class: 'num' }, retard[s.id] ? h('a', { class: 'compte-retard', href: ancre('server', { id: s.id }) }, nf(retard[s.id])) : h('span', { class: 'faible' }, '0')),
      h('td', null, h('span', { class: 'nowrap' }, s.dernier_inventaire ? relatif(s.dernier_inventaire) : t('srv.jamais_lu')),
        s.etat === 'erreur' ? h('div', { class: 'danger-txt petit erreur-cible', title: s.erreur || '' }, libErreur(s.erreur_cle)) : null),
      h('td', { class: 'td-actions' }, actionsServeur(s, cibles))]);
  });
  const corps = serveurs.length ? [h('div', { class: 'tbl-wrap' }, h('table', { class: 'tbl tbl-serveurs' }, h('caption', { class: 'sr-only' }, t('nav.serveurs')),
    enTeteTri(colonnes, f.tri, aller), h('tbody', null, lignes.length ? lignes : h('tr', null, h('td', { class: 'vide', colspan: '8' }, t('srv.aucun_filtre')))))), pagination(total, f.page, aller)]
    : videGrand('serveur', t('srv.vide_titre'), t('srv.vide_texte'), estAdmin() ? bouton(t('srv.ajouter'), { ico: 'plus', cls: 'btn-primary', onclick: () => dialogueServeur(null, cibles) }) : null);
  const actions = estAdmin() ? [bouton(t('srv.ajouter'), { ico: 'plus', cls: 'btn-primary', onclick: () => dialogueServeur(null, cibles) })] : null;
  const page = h('div', { class: 'page' }, entete(t('nav.serveurs'), t('srv.sous', { n: nf(serveurs.length), r: nf(Object.keys(retard).length) }), actions),
    h('section', { class: 'card' }, serveurs.length ? h('div', { class: 'card-body' }, outils) : null, h('div', { class: 'card-body flush' }, corps)));
  return { node: page };
}
function actionsServeur(s, cibles) {
  const z = h('div', { class: 'actions-ligne' });
  if (estOperateur()) z.appendChild(h('button', { type: 'button', class: 'btn btn-sm', title: t('srv.relire'), 'aria-label': t('srv.relire_de', { s: s.nom }), onclick: ev => relireServeur(ev.currentTarget, s) }, ic('refresh')));
  if (estAdmin()) {
    z.appendChild(h('button', { type: 'button', class: 'btn btn-sm btn-ghost', title: t('commun.modifier'), 'aria-label': t('srv.modifier_de', { s: s.nom }), onclick: () => dialogueServeur(s, cibles) }, ic('edit')));
    z.appendChild(h('button', { type: 'button', class: 'btn btn-sm btn-ghost btn-danger', title: t('commun.supprimer'), 'aria-label': t('srv.supprimer_de', { s: s.nom }), onclick: () => supprimerServeur(s) }, ic('trash')));
  }
  return z;
}
async function relireServeur(btn, s) {
  btn.disabled = true;
  toast(t('srv.relecture', { s: s.nom }));
  try {
    const r = await api('/api/v1/inventory/' + s.id, { method: 'POST', body: {} });
    toast(t('srv.relu', { s: s.nom, n: nf(r.composants || 0) }) + (r.avertissement ? ' ' + t('srv.relu_avert', { a: r.avertissement }) : ''), !!r.avertissement);
    rafraichirCompteurs(); router();
  } catch (e) { toast(e.message, true); } finally { btn.disabled = false; }
}
async function supprimerServeur(s) {
  if (!await confirmer(t('srv.suppr_titre', { s: s.nom }), t('srv.suppr_texte', { s: s.nom }), t('commun.supprimer'))) return;
  try { await api('/api/v1/servers/' + s.id, { method: 'DELETE' }); toast(t('srv.supprime', { s: s.nom })); location.hash = '#/servers'; router(); }
  catch (e) { toast(e.message, true); }
}
function dialogueServeur(s, cibles) {
  const dl = fenetre(s ? t('srv.modif_titre', { s: s.nom }) : t('srv.ajout_titre'), { large: true });
  const err = erreurForm();
  const bmcs = cibles.filter(c => c.role === 'bmc'), hvs = cibles.filter(c => c.role === 'hyperviseur');
  const iNom = entree({ value: s ? s.nom : '', maxLength: 80, required: true });
  const sBmc = choix([['', t('srv.choisir_bmc')], ...bmcs.map(c => [c.id, `${c.nom} — ${c.hote}`])], s ? s.bmc_id : '');
  const sHv = choix([['', t('srv.aucun_hv')], ...hvs.map(c => [c.id, `${c.nom} — ${libType(c.type)}`])], s && s.hyperviseur_id ? s.hyperviseur_id : '');
  const iNoeud = entree({ value: s ? s.noeud : '', class: 'input mono', maxLength: 253 });
  const iGrp = entree({ value: s ? s.groupe : '', maxLength: 80, list: 'dl-groupes' });
  const taNotes = h('textarea', { class: 'input', rows: 2, maxLength: 2000 }, s ? s.notes : '');
  const cActif = caseACocher(t('srv.actif_lib'), s ? s.actif : true);
  const zNoeud = champ(t('srv.noeud'), iNoeud, t('srv.noeud_aide'));
  const maj = () => { zNoeud.hidden = !sHv.value; };
  sHv.addEventListener('change', maj); maj();
  const bt = h('button', { class: 'btn btn-primary', type: 'submit' }, ic('check'), t(s ? 'commun.enregistrer' : 'srv.ajouter'));
  const form = h('form', { class: 'form-pile', novalidate: true },
    !bmcs.length ? h('div', { class: 'note note-warn' }, ic('alert'), h('span', null, h('b', null, t('srv.pas_de_bmc')), ' ', h('a', { href: '#/targets?ajout=1', onclick: () => dl.fermer() }, t('cible.ajouter')))) : null,
    h('div', { class: 'form-2' }, champ(t('srv.nom'), iNom, t('srv.nom_aide')), champ(t('col.bmc'), sBmc, t('srv.bmc_aide'))),
    h('div', { class: 'form-2' }, champ(t('col.hyperviseur'), sHv, t('srv.hv_aide')), zNoeud),
    h('div', { class: 'form-2' }, champ(t('col.groupe'), iGrp, t('srv.groupe_aide')), h('div', { class: 'champ champ-case' }, cActif.el)),
    h('datalist', { id: 'dl-groupes' }),
    champ(t('srv.notes'), taNotes),
    s ? null : h('div', { class: 'note' }, ic('info'), h('span', null, t('srv.ajout_note'))),
    err, h('div', { class: 'btn-ligne' }, bouton(t('commun.annuler'), { cls: 'btn-ghost', onclick: () => dl.fermer() }), bt));
  api('/api/v1/servers').then(l => { const dlg = $('#dl-groupes', form); [...new Set(l.map(x => x.groupe).filter(Boolean))].forEach(g => dlg.appendChild(h('option', { value: g }))); }).catch(() => {});
  form.addEventListener('submit', ev => {
    ev.preventDefault();
    const corps = { nom: iNom.value.trim(), bmc_id: Number(sBmc.value) || null, hyperviseur_id: Number(sHv.value) || null, noeud: sHv.value ? iNoeud.value.trim() : '', groupe: iGrp.value.trim(), notes: taNotes.value, actif: cActif.input.checked };
    if (!corps.nom) { err.textContent = t('srv.err_nom'); iNom.focus(); return; }
    if (!corps.bmc_id) { err.textContent = t('srv.err_bmc'); sBmc.focus(); return; }
    if (corps.hyperviseur_id && !corps.noeud) { err.textContent = t('srv.err_noeud'); iNoeud.focus(); return; }
    envoyer(bt, err, async () => {
      const r = await api(s ? '/api/v1/servers/' + s.id : '/api/v1/servers', { method: s ? 'PUT' : 'POST', body: corps });
      toast(t(s ? 'srv.modifie' : 'srv.cree', { s: r.nom }));
      dl.fermer();
      if (!s && estOperateur()) { location.hash = ancre('server', { id: r.id }); return; }
      router();
    });
  });
  put(dl.el, form);
  setTimeout(() => iNom.focus(), 30);
}
async function ecranServeur(params, signal) {
  const id = Number(params.get('id'));
  const [s, cibles, d] = await Promise.all([api('/api/v1/servers/' + id, { signal }), api('/api/v1/targets', { signal }), api('/api/v1/dashboard', { signal })]);
  const b = cibles.find(c => c.id === s.bmc_id) || {}, hv = cibles.find(c => c.id === s.hyperviseur_id);
  const dispo = {};
  for (const x of (d.en_retard || []).filter(x => x.serveur_id === s.id)) dispo[x.composant] = x;
  const actions = [];
  if (estOperateur()) actions.push(bouton(t('srv.relire'), { ico: 'refresh', onclick: ev => relireServeur(ev.currentTarget, s) }));
  if (estOperateur() && Object.keys(dispo).length) actions.push(h('a', { class: 'btn btn-primary', href: ancre('plan-new', { serveurs: s.id, paquets: [...new Set(Object.values(dispo).map(x => x.paquet))].join(',') }) }, ic('vague'), t('srv.preparer')));
  if (estAdmin()) actions.push(bouton(t('commun.modifier'), { ico: 'edit', cls: 'btn-ghost', onclick: () => dialogueServeur(s, cibles) }), bouton(t('commun.supprimer'), { ico: 'trash', cls: 'btn-ghost btn-danger', onclick: () => supprimerServeur(s) }));
  const ph = h('div', { class: 'ph ph-pile' }, h('a', { class: 'retour', href: '#/servers' }, ic('chev-l'), t('srv.retour')),
    h('div', { class: 'fiche-ligne' }, h('div', { class: 'fiche-titre' }, ic('serveur', 'ico-titre'), h('h1', null, s.nom), s.actif ? null : h('span', { class: 'pill' }, t('commun.inactif')),
      s.etat === 'erreur' ? h('span', { class: 'pill pill-danger' }, ic('alert'), t('cible.e_erreur')) : null), h('div', { class: 'ph-actions' }, actions)),
    h('div', { class: 'fiche-sous' }, libConstructeur(s.constructeur), ' · ', s.modele || '—', s.groupe ? [' · ', ic('cluster'), ' ', s.groupe] : null,
      ' · ', t('srv.lu', { d: s.dernier_inventaire ? relatif(s.dernier_inventaire) : t('srv.jamais_lu') })));
  const err = s.etat === 'erreur' ? h('div', { class: 'resultat ko', role: 'alert' }, ic('alert'), h('div', null, h('b', null, libErreur(s.erreur_cle)), s.erreur ? h('div', { class: 'petit' }, s.erreur) : null)) : null;
  const comps = s.composants || [];
  const tComp = comps.length ? h('div', { class: 'tbl-wrap' }, h('table', { class: 'tbl tbl-comp' }, h('caption', { class: 'sr-only' }, t('srv.composants')),
    h('thead', null, h('tr', null, [t('col.famille'), t('col.composant'), t('col.version'), t('srv.precedente'), t('srv.disponible'), t('srv.modifiable')].map(x => h('th', { scope: 'col' }, x)))),
    h('tbody', null, comps.map(c => {
      const dsp = dispo[c.nom];
      return h('tr', { class: dsp ? 'retard' : null },
        h('td', null, pastilleFamille(c.famille)),
        h('td', null, h('b', null, c.nom), c.software_id ? h('div', { class: 'faible petit mono' }, t('pq.software_id_lib'), ' ', c.software_id) : null, h('div', { class: 'faible petit mono coupe' }, c.ref.replace(/^.*\//, ''))),
        h('td', null, mono(c.version || '—')),
        h('td', null, c.precedente ? h('span', { class: 'mono', title: t('srv.precedente_aide') }, c.precedente) : h('span', { class: 'faible' }, '—')),
        h('td', null, dsp ? h('a', { class: 'mono ok-txt b', href: '#/packages' }, ic('paquet', 'ico-sm'), ' ', dsp.disponible) : h('span', { class: 'faible' }, '—')),
        h('td', null, c.modifiable ? h('span', { class: 'ok-txt' }, ic('check', 'ico-sm'), ' ', t('commun.oui')) : h('span', { class: 'faible' }, t('commun.non'))));
    })))) : vide(t('srv.aucun_composant'), 'puce');
  const m = s.maj || {};
  const identite = h('dl', { class: 'champs' },
    h('dt', null, t('col.constructeur')), h('dd', null, libConstructeur(s.constructeur)),
    h('dt', null, t('srv.modele')), h('dd', null, s.modele || '—'),
    h('dt', null, t('srv.serie')), h('dd', { class: 'mono' }, s.serie || '—'),
    h('dt', null, t('col.bmc')), h('dd', null, h('div', null, b.nom || '—', ' · ', mono(b.hote || '—')), h('div', { class: 'faible petit' }, s.bmc_modele || '—'), b.id ? pastilleIdentite(b) : null),
    h('dt', null, t('srv.service_maj')), h('dd', null, [m.multipart ? t('srv.m_multipart') : null, m.push ? t('srv.m_push') : null, m.simple_update ? t('srv.m_simple') : null].filter(Boolean).join(' · ') || '—',
      (m.apply_time || []).length ? h('div', { class: 'faible petit' }, t('srv.apply_time', { v: m.apply_time.join(', ') })) : null),
    h('dt', null, t('srv.systeme')), h('dd', { class: 'mono petit coupe' }, s.systeme || '—'));
  const hyp = hv ? h('dl', { class: 'champs' },
    h('dt', null, t('col.hyperviseur')), h('dd', null, ic(ICONE_HV[s.hyperviseur_produit] || ICONE_TYPE[hv.type], 'ico-sm'), ' ', libHv(s.hyperviseur_produit, s.hyperviseur_version) === '—' ? libType(hv.type) : libHv(s.hyperviseur_produit, s.hyperviseur_version)),
    h('dt', null, t('srv.gere_par')), h('dd', null, hv.nom, ' · ', mono(hv.hote + (hv.port ? ':' + hv.port : ''))),
    h('dt', null, t('srv.noeud')), h('dd', { class: 'mono' }, s.noeud || '—'),
    h('dt', null, t('srv.maintenance')), h('dd', null, (s.hyperviseur_etat || {}).autonome ? t('srv.maint_autonome') : aCle('srv.maint_' + (s.hyperviseur_produit || hv.type)) ? t('srv.maint_' + (s.hyperviseur_produit || hv.type)) : t('srv.maint_autre')))
    : h('div', { class: 'note note-warn' }, ic('alert'), h('span', null, h('b', null, t('srv.sans_hv')), ' ', t('srv.sans_hv_texte')));
  const page = h('div', { class: 'page' }, ph, err,
    h('div', { class: 'grille grille-fiche' },
      carte(t('srv.composants'), 'puce', tComp, { flush: !!comps.length, actions: Object.keys(dispo).length ? h('span', { class: 'pill pill-warn' }, ic('alert'), t('srv.n_retard', { n: nf(Object.keys(dispo).length) })) : h('span', { class: 'pill pill-ok' }, ic('check'), t('srv.a_jour')) }),
      h('div', { class: 'pile' }, carte(t('srv.identite'), 'bmc', identite), carte(t('srv.hote'), 'maintenance', hyp), s.notes ? carte(t('srv.notes'), 'file', h('p', { class: 'justif' }, s.notes)) : null)));
  return { node: page, titre: s.nom };
}

/* ================================================================== 3. Cibles (#/targets) */
async function ecranCibles(params, signal) {
  const role = ['bmc', 'hyperviseur'].includes(params.get('role')) ? params.get('role') : '';
  const [cibles, serveurs] = await Promise.all([api('/api/v1/targets', { signal }), api('/api/v1/servers', { signal })]);
  const n = { '': cibles.length, bmc: cibles.filter(c => c.role === 'bmc').length, hyperviseur: cibles.filter(c => c.role === 'hyperviseur').length };
  const vues = cibles.filter(c => !role || c.role === role);
  const lies = id => serveurs.filter(s => s.bmc_id === id || s.hyperviseur_id === id);
  const lignes = vues.map(c => {
    const l = lies(c.id);
    return h('tr', { class: c.actif ? null : 'inactive' },
      h('td', null, pastilleCible(c)),
      h('td', { class: 'td-nom' }, ic(ICONE_TYPE[c.type] || 'autre', 'ico-sm faible'), ' ', h('b', null, c.nom), h('div', { class: 'faible petit' }, libType(c.type))),
      h('td', { class: 'mono nowrap' }, c.hote + (c.port ? ':' + c.port : '')),
      h('td', null, pastilleIdentite(c), h('div', { class: 'faible petit' }, c.identifiants ? t('cible.ident_oui') : h('span', { class: 'warn-txt' }, t('cible.ident_non')))),
      h('td', null, l.length ? l.slice(0, 3).map((s, i) => [i ? ', ' : '', h('a', { href: ancre('server', { id: s.id }) }, s.nom)]) : h('span', { class: 'faible' }, '—'), l.length > 3 ? h('span', { class: 'faible' }, ' ', t('commun.et_n', { n: nf(l.length - 3) })) : null),
      h('td', null, h('span', { class: 'nowrap' }, c.derniere_lecture ? relatif(c.derniere_lecture) : '—'),
        c.etat === 'erreur' ? h('div', { class: 'danger-txt petit erreur-cible', title: c.erreur || '' }, libErreur(c.erreur_cle)) : null),
      h('td', { class: 'td-actions' }, actionsCible(c, l)));
  });
  const table = h('div', { class: 'tbl-wrap' }, h('table', { class: 'tbl tbl-cibles' }, h('caption', { class: 'sr-only' }, t('nav.cibles')),
    h('thead', null, h('tr', null, [t('col.etat'), t('col.cible'), t('col.adresse'), t('col.identite'), t('col.serveurs'), t('col.lecture')].map(x => h('th', { scope: 'col' }, x)), h('th', { scope: 'col' }, h('span', { class: 'sr-only' }, t('col.actions'))))),
    h('tbody', null, lignes.length ? lignes : h('tr', null, h('td', { class: 'vide', colspan: '7' }, t('cible.aucune'))))));
  const corps = cibles.length ? table : videGrand('cible', t('cible.vide_titre'), t('cible.vide_texte'), estAdmin() ? bouton(t('cible.ajouter'), { ico: 'plus', cls: 'btn-primary', onclick: () => assistantCible() }) : null);
  const segs = segments([['', t('cible.toutes'), n['']], ['bmc', t('cible.bmc'), n.bmc], ['hyperviseur', t('cible.hyperviseurs'), n.hyperviseur]], role, v => ancre('targets', { role: v }));
  const actions = estAdmin() ? [bouton(t('cible.ajouter'), { ico: 'plus', cls: 'btn-primary', onclick: () => assistantCible() })] : null;
  const ko = cibles.filter(c => c.etat === 'erreur' && c.actif).length;
  const page = h('div', { class: 'page' }, entete(t('nav.cibles'), t('cible.sous', { n: nf(cibles.length), k: nf(ko) }), actions),
    h('div', { class: 'note note-bandeau' }, ic('lock'), h('span', null, h('b', null, t('cible.principe')), ' ', t('cible.principe_suite'))),
    h('section', { class: 'card' }, cibles.length ? h('div', { class: 'card-body barre-segs' }, segs) : null, h('div', { class: 'card-body flush' }, corps)));
  return { node: page, monte: () => { if (params.get('ajout') === '1' && estAdmin()) { remplacerAncre('#/targets'); assistantCible(); } } };
}
function actionsCible(c, lies) {
  const z = h('div', { class: 'actions-ligne' });
  if (estAdmin()) {
    z.appendChild(h('button', { type: 'button', class: 'btn btn-sm btn-ghost', title: t('commun.modifier'), 'aria-label': t('cible.modifier_de', { c: c.nom }), onclick: () => dialogueModifierCible(c) }, ic('edit')));
    z.appendChild(h('button', { type: 'button', class: 'btn btn-sm btn-ghost btn-danger', title: t('commun.supprimer'), 'aria-label': t('cible.supprimer_de', { c: c.nom }), onclick: () => supprimerCible(c, lies) }, ic('trash')));
  }
  return z;
}
async function supprimerCible(c, lies) {
  if (!await confirmer(t('cible.suppr_titre', { c: c.nom }), t(lies.length ? 'cible.suppr_texte_lies' : 'cible.suppr_texte', { c: c.nom, n: nf(lies.length) }), t('commun.supprimer'))) return;
  try { await api('/api/v1/targets/' + c.id, { method: 'DELETE' }); toast(t('cible.supprimee', { c: c.nom })); router(); }
  catch (e) { toast(e.message, true); }
}
/* relevé puis approbation du certificat TLS présenté : aucun identifiant envoyé */
function blocApprobation(lire) {
  const zone = h('div', { class: 'approbation' });
  const etat = { identite: null };
  const caseOk = caseACocher(t('cible.approuver'), false);
  const bt = bouton(t('cible.relever'), { ico: 'search', cls: 'btn-primary' });
  const res = h('div', { class: 'releve-res', 'aria-live': 'polite' });
  bt.addEventListener('click', async () => {
    etat.identite = null; caseOk.input.checked = false;
    put(res, chargement());
    bt.disabled = true;
    try {
      const f = await lire();
      etat.identite = f;
      const lignes = [[t('cible.sujet'), f.sujet || '—'], [t('cible.noms'), (f.noms || []).join(', ') || '—'], [t('cible.emetteur'), (f.emetteur || '—') + (f.auto_signe ? ' — ' + t('cible.auto_signe') : '')],
        [t('cible.validite'), t('cible.du_au', { d1: fmtDate(f.debut), d2: fmtDate(f.fin) })], [t('cible.version_tls'), f.version_tls || '—']];
      put(res, h('div', { class: 'releve-carte' },
        h('div', { class: 'releve-emp' }, h('span', { class: 'lbl' }, t('cible.empreinte_tls')), empreinteGrande(f.empreinte),
          h('button', { type: 'button', class: 'btn btn-sm btn-ghost', onclick: () => copier(groupes2(f.empreinte)) }, ic('copy'), t('commun.copier'))),
        h('dl', { class: 'champs' }, lignes.map(([k, v]) => [h('dt', null, k), h('dd', null, v)])),
        h('div', { class: 'note note-warn' }, ic('alert'), h('span', null, h('b', null, t('cible.approuver_avert')), ' ', t('cible.approuver_avert_tls'))),
        caseOk.el));
    } catch (e) { put(res, h('div', { class: 'resultat ko', role: 'alert' }, ic('alert'), h('span', null, e.message))); }
    finally { bt.disabled = false; }
  });
  ajouter(zone, h('div', { class: 'btn-ligne btn-ligne-g' }, bt, h('span', { class: 'aide' }, t('cible.relever_aide'))), res);
  return {
    el: zone,
    approuvee: () => (etat.identite && caseOk.input.checked ? etat.identite : null),
    relevee: () => !!etat.identite,
    reinitialiser: () => { etat.identite = null; put(res); },
  };
}
/* identifiants et options selon le type : jeton ou mot de passe (Proxmox), authentification Redfish, WinRM */
function champsIdentifiants(type, existe, options = {}) {
  const z = { el: h('div', { class: 'form-pile' }), lire: () => null, complet: () => true, options: () => ({}) };
  const garde = existe ? t('cible.ident_garde') : null;
  const u = entree({ autocomplete: 'off' }), mdp = entree({ type: 'password', autocomplete: 'new-password' });
  if (type === 'proxmox') {
    const mode = choix([['jeton', t('cible.m_jeton')], ['mdp', t('cible.m_mdp')]], 'jeton');
    const jid = entree({ class: 'input mono' }), jet = entree({ type: 'password', autocomplete: 'new-password', class: 'input mono' });
    const zJ = h('div', { class: 'form-2' }, champ(t('cible.jeton_id'), jid, t('cible.jeton_id_aide')), champ(t('cible.jeton'), jet, garde || t('cible.jeton_aide')));
    const zM = h('div', { class: 'form-2', hidden: true }, champ(t('cible.utilisateur'), u, t('cible.utilisateur_aide_proxmox')), champ(t('cible.mdp'), mdp, garde || t('cible.mdp_aide')));
    mode.addEventListener('change', () => { zJ.hidden = mode.value !== 'jeton'; zM.hidden = mode.value === 'jeton'; });
    ajouter(z.el, champ(t('cible.m_auth'), mode), zJ, zM);
    z.lire = () => (mode.value === 'jeton' ? (jid.value.trim() || jet.value ? { jeton_id: jid.value.trim(), jeton: jet.value } : null) : (u.value.trim() || mdp.value ? { utilisateur: u.value.trim(), mot_de_passe: mdp.value } : null));
    z.complet = () => (mode.value === 'jeton' ? !!(jid.value.trim() && jet.value) : !!(u.value.trim() && mdp.value));
    return z;
  }
  ajouter(z.el, h('div', { class: 'form-2' }, champ(t('cible.utilisateur'), u, t('cible.utilisateur_aide_' + type)), champ(t('cible.mdp'), mdp, garde || t('cible.mdp_aide'))));
  if (type === 'redfish') {
    const sAuth = choix([['session', t('cible.auth_session')], ['basic', t('cible.auth_basic')]], options.auth || 'session');
    ajouter(z.el, champ(t('cible.auth_redfish'), sAuth, t('cible.auth_redfish_aide')));
    z.options = () => ({ auth: sAuth.value });
  }
  if (type === 'winrm_hyperv') {
    const sW = choix([['negotiate', t('cible.w_negotiate')], ['ntlm', 'NTLM'], ['kerberos', 'Kerberos']], options.winrm_auth || 'negotiate');
    ajouter(z.el, champ(t('cible.auth_winrm'), sW, t('cible.auth_winrm_aide')));
    z.options = () => ({ winrm_auth: sW.value });
  }
  z.lire = () => (u.value.trim() || mdp.value ? { utilisateur: u.value.trim(), mot_de_passe: mdp.value } : null);
  z.complet = () => !!(u.value.trim() && mdp.value);
  return z;
}
/* ajout guidé : 1. type → 2. adresse → 3. identité (relever, approuver) → 4. identifiants */
function assistantCible() {
  const dl = fenetre(t('cible.ajout_titre'), { large: true });
  const etat = { etape: 0, type: null, cible: null };
  const frise = h('ol', { class: 'frise' });
  const zone = h('div', { class: 'assistant-zone' });
  put(dl.el, h('div', { class: 'assistant' }, frise, zone));
  const ETAPES_A = ['cible.e_type', 'cible.e_adresse', 'cible.e_identite', 'cible.e_identifiants'];
  const dessinerFrise = () => put(frise, ETAPES_A.map((k, i) => h('li', { class: i === etat.etape ? 'cur' : i < etat.etape ? 'fait' : '', 'aria-current': i === etat.etape ? 'step' : null }, h('span', { class: 'n' }, i < etat.etape ? ic('check') : String(i + 1)), t(k))));
  const portDefaut = ty => (K.types && (K.types.cibles.find(x => x.id === ty) || {}).port) || 443;
  function enTeteType() { return h('div', { class: 'svc-choisi' }, ic(ICONE_TYPE[etat.type]), h('b', null, libType(etat.type)), h('span', { class: 'faible' }, t('type.' + etat.type + '_d'))); }
  function etape1() {
    etat.etape = 0; dessinerFrise();
    const cartes = TYPES_CIBLE.map(x => h('button', { type: 'button', class: 'svc', onclick: () => { etat.type = x; etape2(); } },
      ic(ICONE_TYPE[x]), h('span', { class: 'svc-txt' }, h('b', null, libType(x)), h('span', null, t('type.' + x + '_d'))),
      h('span', { class: 'svc-port mono' }, String(portDefaut(x))),
      h('span', { class: 'pill svc-api ' + (x === 'redfish' ? 'pill-bmc' : 'pill-hv') }, t(x === 'redfish' ? 'cible.role_bmc' : 'cible.role_hv'))));
    put(zone, h('p', { class: 'wiz-lead' }, t('cible.type_lead')), h('div', { class: 'services' }, cartes), h('div', { class: 'btn-ligne' }, bouton(t('commun.annuler'), { cls: 'btn-ghost', onclick: () => dl.fermer() })));
    setTimeout(() => { const b = $('.svc', zone); if (b) b.focus(); }, 30);
  }
  function etape2() {
    etat.etape = 1; dessinerFrise();
    const err = erreurForm();
    const prec = etat.cible || {};
    const iHote = entree({ class: 'input mono', required: true, value: prec.hote || '' });
    const iPort = entree({ type: 'number', min: 1, max: 65535, value: prec.port || portDefaut(etat.type) });
    const iNom = entree({ maxLength: 80, value: prec.nom || '' });
    let nomTouche = !!prec.nom;
    iNom.addEventListener('input', () => { nomTouche = true; });
    iHote.addEventListener('input', () => { if (!nomTouche) iNom.value = iHote.value.trim(); });
    const form = h('form', { class: 'form-pile', novalidate: true }, enTeteType(),
      h('div', { class: 'form-3' }, champ(t('cible.hote'), iHote, t('cible.hote_aide_' + etat.type)), champ(t('cible.port'), iPort, t('cible.port_aide', { p: portDefaut(etat.type) })), champ(t('cible.nom'), iNom, t('cible.nom_aide'))),
      err, h('div', { class: 'btn-ligne' }, bouton(t('commun.precedent'), { ico: 'chev-l', cls: 'btn-ghost', onclick: etape1 }), bouton(t('commun.suivant'), { ico: 'chev-r', cls: 'btn-primary', type: 'submit' })));
    form.addEventListener('submit', ev => {
      ev.preventDefault();
      const hote = iHote.value.trim(), port = iPort.value ? Number(iPort.value) : null;
      if (!/^[A-Za-z0-9:.[\]-]{1,253}$/.test(hote)) { err.textContent = t('cible.err_hote'); iHote.focus(); return; }
      if (port !== null && (!Number.isInteger(port) || port < 1 || port > 65535)) { err.textContent = t('cible.err_port'); iPort.focus(); return; }
      etat.cible = { nom: iNom.value.trim() || hote, type: etat.type, hote, port };
      etape3();
    });
    put(zone, form);
    setTimeout(() => iHote.focus(), 30);
  }
  function etape3() {
    etat.etape = 2; dessinerFrise();
    const c = etat.cible;
    const err = erreurForm();
    const sVerif = choix([['epingle', t('cible.v_epingle_long')], ['autorite', t('cible.v_autorite_long')]], 'epingle');
    const taPem = h('textarea', { class: 'input mono', rows: 4 });
    const zPem = champ(t('cible.autorites_pem'), taPem, t('cible.autorites_pem_aide'));
    const appro = blocApprobation(() => api('/api/v1/targets/read-identity', { method: 'POST', body: c }));
    const maj = () => { zPem.hidden = sVerif.value !== 'autorite'; appro.el.hidden = sVerif.value !== 'epingle'; };
    sVerif.addEventListener('change', maj); maj();
    const form = h('form', { class: 'form-pile', novalidate: true }, enTeteType(),
      h('div', { class: 'cible-resume mono' }, c.hote + (c.port ? ':' + c.port : '')),
      h('p', { class: 'wiz-lead' }, t('cible.identite_lead')),
      champ(t('cible.verification'), sVerif, t('cible.verification_aide')), zPem, appro.el,
      err, h('div', { class: 'btn-ligne' }, bouton(t('commun.precedent'), { ico: 'chev-l', cls: 'btn-ghost', onclick: etape2 }), bouton(t('commun.suivant'), { ico: 'chev-r', cls: 'btn-primary', type: 'submit' })));
    form.addEventListener('submit', ev => {
      ev.preventDefault();
      err.textContent = '';
      delete c.empreinte; delete c.autorites_pem;
      if (sVerif.value === 'autorite') {
        if (!taPem.value.includes('-----BEGIN CERTIFICATE-----')) { err.textContent = t('cible.err_pem'); taPem.focus(); return; }
        c.verification = 'autorite'; c.autorites_pem = taPem.value.trim();
      } else {
        if (!appro.relevee()) { err.textContent = t('cible.err_relever'); return; }
        const id = appro.approuvee();
        if (!id) { err.textContent = t('cible.err_approuver'); return; }
        c.verification = 'epingle'; c.empreinte = id.empreinte;
      }
      etape4();
    });
    put(zone, form);
  }
  function etape4() {
    etat.etape = 3; dessinerFrise();
    const c = etat.cible;
    const err = erreurForm();
    const ids = champsIdentifiants(c.type, false);
    const bt = bouton(t('cible.ajouter'), { ico: 'check', cls: 'btn-primary', type: 'submit' });
    const form = h('form', { class: 'form-pile', novalidate: true }, enTeteType(),
      h('div', { class: 'resultat ok' }, ic('lock'), h('span', null, h('b', null, t('cible.identite_approuvee')), ' ', mono(c.empreinte ? courte(c.empreinte) : t('cible.id_autorite')))),
      h('p', { class: 'wiz-lead' }, t('cible.ident_lead_' + c.type)), ids.el,
      h('div', { class: 'note' }, ic('info'), h('span', null, t('cible.ident_note'))),
      err, h('div', { class: 'btn-ligne' }, bouton(t('commun.precedent'), { ico: 'chev-l', cls: 'btn-ghost', onclick: etape3 }), bt));
    form.addEventListener('submit', ev => {
      ev.preventDefault();
      if (!ids.complet()) { err.textContent = t('cible.err_ident'); return; }
      envoyer(bt, err, async () => {
        const r = await api('/api/v1/targets', { method: 'POST', body: Object.assign({}, c, { identifiants: ids.lire(), options: ids.options() }) });
        put(zone, h('div', { class: 'form-pile' },
          h('div', { class: 'resultat ok' }, ic('check'), h('span', null, h('b', null, t('cible.creee', { c: r.nom })), ' ', t(r.role === 'bmc' ? 'cible.creee_bmc' : 'cible.creee_hv'))),
          h('div', { class: 'btn-ligne' }, bouton(t('cible.autre'), { ico: 'plus', onclick: () => { etat.cible = null; etape1(); } }),
            r.role === 'bmc' ? h('a', { class: 'btn', href: '#/servers', onclick: () => dl.fermer() }, ic('serveur'), t('nav.serveurs')) : null,
            bouton(t('commun.fermer'), { cls: 'btn-primary', onclick: () => { dl.fermer(); router(); } }))));
      });
    });
    put(zone, form);
    setTimeout(() => { const i = $('input', form); if (i) i.focus(); }, 30);
  }
  types().then(etape1, e => put(zone, blocErreur(e)));
}
function dialogueModifierCible(c) {
  const dl = fenetre(t('cible.modif_titre', { c: c.nom }), { large: true });
  const err = erreurForm();
  const iNom = entree({ value: c.nom, maxLength: 80 }), iHote = entree({ value: c.hote || '', class: 'input mono' }), iPort = entree({ type: 'number', min: 1, max: 65535, value: c.port || '' });
  const cActif = caseACocher(t('cible.actif_lib'), c.actif);
  const ids = champsIdentifiants(c.type, c.identifiants, c.options || {});
  const appro = blocApprobation(() => api('/api/v1/targets/read-identity', { method: 'POST', body: { type: c.type, nom: iNom.value.trim() || c.nom, hote: iHote.value.trim(), port: Number(iPort.value) || null } }));
  const zIdent = h('fieldset', { class: 'groupe', hidden: true }, h('legend', null, t('cible.nouvelle_identite')),
    h('div', { class: 'note note-danger' }, ic('alert'), h('b', null, t('cible.ident_effaces'))), appro.el);
  const relire = caseACocher(t('cible.relire_identite'), false);
  const change = () => iHote.value.trim() !== (c.hote || '') || String(Number(iPort.value) || '') !== String(c.port || '');
  const maj = () => { const ch = change() || relire.input.checked; zIdent.hidden = !ch; if (ch) appro.reinitialiser(); };
  iHote.addEventListener('change', maj); iPort.addEventListener('change', maj); relire.input.addEventListener('change', maj);
  const bt = h('button', { class: 'btn btn-primary', type: 'submit' }, ic('check'), t('commun.enregistrer'));
  const form = h('form', { class: 'form-pile', novalidate: true },
    h('div', { class: 'svc-choisi' }, ic(ICONE_TYPE[c.type] || 'autre'), h('b', null, libType(c.type)), pastilleIdentite(c), c.empreinte ? mono(courte(c.empreinte), 'petit faible') : null),
    h('div', { class: 'form-3' }, champ(t('cible.nom'), iNom), champ(t('cible.hote'), iHote), champ(t('cible.port'), iPort)),
    h('div', { class: 'champ champ-case' }, cActif.el),
    h('div', { class: 'note note-warn' }, ic('alert'), h('b', null, t('cible.modif_avert'))),
    relire.el, h('p', { class: 'aide' }, t('cible.relire_aide')), zIdent,
    h('fieldset', { class: 'groupe' }, h('legend', null, t('cible.e_identifiants')), h('p', { class: 'aide' }, c.identifiants ? t('cible.ident_garde_long') : h('span', { class: 'warn-txt' }, t('cible.ident_non'))), ids.el),
    err, h('div', { class: 'btn-ligne' }, bouton(t('commun.annuler'), { cls: 'btn-ghost', onclick: () => dl.fermer() }), bt));
  form.addEventListener('submit', ev => {
    ev.preventDefault();
    const corps = { nom: iNom.value.trim(), hote: iHote.value.trim(), port: Number(iPort.value) || null, actif: cActif.input.checked, options: Object.assign({}, c.options || {}, ids.options()) };
    if (!corps.nom) { err.textContent = t('cible.err_nom'); iNom.focus(); return; }
    if (!zIdent.hidden) {
      const id = appro.approuvee();
      if (!id) { err.textContent = appro.relevee() ? t('cible.err_approuver') : t('cible.err_relever'); return; }
      corps.empreinte = id.empreinte; corps.verification = 'epingle';
    }
    const nouveaux = ids.lire();
    if (nouveaux) { if (!ids.complet()) { err.textContent = t('cible.err_ident'); return; } corps.identifiants = nouveaux; }
    envoyer(bt, err, async () => {
      const r = await api('/api/v1/targets/' + c.id, { method: 'PUT', body: corps });
      dl.fermer();
      // identité réapprouvée : le serveur a effacé les identifiants (liés à l'équipement approuvé), les redemander
      if (!r.identifiants && (corps.empreinte || c.identifiants)) { router(); dialogueIdentifiantsCible(r); return; }
      toast(t('cible.modifiee', { c: r.nom }));
      router();
    });
  });
  put(dl.el, form);
}

/* identifiants redemandés juste après la réapprobation d'une identité (le serveur les a effacés) */
function dialogueIdentifiantsCible(c) {
  const dl = fenetre(t('cible.ident_redemande_titre', { c: c.nom }), { large: true });
  const err = erreurForm();
  const ids = champsIdentifiants(c.type, false, c.options || {});
  const bt = h('button', { class: 'btn btn-primary', type: 'submit' }, ic('check'), t('commun.enregistrer'));
  const form = h('form', { class: 'form-pile', novalidate: true },
    h('div', { class: 'resultat ok' }, ic('lock'), h('span', null, h('b', null, t('cible.identite_approuvee')), ' ', c.empreinte ? mono(courte(c.empreinte)) : null)),
    h('div', { class: 'note note-warn' }, ic('alert'), h('b', null, t('cible.ident_redemande'))),
    h('p', { class: 'wiz-lead' }, t('cible.ident_lead_' + c.type)), ids.el,
    err, h('div', { class: 'btn-ligne' }, bouton(t('cible.plus_tard'), { cls: 'btn-ghost', onclick: () => { dl.fermer(); toast(t('cible.modifiee_sans_ident', { c: c.nom }), true); } }), bt));
  form.addEventListener('submit', ev => {
    ev.preventDefault();
    if (!ids.complet()) { err.textContent = t('cible.err_ident'); return; }
    envoyer(bt, err, async () => {
      const r = await api('/api/v1/targets/' + c.id, { method: 'PUT', body: { nom: c.nom, hote: c.hote, port: c.port, actif: c.actif, options: Object.assign({}, c.options || {}, ids.options()), identifiants: ids.lire() } });
      toast(t('cible.modifiee', { c: r.nom })); dl.fermer(); router();
    });
  });
  put(dl.el, form);
  setTimeout(() => { const i = $('input', form); if (i) i.focus(); }, 30);
}

/* ================================================================== 4. Dépôt de paquets (#/packages) */
async function ecranPaquets(params, signal) {
  const [paquets, reg] = await Promise.all([api('/api/v1/packages', { signal }), reglagesLus(), types()]);
  const lignes = paquets.map(p => h('tr', null,
    h('td', { class: 'td-paquet' }, h('b', { class: 'coupe' }, p.fichier), p.notes ? h('div', { class: 'faible petit' }, p.notes) : null),
    h('td', null, libConstructeur(p.constructeur), h('div', { class: 'faible petit' }, (p.modeles || []).length ? p.modeles.join(', ') : t('pq.tous_modeles'))),
    h('td', null, pastilleFamille(p.famille), (p.software_ids || []).length ? h('div', { class: 'faible petit mono' }, t('pq.software_id_lib'), ' ', p.software_ids.join(', ')) : null),
    h('td', null, h('b', { class: 'mono' }, p.version)),
    h('td', { class: 'num nowrap' }, octets(p.taille)),
    h('td', null, shaCourt(p.sha256), h('div', { class: 'petit ok-txt' }, ic('check', 'ico-sm'), ' ', t('pq.sha_conforme'))),
    h('td', null, pastilleSignature(p.signature, p.signature_cle), p.signature_cle ? h('div', { class: 'faible petit mono', title: groupes4(p.signature_cle) }, groupes4(p.signature_cle).slice(-19)) : null),
    h('td', { class: 'nowrap' }, p.depose_par, h('div', { class: 'faible petit' }, fmtDate(p.cree))),
    h('td', { class: 'td-actions' }, estAdmin() ? h('button', { type: 'button', class: 'btn btn-sm btn-ghost btn-danger', title: t('commun.supprimer'), 'aria-label': t('pq.supprimer_de', { f: p.fichier }), onclick: () => supprimerPaquet(p) }, ic('trash')) : null)));
  const table = h('div', { class: 'tbl-wrap' }, h('table', { class: 'tbl tbl-paquets' }, h('caption', { class: 'sr-only' }, t('nav.paquets')),
    h('thead', null, h('tr', null, [t('col.fichier'), t('col.constructeur'), t('col.famille'), t('col.version'), t('col.taille'), 'SHA-256', t('col.signature'), t('col.depose')].map((x, i) => h('th', { scope: 'col', class: i === 4 ? 'num' : null }, x)), h('th', { scope: 'col' }, h('span', { class: 'sr-only' }, t('col.actions'))))),
    h('tbody', null, lignes)));
  const corps = paquets.length ? table : videGrand('paquet', t('pq.vide_titre'), t('pq.vide_texte'), estAdmin() ? bouton(t('pq.deposer'), { ico: 'upload', cls: 'btn-primary', onclick: () => dialogueDepot() }) : null);
  const embarquee = reg && reg.accepter_signature_embarquee;
  const page = h('div', { class: 'page' }, entete(t('nav.paquets'), t('pq.sous', { n: nf(paquets.length) }), estAdmin() ? [bouton(t('pq.deposer'), { ico: 'upload', cls: 'btn-primary', onclick: () => dialogueDepot() })] : null),
    h('div', { class: 'note note-bandeau' }, ic('shield'), h('span', null, h('b', null, t('pq.principe')), ' ', t(embarquee ? 'pq.principe_embarquee' : 'pq.principe_detachee'))),
    h('section', { class: 'card' }, h('div', { class: 'card-body flush' }, corps)));
  return { node: page };
}
async function supprimerPaquet(p) {
  if (!await confirmer(t('pq.suppr_titre'), t('pq.suppr_texte', { f: p.fichier, v: p.version }), t('commun.supprimer'))) return;
  try { await api('/api/v1/packages/' + p.id, { method: 'DELETE' }); toast(t('pq.supprime', { f: p.fichier })); rafraichirCompteurs(); router(); }
  catch (e) { toast(e.message, true); }
}
function lireTexte(f) { return f.text(); }
async function lireSignature(f) {
  const brut = new Uint8Array(await f.arrayBuffer());
  const debut = new TextDecoder('utf-8', { fatal: false }).decode(brut.slice(0, 64));
  if (debut.includes('-----BEGIN PGP SIGNATURE-----')) return new TextDecoder().decode(brut);
  let s = '';
  for (let i = 0; i < brut.length; i += 8192) s += String.fromCharCode.apply(null, brut.subarray(i, i + 8192));
  return btoa(s);
}
/* dépôt : 1. fichier envoyé en flux (SHA-256 calculée par le serveur), 2. fiche : empreinte publiée, signature, cibles */
function dialogueDepot() {
  const dl = fenetre(t('pq.depot_titre'), { large: true });
  const err = erreurForm();
  const reg = K.reglages || {};
  const fichier = h('input', { type: 'file', class: 'input input-fichier' });
  const sCons = choix(CONSTRUCTEURS.map(c => [c, libConstructeur(c)]), 'dell');
  const sFam = choix(FAMILLES.map(f => [f, libFamille(f)]), 'bios');
  const iVer = entree({ class: 'input mono', maxLength: 64 });
  const iSha = entree({ class: 'input mono', maxLength: 100 });
  const iMod = entree({ maxLength: 2000 });
  const iSw = entree({ class: 'input mono', maxLength: 2000 });
  const sig = h('input', { type: 'file', class: 'input input-fichier', accept: '.sig,.asc,.gpg,.sign' });
  const taNotes = h('textarea', { class: 'input', rows: 2, maxLength: 2000 });
  const prog = h('div', { class: 'progression', hidden: true }, h('div', { class: 'pg-barre' }, h('span', { class: 'pg-plein' })), h('span', { class: 'pg-txt petit' }));
  const bt = h('button', { class: 'btn btn-primary', type: 'submit' }, ic('upload'), t('pq.envoyer'));
  fichier.addEventListener('change', () => {
    const f = fichier.files[0];
    if (!f) return;
    const m = /(\d+(?:[._-]\d+){1,3}[A-Za-z0-9.-]*)/.exec(f.name);
    if (m && !iVer.value) iVer.value = m[1].replace(/\.(exe|bin|fwpkg|zip|uxz|upd)$/i, '');
  });
  const form = h('form', { class: 'form-pile', novalidate: true },
    h('ol', { class: 'etapes-import' },
      h('li', null, h('b', null, t('pq.e1')), h('div', { class: 'form-2' }, champ(t('pq.fichier'), fichier, t('pq.fichier_aide', { max: octets((K.types || {}).taille_max_paquet || 4294967296) })), champ(t('pq.sha_publiee'), iSha, t('pq.sha_publiee_aide')))),
      h('li', null, h('b', null, t('pq.e2')), h('div', { class: 'form-3' }, champ(t('col.constructeur'), sCons), champ(t('col.famille'), sFam, t('pq.famille_aide')), champ(t('col.version'), iVer, t('pq.version_aide'))),
        h('div', { class: 'form-2' }, champ(t('pq.modeles'), iMod, t('pq.modeles_aide')), champ(t('pq.software_ids'), iSw, t('pq.software_ids_aide')))),
      h('li', null, h('b', null, t('pq.e3')), champ(t('pq.signature'), sig, t('pq.signature_aide')),
        reg.accepter_signature_embarquee ? h('div', { class: 'note note-warn' }, ic('alert'), h('span', null, h('b', null, t('pq.embarquee_admise')))) : h('div', { class: 'note' }, ic('shield'), h('span', null, h('b', null, t('pq.detachee_exigee')), ' ', t('pq.detachee_exigee_suite'))))),
    champ(t('pq.notes'), taNotes),
    prog, err, h('div', { class: 'btn-ligne' }, bouton(t('commun.annuler'), { cls: 'btn-ghost', onclick: () => dl.fermer() }), bt));
  form.addEventListener('submit', ev => {
    ev.preventDefault();
    err.textContent = '';
    const f = fichier.files[0];
    const sha = normHex(iSha.value).toLowerCase();
    if (!f) { err.textContent = t('pq.err_fichier'); fichier.focus(); return; }
    if (f.size > ((K.types || {}).taille_max_paquet || 4294967296)) { err.textContent = t('pq.err_taille'); return; }
    if (sha.length !== 64) { err.textContent = t('pq.err_sha'); iSha.focus(); return; }
    if (!iVer.value.trim()) { err.textContent = t('pq.err_version'); iVer.focus(); return; }
    if (!sig.files[0] && !reg.accepter_signature_embarquee) { err.textContent = t('pq.err_signature'); sig.focus(); return; }
    envoyer(bt, err, async () => {
      prog.hidden = false;
      const maj = (a, b) => { $('.pg-plein', prog).style.setProperty('--w', `${Math.round(100 * a / b)}%`); $('.pg-txt', prog).textContent = t('pq.envoi', { a: octets(a), b: octets(b) }); };
      maj(0, f.size);
      let r;
      try { r = await envoyerFichier('/api/v1/uploads', f, maj); }
      catch (e) { prog.hidden = true; throw e; }
      $('.pg-txt', prog).textContent = t('pq.verification');
      const corps = { reception: r.reception, fichier: f.name.slice(0, 200), sha256_attendu: sha, constructeur: sCons.value, famille: sFam.value, version: iVer.value.trim(), modeles: iMod.value, software_ids: iSw.value, notes: taNotes.value };
      if (sig.files[0]) corps.signature = await lireSignature(sig.files[0]);
      let p;
      try { p = await api('/api/v1/packages', { method: 'POST', body: corps }); }
      catch (e) { prog.hidden = true; if (e.cle === 'paquet.empreinte_differente') throw new Error(t('pq.err_sha_diff', { a: r.sha256, b: sha })); throw e; }
      toast(t('pq.depose', { f: p.fichier, v: p.version }));
      dl.fermer(); rafraichirCompteurs(); router();
    });
  });
  put(dl.el, form);
}

/* ================================================================== 5. Clés de signature (#/keys) */
async function ecranCles(params, signal) {
  const cles = await api('/api/v1/keys', { signal });
  const lignes = cles.map(k => h('tr', null,
    h('td', null, libConstructeur(k.constructeur)),
    h('td', { class: 'td-nom' }, h('b', null, k.nom)),
    h('td', null, h('code', { class: 'mono empreinte-ligne' }, groupes4(k.empreinte)), h('button', { type: 'button', class: 'btn btn-sm btn-ghost btn-ico', title: t('commun.copier'), 'aria-label': t('cle.copier'), onclick: () => copier(k.empreinte) }, ic('copy'))),
    h('td', { class: 'nowrap' }, k.ajoutee_par, h('div', { class: 'faible petit' }, fmtDate(k.cree))),
    h('td', { class: 'td-actions' }, estAdmin() ? h('button', { type: 'button', class: 'btn btn-sm btn-ghost btn-danger', title: t('cle.retirer'), 'aria-label': t('cle.retirer_de', { k: k.nom }), onclick: () => retirerCle(k) }, ic('trash')) : null)));
  const table = h('div', { class: 'tbl-wrap' }, h('table', { class: 'tbl tbl-cles' }, h('caption', { class: 'sr-only' }, t('nav.cles')),
    h('thead', null, h('tr', null, [t('col.constructeur'), t('col.nom'), t('col.empreinte'), t('col.ajoutee')].map(x => h('th', { scope: 'col' }, x)), h('th', { scope: 'col' }, h('span', { class: 'sr-only' }, t('col.actions'))))),
    h('tbody', null, lignes)));
  const corps = cles.length ? table : videGrand('key', t('cle.vide_titre'), t('cle.vide_texte'), estAdmin() ? bouton(t('cle.importer'), { ico: 'plus', cls: 'btn-primary', onclick: () => dialogueCle() }) : null);
  return { node: h('div', { class: 'page' }, entete(t('nav.cles'), t('cle.sous', { n: nf(cles.length) }), estAdmin() ? [bouton(t('cle.importer'), { ico: 'plus', cls: 'btn-primary', onclick: () => dialogueCle() })] : null),
    h('div', { class: 'note note-bandeau' }, ic('key'), h('span', null, h('b', null, t('cle.principe')), ' ', t('cle.principe_suite'))),
    h('section', { class: 'card' }, h('div', { class: 'card-body flush' }, corps))) };
}
async function retirerCle(k) {
  if (!await confirmer(t('cle.retirer_titre'), t('cle.retirer_texte', { k: k.nom, e: groupes4(k.empreinte) }), t('cle.retirer'))) return;
  try { await api('/api/v1/keys/' + k.id, { method: 'DELETE' }); toast(t('cle.retiree', { k: k.nom })); router(); }
  catch (e) { toast(e.message, true); }
}
/* import : 1. clé publique lue (rien n'est enregistré), 2. empreinte publiée par le constructeur retapée */
function dialogueCle() {
  const dl = fenetre(t('cle.import_titre'), { large: true });
  const err = erreurForm();
  const sCons = choix(CONSTRUCTEURS.map(c => [c, libConstructeur(c)]), 'dell');
  const ta = h('textarea', { class: 'input mono', rows: 6, spellcheck: false });
  const fic = h('input', { type: 'file', class: 'input input-fichier', accept: '.asc,.txt,.key,.pub,.gpg' });
  fic.addEventListener('change', async () => { if (fic.files[0]) ta.value = await lireTexte(fic.files[0]); });
  const iNom = entree({ maxLength: 120 });
  const iEmp = entree({ class: 'input mono', maxLength: 120 });
  const res = h('div', { 'aria-live': 'polite' });
  const etat = { info: null };
  const btLire = bouton(t('cle.lire'), { ico: 'search' });
  const bt = h('button', { class: 'btn btn-primary', type: 'submit', disabled: true }, ic('check'), t('cle.ajouter'));
  const ok = h('span', { class: 'aide' });
  const comparer = () => {
    const v = normHex(iEmp.value), bon = !!etat.info && v === etat.info.empreinte;
    bt.disabled = !bon;
    ok.textContent = bon ? t('cle.empreinte_ok') : (v && etat.info ? t('cle.empreinte_ko') : '');
    ok.className = 'aide ' + (bon ? 'ok-txt' : v ? 'danger-txt' : '');
    iEmp.setAttribute('aria-invalid', String(!!v && !bon));
  };
  iEmp.addEventListener('input', comparer);
  ta.addEventListener('input', () => { etat.info = null; put(res); comparer(); });
  btLire.addEventListener('click', async () => {
    err.textContent = ''; etat.info = null; put(res, chargement()); btLire.disabled = true;
    try {
      const i = await api('/api/v1/keys/read', { method: 'POST', body: { armure: ta.value } });
      etat.info = i;
      if (!iNom.value) iNom.value = i.uid || '';
      put(res, h('div', { class: 'releve-carte' },
        h('div', { class: 'releve-emp' }, h('span', { class: 'lbl' }, t('cle.empreinte_lue')), h('code', { class: 'empreinte-grande' }, groupes4(i.empreinte))),
        h('dl', { class: 'champs' }, h('dt', null, t('cle.uid')), h('dd', null, i.uid || '—'), h('dt', null, t('cle.algo')), h('dd', null, i.algo || '—'), h('dt', null, t('cle.creee')), h('dd', null, i.creee ? fmtDate(i.creee) : '—')),
        h('div', { class: 'note note-warn' }, ic('alert'), h('span', null, h('b', null, t('cle.comparer')), ' ', t('cle.comparer_suite')))));
      comparer(); iEmp.focus();
    } catch (e) { put(res, h('div', { class: 'resultat ko', role: 'alert' }, ic('alert'), h('span', null, e.message))); }
    finally { btLire.disabled = false; }
  });
  const form = h('form', { class: 'form-pile', novalidate: true },
    h('ol', { class: 'etapes-import' },
      h('li', null, h('b', null, t('cle.e1')), h('div', { class: 'form-2' }, champ(t('col.constructeur'), sCons), champ(t('cle.fichier'), fic, t('cle.fichier_aide'))), champ(t('cle.armure'), ta, t('cle.armure_aide')), h('div', { class: 'btn-ligne btn-ligne-g' }, btLire), res),
      h('li', null, h('b', null, t('cle.e2')), champ(t('cle.retaper'), iEmp, t('cle.retaper_aide')), ok, champ(t('cle.nom'), iNom, t('cle.nom_aide')))),
    err, h('div', { class: 'btn-ligne' }, bouton(t('commun.annuler'), { cls: 'btn-ghost', onclick: () => dl.fermer() }), bt));
  form.addEventListener('submit', ev => {
    ev.preventDefault();
    if (bt.disabled) return;
    envoyer(bt, err, async () => {
      await api('/api/v1/keys', { method: 'POST', body: { constructeur: sCons.value, armure: ta.value, empreinte: normHex(iEmp.value), nom: iNom.value.trim() } });
      toast(t('cle.ajoutee')); dl.fermer(); router();
    });
  });
  put(dl.el, form);
}

/* ================================================================== 6. Matrices de compatibilité (#/matrices, #/matrix?id=) */
const EXEMPLE_MATRICE = '{"format": "kuvago-matrice", "version": 1, "nom": "…", "source": "…", "edition": "2026-12",\n "entrees": [{"constructeur": "dell", "modeles": ["PowerEdge R650"], "famille": "bios",\n   "version_min": "1.12.0", "hyperviseur": "esxi", "hyperviseur_versions": ["8.0"],\n   "verdict": "supporte", "reference": "https://…", "note": "…"}]}';
async function ecranMatrices(params, signal) {
  const mx = await api('/api/v1/matrices', { signal });
  const lignes = mx.map(m => ligneCliquable(ancre('matrix', { id: m.id }), [
    h('td', { class: 'td-nom' }, h('a', { href: ancre('matrix', { id: m.id }) }, m.nom)),
    h('td', null, m.source), h('td', { class: 'mono' }, m.version || '—'), h('td', { class: 'num' }, nf(m.entrees)),
    h('td', null, shaCourt(m.sha256)),
    h('td', { class: 'nowrap' }, m.importee_par, h('div', { class: 'faible petit' }, fmtDate(m.cree))),
    h('td', { class: 'td-actions' }, estAdmin() ? h('button', { type: 'button', class: 'btn btn-sm btn-ghost btn-danger', title: t('commun.supprimer'), 'aria-label': t('mx.supprimer_de', { m: m.nom }), onclick: () => supprimerMatrice(m) }, ic('trash')) : null)]));
  const table = h('div', { class: 'tbl-wrap' }, h('table', { class: 'tbl tbl-matrices' }, h('caption', { class: 'sr-only' }, t('nav.matrices')),
    h('thead', null, h('tr', null, [t('col.nom'), t('col.source'), t('col.edition'), t('col.entrees'), 'SHA-256', t('col.importee')].map((x, i) => h('th', { scope: 'col', class: i === 3 ? 'num' : null }, x)), h('th', { scope: 'col' }, h('span', { class: 'sr-only' }, t('col.actions'))))),
    h('tbody', null, lignes)));
  const corps = mx.length ? table : videGrand('matrice', t('mx.vide_titre'), t('mx.vide_texte'), estAdmin() ? bouton(t('mx.importer'), { ico: 'upload', cls: 'btn-primary', onclick: () => dialogueMatrice() }) : null);
  const reg = await reglagesLus();
  return { node: h('div', { class: 'page' }, entete(t('nav.matrices'), t('mx.sous', { n: nf(mx.length) }), estAdmin() ? [bouton(t('mx.importer'), { ico: 'upload', cls: 'btn-primary', onclick: () => dialogueMatrice() })] : null),
    h('div', { class: 'note note-bandeau' }, ic('matrice'), h('span', null, h('b', null, t('mx.principe')), ' ', t(reg && reg.compat_inconnue === 'bloquer' ? 'mx.inconnu_bloque' : 'mx.inconnu_avertit'))),
    h('section', { class: 'card' }, h('div', { class: 'card-body flush' }, corps))) };
}
async function supprimerMatrice(m) {
  if (!await confirmer(t('mx.suppr_titre'), t('mx.suppr_texte', { m: m.nom, n: nf(m.entrees) }), t('commun.supprimer'))) return;
  try { await api('/api/v1/matrices/' + m.id, { method: 'DELETE' }); toast(t('mx.supprimee', { m: m.nom })); location.hash = '#/matrices'; router(); }
  catch (e) { toast(e.message, true); }
}
function dialogueMatrice() {
  const dl = fenetre(t('mx.import_titre'), { large: true });
  const err = erreurForm();
  const fic = h('input', { type: 'file', class: 'input input-fichier', accept: '.json,application/json' });
  const bt = h('button', { class: 'btn btn-primary', type: 'submit' }, ic('upload'), t('mx.importer'));
  const form = h('form', { class: 'form-pile', novalidate: true },
    h('p', { class: 'dlg-texte' }, t('mx.import_texte')),
    champ(t('mx.fichier'), fic, t('mx.fichier_aide')),
    h('div', { class: 'code' }, h('div', { class: 'etiq' }, ic('file'), ' ', t('mx.format')), h('pre', null, h('code', null, EXEMPLE_MATRICE))),
    h('div', { class: 'note' }, ic('info'), h('span', null, t('mx.import_note'))),
    err, h('div', { class: 'btn-ligne' }, bouton(t('commun.annuler'), { cls: 'btn-ghost', onclick: () => dl.fermer() }), bt));
  form.addEventListener('submit', ev => {
    ev.preventDefault();
    const f = fic.files[0];
    if (!f) { err.textContent = t('mx.err_fichier'); return; }
    if (f.size > 8 * 1024 * 1024) { err.textContent = t('mx.err_taille'); return; }
    envoyer(bt, err, async () => {
      const r = await api('/api/v1/matrices', { method: 'POST', corpsBrut: await f.arrayBuffer() });
      toast(t('mx.importee', { m: r.nom, n: nf(r.entrees) })); dl.fermer(); router();
    });
  });
  put(dl.el, form);
}
async function ecranMatrice(params, signal) {
  const m = await api('/api/v1/matrices/' + Number(params.get('id')), { signal });
  const ent = m.entrees || [];
  const versions = e => (e.versions && e.versions.length ? e.versions.join(', ') : e.version_min || e.version_max ? `${e.version_min || '…'} – ${e.version_max || '…'}` : t('mx.toutes_versions'));
  const lien = r => (/^https:\/\/[^\s]+$/.test(r || '') ? h('a', { href: r, target: '_blank', rel: 'noopener noreferrer', class: 'coupe' }, r) : h('span', { class: 'coupe' }, r || '—'));
  const lignes = ent.map(e => h('tr', null,
    h('td', null, e.verdict === 'supporte' ? h('span', { class: 'pill pill-ok' }, ic('check'), t('mxv.supporte')) : h('span', { class: 'pill pill-danger' }, ic('ban'), t('mxv.non_supporte'))),
    h('td', null, libConstructeur(e.constructeur), h('div', { class: 'faible petit' }, (e.modeles || []).join(', ') || t('pq.tous_modeles'))),
    h('td', null, pastilleFamille(e.famille)),
    h('td', { class: 'mono petit' }, versions(e)),
    h('td', null, ic(ICONE_HV[e.hyperviseur] || 'autre', 'ico-sm'), ' ', libHv(e.hyperviseur), h('div', { class: 'faible petit mono' }, (e.hyperviseur_versions || []).join(', ') || t('mx.toutes_versions'))),
    h('td', { class: 'td-ref' }, lien(e.reference), e.note ? h('div', { class: 'faible petit' }, e.note) : null)));
  const table = h('div', { class: 'tbl-wrap' }, h('table', { class: 'tbl tbl-entrees' }, h('caption', { class: 'sr-only' }, t('mx.entrees')),
    h('thead', null, h('tr', null, [t('col.verdict'), t('col.constructeur'), t('col.famille'), t('col.versions_mx'), t('col.hyperviseur'), t('col.reference')].map(x => h('th', { scope: 'col' }, x)))),
    h('tbody', null, lignes)));
  const ph = h('div', { class: 'ph ph-pile' }, h('a', { class: 'retour', href: '#/matrices' }, ic('chev-l'), t('mx.retour')),
    h('div', { class: 'fiche-ligne' }, h('div', { class: 'fiche-titre' }, ic('matrice', 'ico-titre'), h('h1', null, m.nom)),
      estAdmin() ? h('div', { class: 'ph-actions' }, bouton(t('commun.supprimer'), { ico: 'trash', cls: 'btn-ghost btn-danger', onclick: () => supprimerMatrice({ id: m.id, nom: m.nom, entrees: ent.length }) })) : null),
    h('div', { class: 'fiche-sous' }, t('mx.source_lib', { s: m.source }), ' · ', t('mx.edition_lib', { e: m.version || '—' }), ' · ', t('mx.importee_lib', { u: m.importee_par, d: fmtDate(m.cree) }), ' · ', mono('SHA-256 ' + String(m.sha256).slice(0, 16) + '…')));
  return { node: h('div', { class: 'page' }, ph, carte(t('mx.entrees_n', { n: nf(ent.length) }), 'matrice', table, { flush: true })), titre: m.nom };
}

/* ================================================================== 7. Plans (#/plans, #/plan?id=, #/plan-new) */
async function ecranPlans(params, signal) {
  const etat = params.get('etat') || '';
  const plans = await api('/api/v1/plans', { signal });
  majCompteurs(plans);
  const n = {};
  for (const p of plans) n[p.etat] = (n[p.etat] || 0) + 1;
  const vues = plans.filter(p => !etat || p.etat === etat);
  const segs = segments([['', t('pl.tous'), plans.length], ...ETATS_PLAN.filter(e => n[e] || ['propose', 'en_cours', 'pause'].includes(e)).map(e => [e, libEtat(e), n[e] || 0])], etat, v => ancre('plans', { etat: v }));
  const lignes = vues.map(p => ligneCliquable(ancre('plan', { id: p.id }), [
    h('td', { class: 'num' }, h('a', { href: ancre('plan', { id: p.id }) }, '#' + p.id)),
    h('td', { class: 'td-plan' }, h('a', { class: 'b', href: ancre('plan', { id: p.id }) }, p.nom), p.nature === 'retour' ? h('div', null, h('span', { class: 'pill pill-retour' }, ic('retour'), t('pl.nature_retour'))) : null),
    h('td', null, pastilleEtat(p.etat), p.attente ? h('div', { class: 'warn-txt petit b' }, libAttente(p.attente)) : null,
      p.erreur_cle && ['arrete', 'refuse'].includes(p.etat) ? h('div', { class: 'danger-txt petit' }, libErreur(p.erreur_cle)) : null),
    h('td', { class: 'nowrap' }, p.demandeur, h('div', { class: 'faible petit' }, fmtDateHeure(p.cree))),
    h('td', { class: 'nowrap' }, p.valideur || h('span', { class: 'faible' }, '—')),
    h('td', { class: 'nowrap' }, p.debut ? fmtDateHeure(p.debut) : h('span', { class: 'faible' }, '—'), p.fin ? h('div', { class: 'faible petit' }, t('pl.fin_le', { d: fmtDateHeure(p.fin) })) : null),
    h('td', { class: 'nowrap faible' }, relatif(p.modifie))]));
  const table = h('div', { class: 'tbl-wrap' }, h('table', { class: 'tbl tbl-plans' }, h('caption', { class: 'sr-only' }, t('nav.plans')),
    h('thead', null, h('tr', null, [['#', 'num'], [t('col.plan')], [t('col.etat')], [t('col.demandeur')], [t('col.valideur')], [t('col.deroule')], [t('col.modifie')]].map(([c, cl]) => h('th', { scope: 'col', class: cl || null }, c)))),
    h('tbody', null, lignes.length ? lignes : h('tr', null, h('td', { class: 'vide', colspan: '7' }, etat ? t('pl.aucun_etat') : t('pl.aucun'))))));
  const corps = plans.length ? [h('div', { class: 'card-body barre-segs' }, segs), h('div', { class: 'card-body flush' }, table)]
    : h('div', { class: 'card-body' }, videGrand('vague', t('pl.vide_titre'), t('pl.vide_texte'), estOperateur() ? h('a', { class: 'btn btn-primary', href: '#/plan-new' }, ic('plus'), t('pl.nouveau')) : null));
  return { node: h('div', { class: 'page' }, entete(t('nav.plans'), t('pl.sous', { n: nf(n.propose || 0), c: nf((n.en_cours || 0) + (n.pause || 0)) }), estOperateur() ? [h('a', { class: 'btn btn-primary', href: '#/plan-new' }, ic('plus'), t('pl.nouveau'))] : null),
    h('div', { class: 'note note-bandeau' }, ic('sceau'), h('span', null, h('b', null, t('pl.principe')), ' ', t('pl.principe_suite'))),
    h('section', { class: 'card' }, corps)) };
}

/* ---- aperçu (essai à blanc ou plan figé) : contrôles, vagues, actions, compatibilité */
function controlesTries(ap) {
  const c = ap.controles || [];
  return { bloquants: c.filter(x => x.niveau === 'bloquant'), avert: c.filter(x => x.niveau === 'avert'), ok: c.filter(x => x.niveau === 'ok') };
}
function listeControles(liste, cls, ico) {
  return h('ul', { class: 'controles ' + cls }, liste.map(c => h('li', null, ic(ico), h('span', null, c.serveur ? h('b', { class: 'ctl-srv' }, c.serveur) : h('b', { class: 'ctl-srv' }, t('ap.plan_entier')), cls === 'ctl-bloquant' ? h('b', null, txt(c)) : txt(c)))));
}
function blocApercu(ap, { actif = null } = {}) {
  const c = controlesTries(ap);
  const reg = ap.reglages || {};
  const srv = ap.serveurs || [];
  const parNom = Object.fromEntries(srv.map(s => [s.nom, s]));
  const dansVagues = new Set((ap.vagues || []).flat());
  // contrôles
  const pCtl = h('div', { class: 'form-pile' },
    c.bloquants.length ? h('div', { class: 'note note-danger' }, ic('octo'), h('b', null, t('ap.bloquants_texte', { n: nf(c.bloquants.length) }))) : h('div', { class: 'resultat ok' }, ic('check'), h('b', null, t('ap.aucun_bloquant'))),
    c.bloquants.length ? listeControles(c.bloquants, 'ctl-bloquant', 'octo') : null,
    c.avert.length ? [h('h3', { class: 'sous-titre' }, t('ap.avertissements', { n: nf(c.avert.length) })), listeControles(c.avert, 'ctl-avert', 'alert')] : null,
    c.ok.length ? h('p', { class: 'petit ok-txt' }, ic('check', 'ico-sm'), ' ', t('ap.prets', { n: nf(c.ok.length), l: c.ok.map(x => x.serveur).filter(Boolean).join(', ') })) : null);
  // vagues
  const lien = i => {
    if (i === 0 && reg.taille_pilote && reg.confirmation === 'apres_pilote') return t('ap.lien_confirmation');
    if (reg.confirmation === 'chaque_vague') return t('ap.lien_confirmation');
    return reg.pause_min ? t('ap.lien_pause', { n: nf(reg.pause_min) }) : t('ap.lien_direct');
  };
  const vagues = (ap.vagues || []).map((v, i) => [
    i ? h('div', { class: 'vg-lien', 'aria-hidden': 'true' }, ic('fleche'), h('span', null, lien(i - 1))) : null,
    h('div', { class: 'vg' + (i === 0 && reg.taille_pilote ? ' vg-pilote' : '') + (actif !== null && i === actif ? ' vg-courante' : '') },
      h('div', { class: 'vg-tete' }, h('b', null, i === 0 && reg.taille_pilote ? t('ap.vague_pilote') : t('ap.vague_n', { n: nf(i + 1) })), h('span', { class: 'faible petit' }, t('ap.n_serveurs', { n: nf(v.length) }))),
      h('ul', { class: 'vg-srv' }, v.map(nom => h('li', null, ic('serveur', 'ico-sm'), h('span', { class: 'coupe' }, nom), (parNom[nom] || {}).groupe ? h('span', { class: 'pill pill-grp pill-xs' }, parNom[nom].groupe) : null))))]);
  const sautes = srv.filter(s => !dansVagues.has(s.nom));
  const pVag = h('div', { class: 'form-pile' },
    h('dl', { class: 'champs champs-reglages' },
      h('dt', null, t('np.taille_pilote')), h('dd', null, reg.taille_pilote ? nf(reg.taille_pilote) : t('ap.sans_pilote')),
      h('dt', null, t('np.taille_vague')), h('dd', null, nf(reg.taille_vague)),
      h('dt', null, t('np.max_par_groupe')), h('dd', null, nf(reg.max_par_groupe)),
      h('dt', null, t('np.confirmation')), h('dd', null, t('conf.' + reg.confirmation), reg.confirmation === 'jamais' ? h('span', { class: 'faible' }, ' · ', t('ap.lien_pause', { n: nf(reg.pause_min) })) : null),
      ap.fenetre ? [h('dt', null, t('np.fenetre')), h('dd', null, t('ap.fenetre_du_au', { a: fmtDateHeure(ap.fenetre.debut), b: ap.fenetre.fin ? fmtDateHeure(ap.fenetre.fin) : '—' }))] : null,
      h('dt', null, t('ap.options')), h('dd', null, [reg.accepter_compat_inconnue ? t('np.accepter_compat_inconnue') : null, reg.autoriser_retrogradation ? t('np.autoriser_retrogradation') : null, reg.sans_maintenance ? t('np.sans_maintenance') : null, reg.arreter_invites_autonome ? t('np.arreter_invites_autonome') : null].filter(Boolean).join(' · ') || t('ap.aucune_option'))),
    (ap.vagues || []).length ? h('div', { class: 'vagues' }, vagues) : vide(t('ap.aucune_vague'), 'alert'),
    sautes.length ? h('p', { class: 'aide' }, t('ap.sautes', { l: sautes.map(s => s.nom).join(', ') })) : null);
  // actions par serveur
  const ident = (x, ty) => (x ? [h('div', { class: 'nowrap' }, ic(ICONE_TYPE[x.type] || ty, 'ico-sm faible'), ' ', mono(x.hote + (x.port ? ':' + x.port : ''))),
    h('div', { class: 'faible petit mono', title: x.empreinte ? groupes2(x.empreinte) : null }, x.empreinte ? courte(x.empreinte) : x.verification === 'autorite' ? t('cible.id_autorite') : t('cible.id_aucune'))] : h('span', { class: 'faible' }, '—'));
  const lignesA = srv.map(s => h('tr', { class: dansVagues.has(s.nom) ? null : 'inactive' },
    h('td', { class: 'td-nom' }, h('b', null, s.nom), h('div', { class: 'faible petit' }, libConstructeur(s.constructeur), ' · ', s.modele || '—'), s.groupe ? h('div', { class: 'faible petit' }, ic('cluster', 'ico-sm'), ' ', s.groupe) : null),
    h('td', null, ident(s.bmc, 'bmc')),
    h('td', null, s.hyperviseur ? [ident(s.hyperviseur, 'autre'), h('div', { class: 'petit' }, libHv(s.hyperviseur_produit, s.hyperviseur_version), ' · ', mono(s.noeud || '—'))] : h('span', { class: 'warn-txt petit' }, t('srv.sans_hv'))),
    h('td', { class: 'td-actions-plan' }, (s.actions || []).length ? h('ul', { class: 'actions-srv' }, s.actions.map(a => h('li', null,
      h('div', { class: 'as-tete' }, pastilleFamille(a.famille), h('b', { class: 'coupe' }, a.fichier || (a.composant || '')), pastilleSens(a.sens)),
      h('div', { class: 'as-ver' }, mono((a.avant || []).join(', ') || '—'), ' ', ic('fleche', 'faible ico-sm'), ' ', h('b', { class: 'mono' }, a.version)),
      h('div', { class: 'faible petit' }, (a.composants || [a.composant]).filter(Boolean).join(', '), a.methode && a.methode !== 'paquet' ? [' · ', h('span', { class: a.methode === 'impossible' ? 'danger-txt b' : '' }, t('meth.' + a.methode))] : null),
      h('div', { class: 'petit' }, a.signature ? pastilleSignature(a.signature, a.signature_cle) : null, a.taille ? h('span', { class: 'faible' }, ' ', octets(a.taille)) : null))))
      : h('span', { class: 'faible petit' }, t('ap.rien_a_envoyer')))));
  const pAct = h('div', { class: 'tbl-wrap' }, h('table', { class: 'tbl tbl-apercu' }, h('caption', { class: 'sr-only' }, t('ap.actions')),
    h('thead', null, h('tr', null, [t('col.serveur'), t('ap.bmc_vise'), t('ap.hote_vise'), t('ap.envois')].map(x => h('th', { scope: 'col' }, x)))),
    h('tbody', null, lignesA)));
  // compatibilité
  const lignesC = srv.flatMap(s => (s.compat || []).map(cp => h('tr', null,
    h('td', { class: 'td-nom' }, h('b', null, s.nom), h('div', { class: 'faible petit' }, libHv(s.hyperviseur_produit, s.hyperviseur_version))),
    h('td', { class: 'coupe' }, cp.fichier), h('td', null, pastilleVerdict(cp.verdict)),
    h('td', null, (cp.references || []).length ? h('ul', { class: 'liste-simple petit' }, cp.references.map(r => h('li', null, h('b', null, r.matrice), ' — ', r.reference || '—', r.note ? h('span', { class: 'faible' }, ' (', r.note, ')') : null))) : h('span', { class: 'faible petit' }, t('ap.aucune_reference'))))));
  const nInc = srv.flatMap(s => s.compat || []).filter(x => x.verdict !== 'compatible' && x.verdict !== 'sans_objet').length;
  const pCmp = lignesC.length ? h('div', { class: 'tbl-wrap' }, h('table', { class: 'tbl tbl-compat' }, h('caption', { class: 'sr-only' }, t('ap.compat')),
    h('thead', null, h('tr', null, [t('col.serveur'), t('col.fichier'), t('col.verdict'), t('col.reference')].map(x => h('th', { scope: 'col' }, x)))),
    h('tbody', null, lignesC))) : vide(ap.nature === 'retour' ? t('ap.compat_retour') : t('ap.compat_vide'), 'info');
  const tot = ap.totaux || {};
  const o = onglets('ap', [['controles', t('ap.controles'), c.bloquants.length ? 'octo' : 'check', c.bloquants.length + c.avert.length, c.bloquants.length ? 'onglet-ko' : c.avert.length ? 'onglet-warn' : ''],
    ['vagues', t('ap.vagues'), 'vague', tot.vagues], ['actions', t('ap.actions'), 'paquet', tot.envois], ['compat', t('ap.compat'), 'matrice', nInc || null, nInc ? 'onglet-warn' : '']], 'controles');
  put(o.panneaux.controles, pCtl); put(o.panneaux.vagues, pVag); put(o.panneaux.actions, pAct); put(o.panneaux.compat, pCmp);
  return { el: h('div', { class: 'apercu' }, h('div', { class: 'ap-totaux' },
    h('span', null, h('b', null, nf(tot.serveurs || 0)), ' ', t('ap.t_serveurs')), h('span', null, h('b', null, nf(tot.vagues || 0)), ' ', t('ap.t_vagues')), h('span', null, h('b', null, nf(tot.envois || 0)), ' ', t('ap.t_envois')),
    c.bloquants.length ? h('span', { class: 'danger-txt' }, ic('octo', 'ico-sm'), ' ', h('b', null, t('ap.t_bloquants', { n: nf(c.bloquants.length) }))) : null,
    c.avert.length ? h('span', { class: 'warn-txt' }, ic('alert', 'ico-sm'), ' ', t('ap.t_avert', { n: nf(c.avert.length) })) : null), o.barre, Object.values(o.panneaux)), bloquants: c.bloquants.length, avert: c.avert.length };
}

/* ---- nouveau plan : serveurs, paquets, réglages, aperçu, proposition */
async function ecranNouveauPlan(params, signal) {
  const [serveurs, paquets, ty, reg] = await Promise.all([api('/api/v1/servers', { signal }), api('/api/v1/packages', { signal }), types(), reglagesLus()]);
  const pre = new Set((params.get('serveurs') || '').split(',').map(Number).filter(Boolean));
  const preP = new Set((params.get('paquets') || '').split(',').map(Number).filter(Boolean));
  const actifs = serveurs.filter(s => s.actif).sort((a, b) => `${a.groupe || '~'} ${a.nom}`.localeCompare(`${b.groupe || '~'} ${b.nom}`));
  const etat = { apercu: null, perime: true };
  const iNom = entree({ maxLength: 80, value: '', id: 'np-nom' });
  // serveurs
  const casesS = new Map();
  const filtreS = choix([['', t('srv.tous_groupes')], ...[...new Set(actifs.map(s => s.groupe).filter(Boolean))].sort().map(g => [g, g])], '', { 'aria-label': t('col.groupe') });
  const tousS = h('input', { type: 'checkbox', 'aria-label': t('np.tout_cocher') });
  const lignesS = actifs.map(s => {
    const c = h('input', { type: 'checkbox', checked: pre.has(s.id), 'aria-label': t('np.choisir', { s: s.nom }) });
    casesS.set(s.id, c);
    const tr = h('tr', { dataset: { groupe: s.groupe || '' } }, h('td', { class: 'td-case' }, c), h('td', { class: 'td-nom' }, h('b', null, s.nom)),
      h('td', null, libConstructeur(s.constructeur), h('span', { class: 'faible' }, ' · ', s.modele || '—')),
      h('td', null, s.groupe || h('span', { class: 'faible' }, '—')),
      h('td', null, s.hyperviseur_id ? libHv(s.hyperviseur_produit, s.hyperviseur_version) : h('span', { class: 'warn-txt' }, t('srv.sans_hv'))),
      h('td', { class: 'nowrap' }, s.dernier_inventaire ? relatif(s.dernier_inventaire) : h('span', { class: 'warn-txt' }, t('srv.jamais_lu'))));
    tr.addEventListener('click', ev => { if (ev.target !== c) { c.checked = !c.checked; c.dispatchEvent(new Event('change', { bubbles: true })); } });
    return tr;
  });
  const tbodyS = h('tbody', null, lignesS);
  const compteS = h('span', { class: 'faible petit' });
  // paquets
  const casesP = new Map();
  const lignesP = paquets.map(p => {
    const c = h('input', { type: 'checkbox', checked: preP.has(p.id), 'aria-label': t('np.choisir', { s: p.fichier }) });
    casesP.set(p.id, c);
    const app = h('span', { class: 'petit' });
    const tr = h('tr', null, h('td', { class: 'td-case' }, c), h('td', { class: 'td-paquet' }, h('b', { class: 'coupe' }, p.fichier)),
      h('td', null, libConstructeur(p.constructeur), h('div', { class: 'faible petit' }, (p.modeles || []).join(', ') || t('pq.tous_modeles'))),
      h('td', null, pastilleFamille(p.famille)), h('td', null, h('b', { class: 'mono' }, p.version)), h('td', null, pastilleSignature(p.signature, p.signature_cle)), h('td', null, app));
    tr.addEventListener('click', ev => { if (ev.target !== c) { c.checked = !c.checked; c.dispatchEvent(new Event('change', { bubbles: true })); } });
    return { tr, p, app };
  });
  const compteP = h('span', { class: 'faible petit' });
  // réglages du plan
  const rp = ty.reglages_plan;
  const num = k => entree({ type: 'number', min: rp[k].min, max: rp[k].max, value: rp[k].defaut, class: 'input input-court' });
  const iPil = num('taille_pilote'), iVag = num('taille_vague'), iGrp = num('max_par_groupe'), iPause = num('pause_min');
  const sConf = choix(ty.confirmations.map(c => [c, t('conf.' + c)]), 'apres_pilote');
  const cInc = caseACocher(t('np.accepter_compat_inconnue'), false), cRet = caseACocher(t('np.autoriser_retrogradation'), false), cSans = caseACocher(t('np.sans_maintenance'), false), cAuto = caseACocher(t('np.arreter_invites_autonome'), false);
  const cFen = caseACocher(t('np.planifier'), false);
  const iDeb = entree({ type: 'datetime-local', class: 'input input-date' }), iFin = entree({ type: 'datetime-local', class: 'input input-date' });
  const zFen = h('div', { class: 'form-2', hidden: true }, champ(t('np.debut'), iDeb, t('np.debut_aide')), champ(t('np.fin'), iFin, t('np.fin_aide')));
  cFen.input.addEventListener('change', () => { zFen.hidden = !cFen.input.checked; });
  const zPause = champ(t('np.pause_min'), iPause, t('np.pause_min_aide'));
  const majPause = () => { zPause.hidden = sConf.value === 'chaque_vague'; };
  sConf.addEventListener('change', majPause); majPause();
  if (reg && reg.compat_inconnue === 'bloquer') { cInc.input.disabled = true; }
  // aperçu
  const zApercu = h('div');
  const err = erreurForm();
  const btEssai = bouton(t('np.calculer'), { ico: 'eye', cls: 'btn-primary' });
  const btProp = bouton(t('np.proposer'), { ico: 'sceau', cls: 'btn-primary', disabled: true });
  const etatProp = h('div', { class: 'aide' });
  function definition() {
    const ser = actifs.filter(s => casesS.get(s.id).checked).map(s => s.id);
    const paq = paquets.filter(p => casesP.get(p.id).checked).map(p => p.id);
    const d = { nom: iNom.value.trim(), serveurs: ser, paquets: paq, nature: 'mise_a_jour',
      reglages: { taille_pilote: Number(iPil.value), taille_vague: Number(iVag.value), max_par_groupe: Number(iGrp.value), pause_min: Number(iPause.value), confirmation: sConf.value,
        accepter_compat_inconnue: cInc.input.checked, autoriser_retrogradation: cRet.input.checked, sans_maintenance: cSans.input.checked, arreter_invites_autonome: cAuto.input.checked } };
    if (cFen.input.checked && iDeb.value) d.fenetre = { debut: Math.round(new Date(iDeb.value).getTime() / 1000), fin: iFin.value ? Math.round(new Date(iFin.value).getTime() / 1000) : null };
    return d;
  }
  function verifier(d) {
    if (!d.nom) return [t('np.err_nom'), iNom];
    if (!d.serveurs.length) return [t('np.err_serveurs'), null];
    if (!d.paquets.length) return [t('np.err_paquets'), null];
    for (const [k, i] of [['taille_pilote', iPil], ['taille_vague', iVag], ['max_par_groupe', iGrp], ['pause_min', iPause]]) {
      const v = d.reglages[k];
      if (!Number.isInteger(v) || v < rp[k].min || v > rp[k].max) return [t('np.err_borne', { c: t('np.' + k), a: nf(rp[k].min), b: nf(rp[k].max) }), i];
    }
    if (cFen.input.checked && !iDeb.value) return [t('np.err_fenetre'), iDeb];
    return null;
  }
  function perimer() {
    etat.perime = true; btProp.disabled = true;
    const choisis = actifs.filter(s => casesS.get(s.id).checked);
    compteS.textContent = t('np.n_choisis', { n: nf(choisis.length) });
    for (const { p, app } of lignesP) {
      const n = choisis.filter(s => s.constructeur === p.constructeur && (!(p.modeles || []).length || p.modeles.map(x => x.toLowerCase()).includes((s.modele || '').toLowerCase()))).length;
      app.textContent = t('np.concerne', { n: nf(n) });
      app.className = 'petit ' + (n ? 'ok-txt' : 'faible');
    }
    compteP.textContent = t('np.n_choisis', { n: nf(paquets.filter(p => casesP.get(p.id).checked).length) });
    tousS.checked = lignesS.filter(tr => !tr.hidden).length > 0 && lignesS.filter(tr => !tr.hidden).every(tr => $('input', tr).checked);
    if (etat.apercu) { zApercu.classList.add('perime'); etatProp.textContent = t('np.perime'); }
  }
  filtreS.addEventListener('change', () => { lignesS.forEach(tr => { tr.hidden = !!filtreS.value && tr.dataset.groupe !== filtreS.value; }); perimer(); });
  tousS.addEventListener('change', () => { lignesS.filter(tr => !tr.hidden).forEach(tr => { $('input', tr).checked = tousS.checked; }); perimer(); });
  const page = h('div', { class: 'page' });
  page.addEventListener('change', ev => { if (!zApercu.contains(ev.target)) perimer(); });
  page.addEventListener('input', ev => { if (!zApercu.contains(ev.target) && ev.target.type !== 'checkbox') perimer(); });
  btEssai.addEventListener('click', async () => {
    const d = definition();
    const v = verifier(d);
    if (v) { err.textContent = v[0]; if (v[1]) v[1].focus(); return; }
    err.textContent = ''; btEssai.disabled = true;
    put(zApercu, chargement());
    try {
      const r = await api('/api/v1/proposals/preview', { method: 'POST', body: d });
      const b = blocApercu(r.apercu);
      etat.apercu = r; etat.perime = false;
      zApercu.classList.remove('perime');
      put(zApercu, h('section', { class: 'card carte-apercu' }, h('div', { class: 'card-head' }, ic('eye'), h('h2', { class: 'card-title' }, t('np.apercu')), h('span', { class: 'faible petit' }, t('np.essai_blanc'))), h('div', { class: 'card-body' }, b.el)));
      btProp.disabled = !!b.bloquants;
      etatProp.textContent = b.bloquants ? t('np.prop_bloquee') : t('np.prop_prete');
      etatProp.className = 'aide ' + (b.bloquants ? 'danger-txt b' : '');
      zApercu.scrollIntoView({ behavior: 'smooth', block: 'start' });
    } catch (e) { put(zApercu, blocErreur(e)); } finally { btEssai.disabled = false; }
  });
  btProp.addEventListener('click', () => {
    if (etat.perime || !etat.apercu) return;
    envoyer(btProp, err, async () => {
      const p = await api('/api/v1/proposals', { method: 'POST', body: definition() });
      toast(t('np.propose_ok', { n: p.nom }));
      rafraichirCompteurs();
      location.hash = ancre('plan', { id: p.id });
    });
  });
  const tblS = h('div', { class: 'tbl-wrap tbl-choix' }, h('table', { class: 'tbl tbl-choix-srv' }, h('caption', { class: 'sr-only' }, t('np.serveurs')),
    h('thead', null, h('tr', null, h('th', { scope: 'col', class: 'td-case' }, tousS), [t('col.serveur'), t('col.materiel'), t('col.groupe'), t('col.hyperviseur'), t('col.inventaire')].map(x => h('th', { scope: 'col' }, x)))), tbodyS));
  const tblP = paquets.length ? h('div', { class: 'tbl-wrap tbl-choix' }, h('table', { class: 'tbl tbl-choix-paq' }, h('caption', { class: 'sr-only' }, t('np.paquets')),
    h('thead', null, h('tr', null, h('th', { scope: 'col', class: 'td-case' }, h('span', { class: 'sr-only' }, t('np.choisir_col'))), [t('col.fichier'), t('col.constructeur'), t('col.famille'), t('col.version'), t('col.signature'), t('np.serveurs_concernes')].map(x => h('th', { scope: 'col' }, x)))),
    h('tbody', null, lignesP.map(x => x.tr)))) : vide(t('np.aucun_paquet'), 'paquet');
  ajouter(page, h('div', { class: 'ph ph-pile' }, h('a', { class: 'retour', href: '#/plans' }, ic('chev-l'), t('pl.retour')), h('div', { class: 'fiche-titre' }, h('h1', null, t('np.titre')))),
    h('div', { class: 'note note-bandeau' }, ic('shield'), h('span', null, h('b', null, t('np.principe')), ' ', t('np.principe_suite'))),
    carte(t('np.e_nom'), 'plan', champ(t('np.nom'), iNom, t('np.nom_aide'))),
    carte(t('np.e_serveurs'), 'serveur', [h('div', { class: 'barre-outils note-haut' }, filtreS, compteS), actifs.length ? tblS : vide(t('np.aucun_serveur'), 'serveur')], { actions: null }),
    carte(t('np.e_paquets'), 'paquet', [h('div', { class: 'barre-outils note-haut' }, compteP), tblP]),
    carte(t('np.e_reglages'), 'vague', h('div', { class: 'form-pile' },
      h('div', { class: 'form-4' }, champ(t('np.taille_pilote'), iPil, t('np.taille_pilote_aide')), champ(t('np.taille_vague'), iVag, t('np.taille_vague_aide')), champ(t('np.max_par_groupe'), iGrp, t('np.max_par_groupe_aide')), champ(t('np.confirmation'), sConf, t('np.confirmation_aide'))),
      zPause,
      h('div', { class: 'cases-pile' }, cInc.el, h('div', { class: 'aide' }, reg && reg.compat_inconnue === 'bloquer' ? h('b', null, t('np.inc_bloque')) : t('np.accepter_compat_inconnue_aide')),
        cRet.el, h('div', { class: 'aide' }, h('b', null, t('np.autoriser_retrogradation_aide'))),
        cSans.el, h('div', { class: 'aide' }, h('b', null, t('np.sans_maintenance_aide'))),
        cAuto.el, h('div', { class: 'aide' }, h('b', null, t('np.arreter_invites_autonome_aide')))),
      cFen.el, zFen)),
    h('div', { class: 'barre-action' }, btEssai, btProp, etatProp), err, zApercu);
  perimer();
  return { node: page, monte: () => iNom.focus() };
}

/* ---- fiche d'un plan : suivi en direct, aperçu scellé, journal, validation */
function bandeEtapes(ps) {
  const e = ps.etapes || {};
  return h('ol', { class: 'bande', 'aria-label': t('pl.etapes_de', { s: ps.nom }) }, ETAPES.map((k, i) => {
    const x = e[k] || { etat: 'attente' };
    const st = ICONE_EE[x.etat] !== undefined ? x.etat : 'attente';
    const ico = ICONE_EE[st];
    return h('li', { class: 'be be-' + st, title: `${i + 1}. ${libEtape(k)} — ${t('ee.' + st)}${x.detail ? ' — ' + x.detail : ''}` },
      h('span', { class: 'be-pt' }, ico ? ic(ico, st === 'encours' ? 'tourne' : '') : String(i + 1)), h('span', { class: 'sr-only' }, `${libEtape(k)} : ${t('ee.' + st)}`));
  }));
}
const stable = r => String(r).replace(/\/(Installed|Previous|Available|Current)-(\d+)-[^_/]*(__[^/]*)?$/, '/$1-$2$3');
/* nom lisible d'un composant d'après les actions de l'aperçu (références relevées → noms des composants) */
function nomsComposants(ap, nom) {
  const out = {};
  const srv = ((ap || {}).serveurs || []).find(x => x.nom === nom);
  for (const a of (srv && srv.actions) || []) {
    const refs = a.cibles || [], noms = a.composants || (a.composant ? [a.composant] : []);
    refs.forEach((r, i) => { out[stable(r)] = noms.length === refs.length ? noms[i] : (noms[0] || ''); });
  }
  return out;
}
function versionsChangees(ps, noms = {}) {
  const av = ps.versions_avant || {}, ap = ps.versions_apres || {};
  const out = [];
  const apS = {};
  for (const [r, v] of Object.entries(ap)) apS[stable(r)] = v;
  for (const [r, v] of Object.entries(av)) {
    const n = ap[r] !== undefined ? ap[r] : apS[stable(r)];
    if (n !== undefined && n !== v) out.push([noms[stable(r)] || r.replace(/^.*\//, ''), v, n]);
  }
  return out;
}
function blocSuivi(p) {
  const ap = p.apercu || {};
  const parVague = {};
  for (const s of p.serveurs || []) (parVague[s.vague] = parVague[s.vague] || []).push(s);
  const nV = (ap.vagues || []).length;
  const fait = (p.serveurs || []).filter(s => s.etat === 'fait').length, tot = (p.serveurs || []).length;
  const prog = h('div', { class: 'pg-barre pg-grande' }, h('span', { class: 'pg-plein' }));
  prog.firstChild.style.setProperty('--w', `${tot ? Math.round(100 * fait / tot) : 0}%`);
  const vagues = Object.keys(parVague).map(Number).sort((a, b) => a - b).map(v => {
    const liste = parVague[v];
    const courante = p.etat === 'en_cours' && v === p.vague_courante;
    return h('section', { class: 'suivi-vague' + (courante ? ' courante' : '') },
      h('div', { class: 'sv-tete' }, h('b', null, v === 0 && (ap.reglages || {}).taille_pilote ? t('ap.vague_pilote') : t('ap.vague_n', { n: nf(v + 1) })),
        courante ? h('span', { class: 'pill pl pl-en_cours' }, ic('refresh', 'tourne'), t('pl.vague_en_cours')) : null,
        h('span', { class: 'faible petit' }, t('pl.vague_bilan', { f: nf(liste.filter(s => s.etat === 'fait').length), n: nf(liste.length) }))),
      h('ul', { class: 'suivi-srv' }, liste.map(s => {
        const ch = versionsChangees(s, nomsComposants(ap, s.nom));
        return h('li', { class: 'ss ss-' + s.etat },
          h('div', { class: 'ss-tete' }, h('a', { class: 'ss-nom', href: ancre('server', { id: s.serveur_id }) }, s.nom), pastillePs(s.etat),
            s.etape && s.etat === 'en_cours' ? h('span', { class: 'petit' }, t('pl.etape_courante', { e: libEtape(s.etape) })) : null,
            h('span', { class: 'spacer' }), bandeEtapes(s)),
          s.etat === 'echec' ? h('div', { class: 'resultat ko ss-err', role: 'alert' }, ic('alert'), h('div', null, h('b', null, t('pl.echec_etape', { e: libEtape(s.etape) }), ' ', libErreur(s.erreur_cle)), s.erreur ? h('div', { class: 'petit' }, s.erreur) : null)) : null,
          (s.etapes && s.etape && (s.etapes[s.etape] || {}).detail && s.etat === 'en_cours') ? h('div', { class: 'faible petit' }, s.etapes[s.etape].detail) : null,
          ch.length ? h('div', { class: 'ss-versions petit' }, ch.map(([c, a, b]) => h('span', { class: 'nowrap' }, h('span', { class: 'faible' }, c), ' ', mono(a), ' ', ic('fleche', 'ico-sm faible'), ' ', h('b', { class: 'mono' }, b)))) : null);
      })));
  });
  return h('div', { class: 'form-pile' },
    h('div', { class: 'suivi-resume' }, h('span', null, t('pl.progression', { f: nf(fait), n: nf(tot) })), prog,
      h('span', { class: 'faible petit' }, p.etat === 'en_cours' ? t('pl.vague_x_sur_y', { x: nf(Math.min(nV, p.vague_courante + 1)), y: nf(nV) }) : '')),
    h('div', { class: 'legende petit faible' }, h('span', null, t('pl.legende')), ETAPES.map((k, i) => h('span', { class: 'nowrap' }, h('b', null, String(i + 1)), ' ', libEtape(k)))),
    vagues.length ? vagues : vide(t('pl.pas_de_suivi'), 'clock'));
}
function ligneJournal(e) {
  return h('tr', { class: 'jn-' + e.niveau }, h('td', { class: 'nowrap mono petit' }, fmtDateHeure(e.t)),
    h('td', null, h('span', { class: 'pill niv niv-' + e.niveau }, t('niv.' + (['info', 'avert', 'erreur'].includes(e.niveau) ? e.niveau : 'info')))),
    h('td', { class: 'nowrap' }, e.serveur || h('span', { class: 'faible' }, t('pl.plan_lib'))),
    h('td', { class: 'petit' }, e.etape ? libEtape(e.etape) : ''),
    h('td', { class: 'jn-msg' }, e.message));
}
function etapeCycle(lib, fait, detail, cls = '') {
  return h('li', { class: 'cy' + (fait ? ' fait' : '') + (cls ? ' ' + cls : '') }, h('span', { class: 'cy-n', 'aria-hidden': 'true' }, fait ? ic(cls === 'ko' ? 'x' : 'check') : null),
    h('span', { class: 'cy-txt' }, h('b', null, lib), h('span', { class: 'faible petit' }, detail || t('pl.c_attente'))));
}
function libDelai(exp) {
  const reste = exp * 1000 - Date.now();
  const cls = reste <= 0 ? 'danger-txt' : reste < 6 * 3600000 ? 'warn-txt' : null;
  return h('span', { class: cls, title: fmtDateHeure(exp) }, reste <= 0 ? t('pl.expire') : t('pl.expire_dans', { d: relatif(exp) }));
}
async function ecranPlan(params, signal) {
  const id = Number(params.get('id'));
  const [p0, reg, tous, journal0] = await Promise.all([api('/api/v1/plans/' + id, { signal }), reglagesLus(), api('/api/v1/plans', { signal }), api(`/api/v1/plans/${id}/journal`, { signal })]);
  let p = p0;
  const lance = ['en_cours', 'pause', 'fini', 'arrete'].includes(p.etat) || (p.serveurs || []).some(s => s.etat !== 'attente');
  const ongletDemande = params.get('onglet');
  const actif = ['suivi', 'apercu', 'journal'].includes(ongletDemande) ? ongletDemande : lance ? 'suivi' : 'apercu';
  const retours = tous.filter(x => x.origine_id === p.id);
  const origine = p.origine_id ? tous.find(x => x.id === p.origine_id) : null;
  const titre = p.nom;
  const ph = h('div', { class: 'ph ph-pile' }, h('a', { class: 'retour', href: '#/plans' }, ic('chev-l'), t('pl.retour')),
    h('div', { class: 'fiche-titre' }, h('h1', null, p.nom), pastilleEtat(p.etat), p.nature === 'retour' ? h('span', { class: 'pill pill-retour' }, ic('retour'), t('pl.nature_retour')) : null),
    h('div', { class: 'fiche-sous' }, '#' + p.id, ' · ', t('pl.demande_par', { u: p.demandeur, d: fmtDateHeure(p.cree) }),
      origine ? [' · ', ic('retour'), ' ', h('a', { href: ancre('plan', { id: origine.id }) }, t('pl.origine', { n: origine.nom }))] : null,
      retours.length ? [' · ', ic('retour'), ' ', retours.map((r, i) => [i ? ', ' : '', h('a', { href: ancre('plan', { id: r.id }) }, t('pl.voir_retour', { n: '#' + r.id }))])] : null));
  const zSuivi = h('div');
  const tbodyJ = h('tbody', null, journal0.map(ligneJournal));
  let dernierJ = journal0.length ? journal0[journal0.length - 1].id : 0;
  const pJournal = journal0.length || lance ? h('div', { class: 'tbl-wrap journal' }, h('table', { class: 'tbl tbl-journal' }, h('caption', { class: 'sr-only' }, t('pl.journal')),
    h('thead', null, h('tr', null, [t('col.heure'), t('col.niveau'), t('col.serveur'), t('col.etape'), t('col.message')].map(x => h('th', { scope: 'col' }, x)))), tbodyJ)) : vide(t('pl.journal_vide'), 'journal');
  const ap = blocApercu(p.apercu || {}, { actif: lance ? p.vague_courante : null });
  const o = onglets('pl', [['suivi', t('pl.suivi'), 'vague'], ['apercu', t('pl.apercu'), 'eye', ap.bloquants + ap.avert || null, ap.bloquants ? 'onglet-ko' : ap.avert ? 'onglet-warn' : ''], ['journal', t('pl.journal'), 'journal', journal0.length]], actif,
    id_ => remplacerAncre(ancre('plan', { id: p.id, onglet: id_ })));
  put(zSuivi, blocSuivi(p));
  put(o.panneaux.suivi, zSuivi);
  put(o.panneaux.apercu, h('div', { class: 'form-pile' }, h('div', { class: 'sceau-bandeau' }, ic('sceau'), h('span', null, t('pl.sceau_lib')), mono(String(p.sceau).slice(0, 24) + '…', 'sceau'),
    h('button', { type: 'button', class: 'btn btn-sm btn-ghost', onclick: () => copier(p.sceau) }, ic('copy'), t('commun.copier')), h('span', { class: 'aide' }, t('pl.sceau_aide'))), ap.el));
  put(o.panneaux.journal, pJournal);
  const zValid = h('div');
  const dessinerValidation = () => put(zValid, carteValidation(p, reg, retours));
  dessinerValidation();
  const page = h('div', { class: 'page' }, ph, h('div', { class: 'grille grille-plan' },
    h('section', { class: 'card carte-plan' }, h('div', { class: 'card-body' }, o.barre, Object.values(o.panneaux))), zValid));
  // suivi en direct pendant l'exécution
  let minuterie = null;
  const suivre = async () => {
    if (document.hidden) return;
    try {
      const [np, nj] = await Promise.all([api('/api/v1/plans/' + id), api(`/api/v1/plans/${id}/journal?apres=${dernierJ}`)]);
      if (np.etat !== p.etat) { rafraichirCompteurs(); router(); return; }
      p = np;
      put(zSuivi, blocSuivi(p));
      for (const e of nj) { tbodyJ.appendChild(ligneJournal(e)); dernierJ = e.id; }
    } catch (e) { /* prochaine fois */ }
  };
  return { node: page, titre, monte: () => { if (p.etat === 'en_cours') minuterie = setInterval(suivre, 3000); }, detruire: () => { if (minuterie) clearInterval(minuterie); } };
}
function carteValidation(p, reg, retours) {
  const quatre = !!(reg && reg.quatre_yeux);
  const moi = K.moi && K.moi.utilisateur;
  const refuse = p.etat === 'refuse';
  const frise = h('ol', { class: 'cycle' },
    etapeCycle(t('pl.c_propose'), true, t('pl.par_le', { u: p.demandeur, d: fmtDateHeure(p.cree) })),
    etapeCycle(refuse ? t('pl.c_refuse') : t('pl.c_valide'), !!p.valide_le, p.valide_le ? t('pl.par_le', { u: p.valideur || '—', d: fmtDateHeure(p.valide_le) }) : null, refuse ? 'ko' : ''),
    etapeCycle(t('pl.c_lance'), !!p.debut, p.debut ? t('pl.par_le', { u: p.lance_par || '—', d: fmtDateHeure(p.debut) }) : null),
    etapeCycle(p.etat === 'arrete' ? t('pl.c_arrete') : t('pl.c_fini'), !!p.fin, p.fin ? fmtDateHeure(p.fin) : null, p.etat === 'arrete' ? 'ko' : ''));
  const notes = h('div', { class: 'form-pile' });
  const gestes = h('div', { class: 'actions-pile' });
  if (p.expire && ['propose', 'valide', 'planifie'].includes(p.etat)) notes.append(h('div', { class: 'note' + (p.expire * 1000 - Date.now() < 6 * 3600000 ? ' note-warn' : '') }, ic('clock'), h('span', null, t(p.etat === 'propose' ? 'pl.valable_prop' : 'pl.valable_val', { d: fmtDateHeure(p.expire) }), ' (', libDelai(p.expire), ')')));
  if (p.etat === 'propose') {
    if (p.bloquants) notes.append(h('div', { class: 'note note-danger' }, ic('octo'), h('b', null, t('pl.bloque_validation', { n: nf(p.bloquants) }))));
    if (estAdmin()) {
      const quatreBloque = quatre && moi === p.demandeur;
      gestes.append(bouton(t('pl.valider'), { ico: 'sceau', cls: 'btn-primary', disabled: quatreBloque || !!p.bloquants, onclick: () => dialogueValiderPlan(p) }));
      if (quatreBloque) notes.append(h('div', { class: 'note note-warn' }, ic('users'), h('b', null, t('pl.quatre_yeux_bloque'))));
      else if (quatre) notes.append(h('div', { class: 'note' }, ic('users'), h('span', null, t('pl.quatre_yeux_actif'))));
      gestes.append(bouton(t('pl.refuser'), { ico: 'ban', cls: 'btn-danger', onclick: () => dialogueRefuserPlan(p) }));
    } else notes.append(h('div', { class: 'note' }, ic('info'), h('span', null, t('pl.attente_admin'))));
  }
  if (['valide', 'planifie'].includes(p.etat)) {
    const fen = (p.apercu || {}).fenetre;
    if (p.etat === 'planifie' && fen) notes.append(h('div', { class: 'note' }, ic('calendar'), h('span', null, h('b', null, t('pl.planifie_texte', { a: fmtDateHeure(fen.debut), b: fen.fin ? fmtDateHeure(fen.fin) : '—' })))));
    if (estAdmin()) gestes.append(bouton(t('pl.lancer'), { ico: 'play', cls: 'btn-danger-plein', onclick: () => dialogueLancerPlan(p) }), bouton(t('pl.refuser'), { ico: 'ban', cls: 'btn-danger', onclick: () => dialogueRefuserPlan(p) }));
    else notes.append(h('div', { class: 'note' }, ic('info'), h('span', null, t('pl.attente_lancement'))));
  }
  if (['propose', 'valide', 'planifie'].includes(p.etat) && (estAdmin() || (estOperateur() && moi === p.demandeur))) gestes.append(bouton(t('pl.annuler'), { ico: 'x', cls: 'btn-ghost', onclick: () => annulerPlan(p) }));
  if (p.etat === 'en_cours') {
    notes.append(h('div', { class: 'note' }, h('span', { class: 'roue' }), h('span', null, h('b', null, t('pl.en_cours_texte')), ' ', t('pl.en_cours_suite'))));
    if (p.arret_demande) notes.append(h('div', { class: 'note note-warn' }, ic('stop'), h('b', null, t('pl.arret_demande'))));
    else if (estOperateur()) gestes.append(bouton(t('pl.arreter'), { ico: 'stop', cls: 'btn-danger', onclick: () => arreterPlan(p) }));
  }
  if (p.etat === 'pause') {
    notes.append(h('div', { class: 'note note-warn' }, ic('pause'), h('div', null, h('b', null, libAttente(p.attente)), h('div', { class: 'petit' }, t('attx.' + (aCle('attx.' + p.attente) ? p.attente : 'autre'))),
      p.attente === 'identite' ? h('a', { class: 'petit', href: '#/targets?role=bmc' }, t('pl.vers_cibles')) : null)));
    if (estAdmin()) gestes.append(bouton(t('pl.reprendre'), { ico: 'play', cls: 'btn-primary', onclick: () => dialogueReprendrePlan(p) }));
    if (estOperateur()) gestes.append(bouton(t('pl.arreter'), { ico: 'stop', cls: 'btn-danger', onclick: () => arreterPlan(p) }));
  }
  if (p.etat === 'arrete') {
    notes.append(h('div', { class: 'resultat ko', role: 'alert' }, ic('alert'), h('div', null, h('b', null, libErreur(p.erreur_cle)), p.erreur_cle === 'plan.change' || p.erreur_cle === 'plan.visa' ? h('div', { class: 'petit' }, h('b', null, t('pl.rien_demarre'))) : null)));
  }
  if (['arrete', 'fini'].includes(p.etat) && p.nature === 'mise_a_jour') {
    const touches = (p.serveurs || []).filter(s => ['fait', 'echec'].includes(s.etat) && Object.keys(s.versions_avant || {}).length).length;
    const enCours = retours.find(r => !['annule', 'refuse'].includes(r.etat));
    if (enCours) notes.append(h('div', { class: 'note' }, ic('retour'), h('span', null, t('pl.retour_existe'), ' ', h('a', { href: ancre('plan', { id: enCours.id }) }, '#' + enCours.id + ' ', enCours.nom), ' · ', libEtat(enCours.etat))));
    else if (touches) {
      if (p.etat === 'arrete' && p.erreur_cle === 'plan.echec_serveur') notes.append(h('div', { class: 'note note-warn' }, ic('retour'), h('span', null, h('b', null, t('pl.retour_propose', { n: nf(touches) })), ' ', t('pl.retour_propose_suite'))));
      if (estOperateur()) gestes.append(bouton(t('pl.proposer_retour'), { ico: 'retour', cls: p.etat === 'arrete' ? 'btn-primary' : '', onclick: ev => proposerRetour(ev.currentTarget, p) }));
    }
  }
  if (p.etat === 'fini') notes.append(h('div', { class: 'resultat ok' }, ic('check'), h('b', null, t('pl.fini_texte', { n: nf((p.serveurs || []).filter(s => s.etat === 'fait').length) }))));
  if (p.etat === 'refuse') notes.append(h('div', { class: 'resultat ko' }, ic('ban'), h('div', null, h('b', null, t('pl.refuse_par', { u: p.valideur || '—' })), p.erreur ? h('div', { class: 'petit' }, t('pl.motif_lib', { m: p.erreur })) : null)));
  if (p.etat === 'annule') notes.append(h('div', { class: 'resultat attention' }, ic('x'), h('b', null, t('pl.annule_texte'))));
  return h('section', { class: 'card carte-validation' }, h('div', { class: 'card-head' }, ic('sceau'), h('h2', { class: 'card-title' }, t('pl.validation'))),
    h('div', { class: 'card-body form-pile' }, frise, notes, gestes.childNodes.length ? gestes : null, h('p', { class: 'aide garde-fou' }, ic('shield', 'ico-sm'), ' ', t('pl.garde_fous'))));
}
function rappelPlan(p) {
  const ap = p.apercu || {}, tot = ap.totaux || {};
  const c = controlesTries(ap);
  return h('div', { class: 'rappel' },
    h('div', { class: 'svc-choisi' }, ic(p.nature === 'retour' ? 'retour' : 'vague'), h('b', null, p.nom)),
    h('div', { class: 'ap-totaux' }, h('span', null, h('b', null, nf(tot.serveurs || 0)), ' ', t('ap.t_serveurs')), h('span', null, h('b', null, nf(tot.vagues || 0)), ' ', t('ap.t_vagues')), h('span', null, h('b', null, nf(tot.envois || 0)), ' ', t('ap.t_envois'))),
    c.avert.length ? h('div', { class: 'note note-warn' }, ic('alert'), h('b', null, t('pl.rappel_avert', { n: nf(c.avert.length) }))) : null,
    h('div', { class: 'sceau-ligne' }, ic('sceau'), h('span', { class: 'faible' }, t('pl.sceau_lib')), mono(String(p.sceau).slice(0, 24) + '…', 'sceau')));
}
function champConfirmation(nom, bt) {
  const i = entree({ class: 'input mono', autocomplete: 'off' });
  const etat = h('span', { class: 'aide' });
  const maj = () => { const ok = i.value.trim() === nom; bt.disabled = !ok; etat.textContent = ok ? t('pl.conf_ok') : ''; i.setAttribute('aria-invalid', String(!!i.value && !ok)); };
  i.addEventListener('input', maj); maj();
  return { el: h('div', { class: 'champ' }, h('label', { for: (i.id = 'conf-' + Math.random().toString(36).slice(2, 8)) }, t('pl.retaper'), ' ', h('b', { class: 'mono a-retaper' }, nom)), i, etat), input: i };
}
function dialogueValiderPlan(p) {
  const dl = fenetre(t('pl.valider_titre', { n: p.id }), { large: true });
  const err = erreurForm();
  const bt = h('button', { class: 'btn btn-primary', type: 'submit' }, ic('sceau'), t('pl.valider'));
  const conf = champConfirmation(p.nom, bt);
  const form = h('form', { class: 'form-pile', novalidate: true }, h('p', { class: 'dlg-texte' }, h('b', null, t('pl.valider_texte'))), rappelPlan(p), conf.el,
    h('p', { class: 'aide' }, t('pl.valider_aide')), err, h('div', { class: 'btn-ligne' }, bouton(t('commun.annuler'), { cls: 'btn-ghost', onclick: () => dl.fermer() }), bt));
  form.addEventListener('submit', ev => {
    ev.preventDefault();
    if (conf.input.value.trim() !== p.nom) return;
    envoyer(bt, err, async () => {
      const r = await avecReauthKv(re => api(`/api/v1/plans/${p.id}/approve`, { method: 'POST', body: Object.assign({ sceau: p.sceau, confirmation: conf.input.value.trim() }, re ? { reauth: re } : {}) }));
      toast(t(r.etat === 'planifie' ? 'pl.planifie_ok' : 'pl.valide_ok', { n: p.nom }));
      dl.fermer(); rafraichirCompteurs(); router();
    });
  });
  put(dl.el, form);
  setTimeout(() => conf.input.focus(), 30);
}
function dialogueLancerPlan(p) {
  const dl = fenetre(t('pl.lancer_titre', { n: p.id }), { large: true });
  const err = erreurForm();
  const tot = (p.apercu || {}).totaux || {};
  const bt = h('button', { class: 'btn btn-danger-plein', type: 'submit' }, ic('play'), t('pl.lancer_maintenant'));
  const conf = champConfirmation(p.nom, bt);
  const form = h('form', { class: 'form-pile', novalidate: true }, h('div', { class: 'note note-danger' }, ic('alert'), h('b', null, t('pl.lancer_texte', { n: nf(tot.serveurs || 0), e: nf(tot.envois || 0) }))),
    rappelPlan(p), h('p', { class: 'aide' }, t('pl.lancer_aide')), conf.el, err, h('div', { class: 'btn-ligne' }, bouton(t('commun.annuler'), { cls: 'btn-ghost', onclick: () => dl.fermer() }), bt));
  form.addEventListener('submit', ev => {
    ev.preventDefault();
    if (conf.input.value.trim() !== p.nom) return;
    envoyer(bt, err, async () => {
      try { await avecReauthKv(re => api(`/api/v1/plans/${p.id}/launch`, { method: 'POST', body: re ? { reauth: re } : {} })); }
      catch (e) { if (e.cle === 'plan.change' || e.cle === 'plan.visa') { dl.fermer(); toast(e.message, true); router(); return; } throw e; }
      toast(t('pl.lance_ok', { n: p.nom }));
      dl.fermer(); rafraichirCompteurs(); location.hash = ancre('plan', { id: p.id, onglet: 'suivi' }); router();
    });
  });
  put(dl.el, form);
  setTimeout(() => conf.input.focus(), 30);
}
function dialogueReprendrePlan(p) {
  const dl = fenetre(t('pl.reprendre_titre', { n: p.id }), { large: true });
  const err = erreurForm();
  const bt = h('button', { class: 'btn btn-primary', type: 'submit' }, ic('play'), t('pl.reprendre'));
  const fait = (p.serveurs || []).filter(s => s.etat === 'fait').length, echec = (p.serveurs || []).filter(s => s.etat === 'echec').length;
  const form = h('form', { class: 'form-pile', novalidate: true },
    h('div', { class: 'note note-warn' }, ic('pause'), h('div', null, h('b', null, libAttente(p.attente)), h('div', { class: 'petit' }, t('attx.' + (aCle('attx.' + p.attente) ? p.attente : 'autre'))))),
    h('p', { class: 'dlg-texte' }, h('b', null, t('pl.reprendre_texte', { f: nf(fait), e: nf(echec), v: nf(p.vague_courante + 1) }))),
    p.attente === 'identite' ? h('div', { class: 'note note-danger' }, ic('lock'), h('b', null, t('pl.reprendre_identite'))) : null,
    h('p', { class: 'aide' }, t('pl.reprendre_aide')), err, h('div', { class: 'btn-ligne' }, bouton(t('commun.annuler'), { cls: 'btn-ghost', onclick: () => dl.fermer() }), bt));
  form.addEventListener('submit', ev => {
    ev.preventDefault();
    envoyer(bt, err, async () => {
      try { await avecReauthKv(re => api(`/api/v1/plans/${p.id}/resume`, { method: 'POST', body: re ? { reauth: re } : {} })); }
      catch (e) { if (e.cle === 'plan.change' || e.cle === 'plan.visa') { dl.fermer(); toast(e.message, true); rafraichirCompteurs(); router(); return; } throw e; }
      toast(t('pl.repris_ok', { n: p.nom })); dl.fermer(); rafraichirCompteurs(); router();
    });
  });
  put(dl.el, form);
  setTimeout(() => bt.focus(), 30);
}
function dialogueRefuserPlan(p) {
  const dl = fenetre(t('pl.refuser_titre', { n: p.id }));
  const err = erreurForm();
  const ta = h('textarea', { class: 'input', rows: 3, maxLength: 500 });
  const bt = h('button', { class: 'btn btn-danger-plein', type: 'submit' }, ic('ban'), t('pl.refuser'));
  const form = h('form', { class: 'form-pile', novalidate: true }, h('p', { class: 'dlg-texte' }, t('pl.refuser_texte', { n: p.nom })),
    champ(t('pl.motif'), ta, t('pl.motif_aide')), err, h('div', { class: 'btn-ligne' }, bouton(t('commun.annuler'), { cls: 'btn-ghost', onclick: () => dl.fermer() }), bt));
  form.addEventListener('submit', ev => {
    ev.preventDefault();
    if (ta.value.trim().length < 3) { err.textContent = t('pl.err_motif'); ta.focus(); return; }
    envoyer(bt, err, async () => {
      await api(`/api/v1/plans/${p.id}/reject`, { method: 'POST', body: { motif: ta.value.trim() } });
      toast(t('pl.refuse_ok', { n: p.nom })); dl.fermer(); rafraichirCompteurs(); router();
    });
  });
  put(dl.el, form);
  setTimeout(() => ta.focus(), 30);
}
async function annulerPlan(p) {
  if (!await confirmer(t('pl.annuler_titre', { n: p.id }), t('pl.annuler_texte', { n: p.nom }), t('pl.annuler'))) return;
  try { await api(`/api/v1/proposals/${p.id}/cancel`, { method: 'POST', body: {} }); toast(t('pl.annule_ok', { n: p.nom })); rafraichirCompteurs(); router(); }
  catch (e) { toast(e.message, true); }
}
async function arreterPlan(p) {
  if (!await confirmer(t('pl.arreter_titre', { n: p.id }), t(p.etat === 'en_cours' ? 'pl.arreter_texte' : 'pl.arreter_texte_pause', { n: p.nom }), t('pl.arreter'))) return;
  try { await api(`/api/v1/plans-stop/${p.id}`, { method: 'POST', body: {} }); toast(t('pl.arret_ok', { n: p.nom })); rafraichirCompteurs(); router(); }
  catch (e) { toast(e.message, true); }
}
async function proposerRetour(btn, p) {
  btn.disabled = true;
  try {
    const r = await api(`/api/v1/proposals/${p.id}/rollback`, { method: 'POST', body: {} });
    toast(t('pl.retour_ok', { n: r.nom })); rafraichirCompteurs(); location.hash = ancre('plan', { id: r.id, onglet: 'apercu' });
  } catch (e) { toast(e.message, true); } finally { btn.disabled = false; }
}

/* ================================================================== 8. Réglages (#/settings) */
const REGLAGES = [
  ['securite', 'shield', [['quatre_yeux', 'bool'], ['accepter_signature_embarquee', 'bool'], ['compat_inconnue', 'choix', ['avertir', 'bloquer']]]],
  ['inventaire', 'refresh', [['intervalle_inventaire_h', 'entier', 1, 720], ['inventaire_max_h', 'entier', 1, 720], ['delai_connexion_s', 'entier', 2, 120]]],
  ['plans', 'sceau', [['validite_proposition_h', 'entier', 1, 720], ['validite_validation_h', 'entier', 1, 2160]]],
  ['conservation', 'history', [['conservation_jours', 'entier', 30, 3650]]],
];
async function ecranReglages(params, signal) {
  const r = await api('/api/v1/settings', { signal });
  K.reglages = r;
  const err = erreurForm();
  const champs = {};
  const avert = h('div', { class: 'note note-danger', hidden: true }, ic('alert'), h('b', null, t('reg.affaiblit')));
  const affaiblit = () => (r.quatre_yeux && !champs.quatre_yeux()) || (!r.accepter_signature_embarquee && champs.accepter_signature_embarquee()) || (r.compat_inconnue === 'bloquer' && champs.compat_inconnue() !== 'bloquer');
  const cartes = REGLAGES.map(([id, ico, liste]) => carte(t('reg.c_' + id), ico, h('div', { class: 'form-pile' }, liste.map(([k, ty, a, b]) => {
    if (ty === 'bool') {
      const c = caseACocher(t('reg.' + k), r[k]);
      champs[k] = () => c.input.checked;
      c.input.addEventListener('change', () => { avert.hidden = !affaiblit(); });
      return h('div', { class: 'champ' }, c.el, h('div', { class: 'aide' }, t('reg.' + k + '_aide')));
    }
    if (ty === 'choix') {
      const s_ = choix(a.map(v => [v, t('reg.' + k + '_' + v)]), r[k]);
      champs[k] = () => s_.value;
      s_.addEventListener('change', () => { avert.hidden = !affaiblit(); });
      return champ(t('reg.' + k), s_, t('reg.' + k + '_aide'));
    }
    const i = entree({ type: 'number', min: a, max: b, value: r[k], class: 'input input-court' });
    champs[k] = () => Number(i.value);
    champs[k].bornes = [a, b, i];
    return champ(t('reg.' + k), i, t('reg.' + k + '_aide') + ' ' + t('reg.bornes', { a: nf(a), b: nf(b) }));
  }))));
  const bt = h('button', { class: 'btn btn-primary', type: 'submit' }, ic('check'), t('commun.enregistrer'));
  const form = h('form', { class: 'form-pile', novalidate: true }, h('div', { class: 'grille grille-reglages' }, cartes), avert, err, h('div', { class: 'btn-ligne btn-ligne-g' }, bt));
  form.addEventListener('submit', ev => {
    ev.preventDefault();
    const corps = {};
    for (const [k, fn] of Object.entries(champs)) {
      const v = fn();
      if (fn.bornes) { const [a, b, i] = fn.bornes; if (!Number.isInteger(v) || v < a || v > b) { err.textContent = t('reg.err_borne', { c: t('reg.' + k), a: nf(a), b: nf(b) }); i.focus(); return; } }
      corps[k] = v;
    }
    envoyer(bt, err, async () => {
      // affaiblir un réglage de sécurité : le serveur redemande le mot de passe ou le code TOTP (401 auth.reauth)
      K.reglages = await avecReauthKv(v => api('/api/v1/settings', { method: 'PUT', body: v ? Object.assign({}, corps, { reauth: v }) : corps }));
      Object.assign(r, K.reglages);
      avert.hidden = true;
      toast(t('reg.enregistres'));
    });
  });
  return { node: h('div', { class: 'page' }, entete(t('reg.titre'), t('reg.sous')), form) };
}

/* ================================================================== 9. Ports (#/ports, composant commun ports-view.js) */
async function ecranPorts() {
  if (!window.PORTS_DATA || !window.PortsView) throw new Error(t('ports.absent'));
  const zone = h('div', { class: 'card ports-vue' });
  const page = h('div', { class: 'page ports-page' }, entete(t('adm.ports')), zone);
  const theme = () => (document.documentElement.getAttribute('data-theme') === 'clair' ? 'light' : 'dark');
  let courant = theme();
  const rendre = () => window.PortsView.render(zone, window.PORTS_DATA, LANGUE === 'en' ? 'en' : 'fr', courant);
  const obs = new MutationObserver(() => { if (theme() !== courant) { courant = theme(); rendre(); } });
  obs.observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });
  return { node: page, monte: rendre, detruire: () => obs.disconnect() };
}

/* ================================================================== démarrage */
function traduirePage() {
  $$('[data-i18n]').forEach(el => { el.textContent = t(el.dataset.i18n); });
  $$('[data-i18n-attr]').forEach(el => el.dataset.i18nAttr.split(/\s+/).forEach(p => { const [a, k] = p.split(':'); if (a && k) el.setAttribute(a, t(k)); }));
}
function majUtilisateur(moi) {
  K.moi = moi;
  MOI = moi;
  const nom = (moi && moi.utilisateur) || '?';
  $('#tb-nom').textContent = nom;
  $('#tb-role').textContent = moi ? libRole(moi.role) : '';
  $('#tb-avatar').textContent = nom.replace(/^.*\\/, '').replace(/@.*/, '').slice(0, 1).toUpperCase() || '?';
  $('#tb-user').title = t('tb.connecte', { u: nom });
  const adm = $('#nav-admin');
  adm.innerHTML = socleNavAdmin();                      // HTML du socle (libellés échappés par esc())
  adm.hidden = false;
  remplirMenuUtilisateur($('#menu-user'), moi);
}
function basculerMenu(ouvrir) {
  const menu = $('#menu-user'), bt = $('#tb-user');
  const ouvert = ouvrir === undefined ? menu.hidden : ouvrir;
  menu.hidden = !ouvert;
  bt.setAttribute('aria-expanded', String(ouvert));
  if (ouvert) { const p = $('[role="menuitem"]', menu); if (p) p.focus(); }
}
function fermerNavMobile() { document.body.classList.remove('nav-open'); $('#nav-scrim').hidden = true; }
let appliLancee = false, sessionExpiree = false, ancreRetour = '';
function entrerAppli(moi, a) {
  if (!moi) { afficherAcces(false, true); return; }
  sessionExpiree = false;
  majUtilisateur(moi);
  put($('#plein'));
  $('#plein').hidden = true;
  document.body.classList.remove('mode-plein');
  if (a && a !== '#' && a !== '#/' && location.hash !== a) history.replaceState(null, '', location.pathname + a);
  if (!appliLancee) {
    appliLancee = true;
    window.addEventListener('hashchange', () => { basculerMenu(false); router(); });
    setInterval(() => { if (!sessionExpiree && !document.hidden) rafraichirCompteurs(); }, 60000);
    setInterval(() => { if (!sessionExpiree && estAdmin()) chargerMaj(); }, 3600000);
  }
  if (estAdmin()) chargerMaj();
  api('/api/v1/health').then(s => { $('#tb-ver').textContent = 'v' + (s.version || '?'); put($('#nav-foot'), t('nav.version', { v: s.version || '?' })); }).catch(() => {});
  types().catch(() => {});
  rafraichirCompteurs();
  router();
}
function sessionPerdue() {
  if (sessionExpiree || document.body.classList.contains('mode-plein')) return;
  sessionExpiree = true;
  ancreRetour = location.hash;
  if (K.vue && K.vue.detruire) K.vue.detruire();
  K.vue = null; K.seq++;
  basculerMenu(false);
  $$('.voile-dlg, .dlg').forEach(x => x.remove());
  afficherAcces(true);
}
async function afficherAcces(expiree = false, forcerConnexion = false) {
  document.body.classList.add('mode-plein');
  const plein = $('#plein');
  plein.hidden = false;
  let etat, statut = null;
  try {
    etat = await api('/api/v1/auth/methods', { publique: true });
    if (etat.needs_enrollment && !etat.connecte && !forcerConnexion) statut = await api('/api/v1/setup/status', { publique: true });
  } catch (e) {
    put(plein, h('div', { class: 'plein-erreur' }, blocErreur(e), bouton(t('commun.reessayer'), { ico: 'refresh', cls: 'btn-primary', onclick: () => afficherAcces(expiree) })));
    return;
  }
  const a = ancreRetour || location.hash;
  ancreRetour = '';
  if (etat.connecte) { entrerAppli(etat.connecte, a); return; }
  document.title = (statut ? t('wiz.titre_page') : t('cnx.titre')) + ' — kuvago';
  if (statut) ecranAssistant(plein, statut, { methodes: etat, surFin: (moi, vers) => entrerAppli(moi, vers || a) });
  else ecranConnexion(plein, etat, { ancre: a, expiree, surConnecte: moi => entrerAppli(moi, a) });
}
function demarrer() {
  traduirePage();
  const q = $('#tb-q');
  const indice = () => $('#tb-search').classList.toggle('rempli', !!q.value);
  q.addEventListener('input', indice);
  $('#tb-search').addEventListener('submit', ev => { ev.preventDefault(); location.hash = ancre('servers', { q: q.value.trim() }); });
  $('#nav-toggle').addEventListener('click', () => { const on = !document.body.classList.contains('nav-open'); document.body.classList.toggle('nav-open', on); $('#nav-scrim').hidden = !on; });
  $('#nav-scrim').addEventListener('click', fermerNavMobile);
  $('#nav-maj').addEventListener('click', () => { location.hash = '#/updates'; });
  $('#tb-user').addEventListener('click', ev => { ev.stopPropagation(); basculerMenu(); });
  $('#menu-user').addEventListener('click', ev => {
    ev.stopPropagation();
    const b = ev.target.closest('[data-act]');
    if (!b) return;
    basculerMenu(false);
    if (b.dataset.act === 'deconnexion') deconnecterSocle();
    else if (b.dataset.act === 'compte') ouvrirMonCompte();
    else if (b.dataset.act === 'apropos') location.hash = '#/about';
  });
  document.addEventListener('click', () => { if (!$('#menu-user').hidden) basculerMenu(false); });
  document.addEventListener('keydown', ev => { if (ev.key === 'Escape' && !$('#menu-user').hidden) { basculerMenu(false); $('#tb-user').focus(); } });
  const meta = () => { const m = document.querySelector('meta[name="color-scheme"]'); if (m) m.setAttribute('content', kyTheme.actuel() === 'clair' ? 'light' : 'dark'); };
  kyTheme.surChangement(meta); meta();
  const erreur = new URLSearchParams(location.search).get('erreur');
  if (erreur !== null) { ERREUR_RETOUR = erreur; history.replaceState(null, '', location.pathname + location.hash); }
  afficherAcces();
}

window.KUVAGO = { sessionPerdue };
document.addEventListener('DOMContentLoaded', demarrer);
})();
