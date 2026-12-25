/* Assistant Bureau : l'appli du bureau (tranches, banques, quiz, motivation). Fabriquée par belle-equipe-construire.ps1
   à partir du moteur de Haute Courtière et des parties de ce dossier : ne pas modifier ce fichier à la main.
   Les règles, les contacts et les procédures arrivent chiffrés (donnees.enc) : ils s'ouvrent avec le code, gardé sur le téléphone seulement.
   Tout le reste (quiz, priorités, compteurs, réussites) reste dans le stockage de l'appli sur le téléphone. */
'use strict';
const VERSION_APPLI = '1.0';
const NOM_APPLI = 'Assistant Bureau';
const CLE = 'be-v1';
const P = new URLSearchParams(location.search);
const PHOTO = P.has('photo');
if (PHOTO) document.body.classList.add('photo');

/* ---------- Mémoire du téléphone ---------- */
const CTL0 = { banque: 'record', doc: 'facture', montant: '', date: '', pays: 'be', poste: '', solde: '', propres: 'oui' };
let S = { prenom: '', code: '', q: {}, jourQuiz: null, serie: { jour: '', n: 0 }, defis: {}, defisJour: {}, rituel: {}, victoires: [], vuFlash: '',
  bonus: 0, gains: {}, serieMax: 0, niveauVu: null, badgesVus: null, sim: null, not: null,
  compteurs: {}, mesCompteurs: [], objectif: 0, prio: {}, mesGestes: [], gestesOtes: {}, nCtl: 0, ctl: null };
try { if (!P.has('demo')) Object.assign(S, JSON.parse(localStorage.getItem(CLE) || '{}')); } catch (e) {}
/* Le contrôle d'une facture ne se garde pas : ni montant ni date d'un client dans le téléphone */
function garder() { if (P.has('demo')) return; try { localStorage.setItem(CLE, JSON.stringify(Object.assign({}, S, { ctl: null }))); } catch (e) {} }
function prenom() { return S.prenom || (D && D.prenom) || ''; }

/* ---------- Outils ---------- */
const $ = s => document.querySelector(s);
const esc = s => String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
/* Espaces insécables : 1 234 €, 90 %, « … » */
const fx = s => typo(esc(s));
const typo = s => String(s).replace(/(\d) (?=\d{3}\b)/g, '$1 ').replace(/ (%|€|»|:|;|\?|!)/g, ' $1').replace(/« /g, '« ');
const MOIS = ['janvier', 'février', 'mars', 'avril', 'mai', 'juin', 'juillet', 'août', 'septembre', 'octobre', 'novembre', 'décembre'];
const MOIS_C = ['janv.', 'févr.', 'mars', 'avr.', 'mai', 'juin', 'juil.', 'août', 'sept.', 'oct.', 'nov.', 'déc.'];
function aujourdHui() { const j = P.get('jour'); if (j) return j; const d = new Date(); return iso(d); }
function iso(d) { return d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0') + '-' + String(d.getDate()).padStart(2, '0'); }
function dateDe(s) { const [a, m, j] = s.split('-').map(Number); return new Date(a, m - 1, j); }
function plusJours(s, n) { const d = dateDe(s); d.setDate(d.getDate() + n); return iso(d); }
function dCourt(s) { const d = dateDe(s); return d.getDate() + ' ' + MOIS_C[d.getMonth()]; }
function dLong(s) { const d = dateDe(s); return d.getDate() + ' ' + MOIS[d.getMonth()] + ' ' + d.getFullYear(); }
function sansAccent(s) { return String(s).normalize('NFD').replace(/[̀-ͯ]/g, '').toLowerCase(); }
function hash(s) { let h = 0; for (let i = 0; i < s.length; i++) { h = (h * 31 + s.charCodeAt(i)) | 0; } return (h >>> 0).toString(36); }
function graine(s) { let h = 2166136261; for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619); } return () => { h ^= h << 13; h ^= h >>> 17; h ^= h << 5; return ((h >>> 0) % 100000) / 100000; }; }
function melanger(t, r) { t = t.slice(); for (let i = t.length - 1; i > 0; i--) { const k = Math.floor(r() * (i + 1)); [t[i], t[k]] = [t[k], t[i]]; } return t; }
function message(t) { const m = $('#message'); m.textContent = t; m.classList.add('vu'); clearTimeout(message.h); message.h = setTimeout(() => m.classList.remove('vu'), 2600); }


/* ---------- Données chiffrées ---------- */
const b64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
async function dechiffrer(enc, code) {
  const sub = crypto.subtle;
  const base = await sub.importKey('raw', new TextEncoder().encode(code), 'PBKDF2', false, ['deriveBits']);
  const bits = new Uint8Array(await sub.deriveBits({ name: 'PBKDF2', salt: b64(enc.sel), iterations: enc.iter, hash: 'SHA-256' }, base, 512));
  const iv = b64(enc.iv), data = b64(enc.data);
  const kMac = await sub.importKey('raw', bits.slice(32), { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']);
  const tout = new Uint8Array(iv.length + data.length); tout.set(iv); tout.set(data, iv.length);
  if (!(await sub.verify('HMAC', kMac, b64(enc.mac), tout))) throw new Error('code');
  const kAes = await sub.importKey('raw', bits.slice(0, 32), { name: 'AES-CBC' }, false, ['decrypt']);
  const clair = await sub.decrypt({ name: 'AES-CBC', iv }, kAes, data);
  return JSON.parse(new TextDecoder().decode(clair));
}
async function lireEnc() {
  if (window.ENC_ESSAI) return window.ENC_ESSAI;
  const r = await fetch('donnees.enc?t=' + Date.now(), { cache: 'no-store' });
  if (!r.ok) throw new Error('reseau');
  return r.json();
}


/* ---------- État de l'écran ---------- */
let D = null;
const ONGLETS = ['accueil', 'tranches', 'banques', 'simuler', 'quiz', 'bureau', 'flash'];
const V = { onglet: ONGLETS.includes(P.get('ecran')) ? P.get('ecran') : 'accueil',
  page: null, banque: P.get('banque'), ouverts: {}, critere: 0, critereT: 0, rech: '', quiz: null, erreur: '', cas: {}, casVu: false, coches: {}, compte: {}, copie: '',
  sim: P.get('sim') || 'credit', simOuvert: { projet: true, credit: true, menage: true, banque: false }, bq: {}, expl: null, tableau: false };
/* Les règles communes (base) et ce qui est propre à cette appli (plus) arrivent ensemble */
function fusionner(o) {
  if (!o.base) return o;
  const b = o.base, p = o.plus, bur = b.banques.find(x => x.id === 'bureau');
  bur.themes = bur.themes.concat(p.bureau_themes); bur.sources = p.bureau_sources;
  return Object.assign({}, b, p, { quiz: b.quiz.concat(p.quiz).map(q => { const o = melanger(q.c.map((c, i) => i), graine('place ' + q.q)); return Object.assign({}, q, { c: o.map(i => q.c[i]), r: o.indexOf(q.r) }); }) });
}
function matieres() { return (D.sujets || []).concat(D.banques); }

/* ---------- Icônes en plus ---------- */
function iconesEnPlus() {
  Object.assign(IC, {
    tranche: '<path d="M4 18.5h16"/><path d="M5 18.5v-4h4v4M10 18.5V10h4v8.5M15 18.5V5.5h4v13"/>',
    loupe: '<circle cx="10.5" cy="10.5" r="6"/><path d="m15 15 5 5M8 10.7l1.8 1.8 3.3-3.6"/>',
    equipe: '<circle cx="9" cy="8.5" r="3"/><path d="M3.5 19c.6-3.4 2.7-5 5.5-5s4.9 1.6 5.5 5"/><path d="M15 5.8a2.8 2.8 0 0 1 0 5.4M17 14.4c2 .6 3.2 2.2 3.6 4.6"/>',
    carnet: '<path d="M6 3.5h12v17H6zM9 3.5v17M12 8h3.5M12 11.5h3.5"/>'
  });
}

/* ---------- Accueil ---------- */
function auHasard(cle, l) { return l[Math.floor(graine(cle + aujourdHui())() * l.length)]; }
function defiDuJour() {
  const l = D.equipe.defis, j = aujourdHui(), e = S.defisJour[j] || {};
  const i = (Math.floor(graine('dj' + j)() * l.length) + (e.saut || 0)) % l.length;
  return { i, j, fait: !!e.fait, d: l[i] };
}
function nbDefisJour() { return Object.values(S.defisJour || {}).filter(x => x.fait).length; }
function carteDefi() {
  const dj = defiDuJour();
  return `<div class="carte-j${dj.fait ? ' fait' : ''}"><div class="titre">${fx(dj.d.t)}</div><div class="petit">${fx(dj.d.d)}</div>
    <div class="boutons g">${dj.fait ? `<span class="ok-j">${ic('check')}RÉUSSI AUJOURD’HUI</span>` : `<button class="btn plein" data-a="defi-jour-fait">C’EST FAIT</button><button class="btn gris" data-a="defi-jour-autre">UN AUTRE</button>`}</div></div>`;
}
function ecranAccueil() {
  const jq = questionsDuJour(), fait = jq.faits.length >= jq.ids.length && jq.ids.length > 0, reste = jq.ids.length - jq.faits.length;
  const f = D.flashes.slice().sort((a, b) => b.date.localeCompare(a.date))[0];
  const nv = niveau(eclats()), bo = badgesObtenus(), mi = missions(), nm = mi.filter(m => m.ok).length, nf2 = nouveauxFlashs(), se = semaine(), serie = serieAJour();
  const cas = auHasard('cas', D.tranches.cas), et = D.equipe.etapes, ne = et.filter(e => S.defis[e.id]).length, prochaine = et.find(e => !S.defis[e.id]);
  return `<section class="page accueil v2">
    <div class="marque-ligne"><button class="cloche" data-a="onglet" data-v="flash" aria-label="Flash">${ic('cloche')}${nf2 ? `<span class="nb">${nf2}</span>` : ''}</button><div class="marque">ASSISTANT BUREAU</div><button class="points" data-a="reglages" aria-label="Réglages"><i></i><i></i><i></i></button></div>
    <div class="script hello">Bonjour ${esc(prenom())}</div>
    <div class="devise">${fx(auHasard('ph', D.equipe.phrases))}</div>
    <button class="hero" data-a="page" data-v="badges">
      <div class="hero-h"><div class="anneau">${anneau(nv.p)}<span class="nn">${nv.num}</span></div>
        <div class="hg"><div class="sur">NIVEAU ${nv.num}</div><div class="nom">${fx(nv.n)}</div><div class="xp"><b>${nf(nv.x)}</b> éclats${nv.suivant ? ` · encore ${nf(nv.reste)} pour monter` : ''}</div></div></div>
      <div class="barre-or"><i style="width:${Math.round(100 * nv.p)}%"></i></div>
      <div class="hero-stats"><span>${ic('flamme')}<em><b>${serie}</b> jour${serie > 1 ? 's' : ''}</em></span><span>${ic('trophee')}<em><b>${bo.length}/${BADGES.length}</b> badges</em></span><span>${ic('courbe')}<em><b>${se.total}</b> cette semaine</em></span></div>
    </button>
    <div class="bloc"><div class="k"><span class="label">MES MISSIONS DU JOUR</span><span class="bonus">${nm === 3 ? 'RÉUSSI · +20' : '+20 SI 3 SUR 3'}</span></div>
      <div class="missions">${mi.map(m => `<button class="mission${m.ok ? ' ok' : ''}" ${m.ok ? '' : `data-a="${m.a}" data-v="${m.v}"`}><span class="mc">${ic(m.ok ? 'check' : m.ic)}</span><span class="mt">${fx(m.t)}</span></button>`).join('')}</div>
      ${!fait ? `<div class="boutons" style="margin-top:14px"><button class="btn plein" data-a="quiz-jour">${jq.faits.length ? 'CONTINUER MES QUESTIONS' : 'MES 5 QUESTIONS'} · ${reste} RESTANTE${reste > 1 ? 'S' : ''}</button></div>` : ''}</div>
    <div class="tuiles">
      <button class="tuile" data-a="page" data-v="controle"><span class="ti">${ic('loupe')}</span><span class="tt">Contrôler une facture</span><span class="td">Peut-elle partir ?</span></button>
      <button class="tuile" data-a="page" data-v="contacts"><span class="ti">${ic('tel')}</span><span class="tt">Qui contacter</span><span class="td">La bonne adresse</span></button>
      <button class="tuile" data-a="sim-go" data-v="credit"><span class="ti">${ic('calcul')}</span><span class="tt">Simuler un crédit</span><span class="td">Et les frais de notaire</span></button>
      <button class="tuile" data-a="page" data-v="comparer"><span class="ti">${ic('balance')}</span><span class="tt">Comparer</span><span class="td">Les banques côte à côte</span></button>
    </div>
    <div class="bloc"><div class="k"><span class="label">LE CAS DU JOUR</span><button class="voir" data-a="onglet" data-v="tranches">LES TRANCHES ›</button></div>
      <div class="cas-j"><div class="titre">${fx(cas.q)}</div><div class="petit">${fx(nomBanque(cas.b))}. Que fais-tu ?</div>
      ${V.casVu ? `<div class="explic"><div class="label">${ic('ampoule')}<span>LA RÉPONSE</span></div><div class="e">${chiffres(fx(cas.r))}</div><div class="s">${ic('doc')}<span>${fx(cas.s)}</span></div></div>` : `<div class="boutons g"><button class="btn" data-a="cas-jour">VOIR LA RÉPONSE</button></div>`}</div></div>
    <div class="bloc"><div class="k"><span class="label">LE DÉFI DU BUREAU</span></div>${carteDefi()}</div>
    ${prochaine ? `<div class="bloc" data-a="page" data-v="etapes"><div class="k"><span class="label">MON CHEMIN AU BUREAU</span><span class="voir">ÉTAPE ${ne + 1} SUR ${et.length} ›</span></div>
      <div class="titre">${fx(prochaine.t)}</div><div class="jauge"><i style="width:${Math.round(100 * ne / et.length)}%"></i></div></div>` : ''}
    ${f ? `<div class="bloc" data-a="onglet" data-v="flash"><div class="k"><span class="label">LE DERNIER FLASH</span><span class="voir">VOIR ›</span></div>
      <div class="titre">${f.date > (S.vuFlash || '') ? '<span class="tagn">NOUVEAU</span> ' : ''}${fx(nomBanque(f.b))} : ${fx(f.titre)}</div><div class="petit src">${dLong(f.date)}</div></div>` : ''}
  </section>`;
}

/* ---------- Tranches ---------- */
function trBanque(id) { return D.tranches.banques.find(x => x.id === id) || D.tranches.banques[0]; }
function ecranTranches() {
  const t = D.tranches, ex = t.exemple;
  return `<section class="page">
    ${tete('Les tranches')}
    <div class="intro">${fx(t.intro)}</div>
    <div class="carte"><div class="in"><div class="script">Contrôler une facture</div>
      <div class="petit">La banque, le montant, la date : tu sais tout de suite si elle peut partir.</div>
      <div class="boutons"><button class="btn plein" data-a="page" data-v="controle">COMMENCER</button></div></div></div>
    <div class="section"><div class="script">Banque par banque</div></div>
    <div class="liste">${t.banques.map(b => `<button class="ligne-l banque-l" data-a="tranche" data-v="${b.id}">${badge(b)}<div class="g"><div class="n">${fx(b.nom)}</div><div class="petit">${fx(b.resume)}</div></div><span class="fl">›</span></button>`).join('')}
      <button class="ligne-l banque-l" data-a="page" data-v="tr-comparer"><span class="rond">${ic('balance')}</span><div class="g"><div class="n">Côte à côte</div><div class="petit">Une règle, les 4 banques</div></div><span class="fl">›</span></button></div>
    <div class="section"><div class="script">Comment ça marche</div></div>
    <div class="notion grande"><span><b>C’est quoi ?</b> ${fx(t.definition)}</span></div>
    <div class="etapes">${t.etapes.map(e => `<div class="etape"><div class="t">${fx(e.t)}</div><div class="d">${fx(e.d)}</div></div>`).join('')}</div>
    <div class="section"><div class="script">Un chantier en exemple</div></div>
    <div class="petit centre" style="margin:4px 34px 0">${fx(ex.titre)}</div>
    <div class="chantier">${ex.lignes.map(l => `<div class="ch-l"><div class="h"><span class="n">${fx(l.n)}</span><b>${eur(l.m)}</b></div><div class="h2"><span class="q">${fx(l.q)}</span><span class="petit">${l.reste ? 'il reste ' + eur(l.reste) + ' de crédit' : 'le crédit est entièrement versé'}</span></div><div class="jauge"><i style="width:${100 * l.reste / ex.credit}%"></i></div></div>`).join('')}</div>
    <div class="note" style="margin-top:14px">${fx(ex.note)}</div>
    <div class="section"><div class="script">Que faire si…</div></div>
    <div class="petit centre" style="margin:4px 34px 0">Touche une situation pour voir la réponse.</div>
    <div class="cas-l">${t.cas.map((c, i) => `<button class="cas${V.cas[i] ? ' ouvert' : ''}" data-a="cas" data-v="${i}"><span class="h"><span class="q">${fx(c.q)}</span><span class="ch">›</span></span><span class="b">${fx(nomBanque(c.b).toUpperCase())}</span>${V.cas[i] ? `<span class="r">${chiffres(fx(c.r))}</span><span class="s">${ic('doc')}<span>${fx(c.s)}</span></span>` : ''}</button>`).join('')}</div>
    <div class="liste" style="margin-top:28px">
      <button class="ligne-l banque-l" data-a="page" data-v="lexique"><span class="rond">${ic('livre')}</span><div class="g"><div class="n">Les mots</div><div class="petit">${t.lexique.length} mots à connaître</div></div><span class="fl">›</span></button>
      <button class="ligne-l banque-l" data-a="quiz-libre" data-v="tranches"><span class="rond">${ic('etoile')}</span><div class="g"><div class="n">M’entraîner</div><div class="petit">10 questions sur les tranches</div></div><span class="fl">›</span></button></div>
  </section>`;
}
function ecranTranche(id) {
  const b = trBanque(id), co = V.coches[id] || {}, n = b.controle.length, nc = b.controle.filter((x, i) => co[i]).length;
  return `<section class="page">
    ${tete(b.nom, true, b.nom.length > 14)}
    <div class="logo-fiche">${badge(b, 'grand')}</div>
    <div class="intro">${fx(b.resume)}</div>
    <div class="cles" style="margin-top:22px">${b.cles.map(c => `<div class="cle"><div class="v">${fx(c.v)}</div><div class="l">${fx(c.l.toUpperCase())}</div>${c.d ? `<div class="d">${fx(c.d)}</div>` : ''}</div>`).join('')}</div>
    <div class="notion grande"><span><b>La règle d’or.</b> ${chiffres(fx(b.or))}</span></div>
    <div class="section"><div class="script">Le circuit</div></div>
    <div class="etapes">${b.circuit.map(e => `<div class="etape"><div class="t">${fx(e.t)}</div>${e.d ? `<div class="d">${chiffres(fx(e.d))}</div>` : ''}</div>`).join('')}</div>
    <div class="section" id="liste-${b.id}"><div class="script">Ma liste avant l’envoi</div></div>
    <div class="petit centre" style="margin:4px 34px 0">${nc} sur ${n} vérifié${nc > 1 ? 's' : ''}. Rien n’est gardé : elle repart à zéro pour chaque facture.</div>
    <div class="jauge large"><i style="width:${Math.round(100 * nc / n)}%"></i></div>
    <div class="coches">${b.controle.map((x, i) => `<button class="coche-l${co[i] ? ' fait' : ''}" data-a="tr-coche" data-v="${i}"><span class="coche${co[i] ? ' ok' : ''}"></span><span class="g"><span class="t">${chiffres(fx(x.t))}</span>${x.d ? `<span class="petit">${fx(x.d)}</span>` : ''}</span></button>`).join('')}</div>
    ${nc === n ? `<div class="hero-res fin"><div class="label">TOUT EST VÉRIFIÉ</div><div class="script">Elle est prête</div><div class="sous">Montre-la à ${fx(D.equipe.relecteurs)} : elle part avec leur accord.</div>
      <div class="boutons" style="margin-top:16px">${V.compte[id] ? `<span class="ok-j">${ic('check')}COMPTÉE CETTE SEMAINE</span>` : `<button class="btn plein" data-a="tr-compter">LA COMPTER DANS MA SEMAINE</button>`}<button class="btn gris" data-a="tr-zero">FACTURE SUIVANTE</button></div></div>` : ''}
    ${b.mail ? `<div class="section"><div class="script">Le mail</div></div>
    <div class="mail-m"><div class="lm"><span>De</span><b>${fx(b.mail.de)}</b></div><div class="lm"><span>À</span><b>${esc(b.mail.a)}</b><button class="lien" data-a="copier" data-v="${esc(b.mail.a)}">${V.copie === b.mail.a ? 'COPIÉ' : 'COPIER'}</button></div><div class="lm"><span>Objet</span><b>${fx(b.mail.objet)}</b></div>
      <div class="corps-m">${fx(b.mail.corps).replace(/\n/g, '<br>')}</div><div class="boutons"><button class="btn" data-a="copier-mail" data-v="${b.id}">${V.copie === 'mail-' + b.id ? 'TEXTE COPIÉ' : 'COPIER LE TEXTE'}</button></div></div>` : ''}
    <div class="section"><div class="script">Les pièges</div></div>
    <div class="pieges">${b.pieges.map(p => `<div class="regle attention"><div class="tag">${ic('alerte')}<span>ATTENTION</span></div><div class="t">${chiffres(fx(p))}</div></div>`).join('')}</div>
    <div class="sources"><div class="label">SOURCES</div>${b.sources.map(s => `<p>${ic('doc')}<span>${fx(s)}</span></p>`).join('')}</div>
    <div class="boutons bas"><button class="btn plein" data-a="controle-go" data-v="${b.id}">CONTRÔLER UNE FACTURE</button><button class="btn" data-a="banque" data-v="${b.id}">SES RÈGLES DE CRÉDIT</button></div>
  </section>`;
}
function ecranTrComparer() {
  const c = D.tranches.comparer, l = c.lignes[V.critereT] || c.lignes[0];
  return `<section class="page">${tete('Côte à côte', true)}
    <div class="intro">Une règle sur les tranches, les 4 banques.</div>
    <div class="pills">${c.lignes.map((x, i) => `<button class="pill${i === V.critereT ? ' actif' : ''}" data-a="critere-t" data-v="${i}">${fx(x.c.toUpperCase())}</button>`).join('')}</div>
    <div class="notion grande"><span><b>C’est quoi ?</b> ${fx(c.definitions[l.c] || '')}</span></div>
    <div class="cmp">${c.colonnes.map((id, i) => `<div class="r r-logo">${badge({ id, nom: nomBanque(id) })}<div><div class="n">${fx(nomBanque(id).toUpperCase())}</div><div class="v">${chiffres(fx(l.v[i]))}</div></div></div>`).join('')}</div>
    <div class="note">${fx(c.source)}.</div></section>`;
}
function ecranLexique() {
  return `<section class="page">${tete('Les mots', true)}<div class="intro">Le vocabulaire des tranches, en une phrase.</div>
    <div class="liste">${D.tranches.lexique.map(x => `<div class="mot-l"><div class="n">${fx(x.m)}</div><div class="d">${fx(x.d)}</div></div>`).join('')}</div></section>`;
}

/* ---------- Le contrôleur de facture ---------- */
function plusMois(s, n) { const d = dateDe(s), j = d.getDate(); d.setDate(1); d.setMonth(d.getMonth() + n); const m = new Date(d.getFullYear(), d.getMonth() + 1, 0).getDate(); d.setDate(Math.min(j, m)); return iso(d); }
function joursEntre(a, b) { return Math.round((dateDe(b) - dateDe(a)) / 86400000); }
function calculCtl() {
  const c = S.ctl, b = trBanque(c.banque), r = b.regles, L = [], m = num(c.montant), j = aujourdHui();
  const a = (e, t, d) => L.push({ e, t, d: (d || '').replace('@R', D.equipe.relais) });
  let doc = r.docs[c.doc];
  if (c.doc === 'ticket' && r.ticketMax && m >= r.ticketMax) doc = { e: 'non', t: `Un ticket ne suffit plus dès ${eur(r.ticketMax)}`, d: 'Demande une facture.' };
  a(doc.e, doc.t, doc.d);
  if (m > 0) {
    if (r.min) { if (m >= r.min) a('ok', `Au-dessus du minimum de ${eur(r.min)}`); else a('non', `Sous le minimum de ${eur(r.min)}`, r.sousMin); }
    else if (m < 2500) a('cond', 'Petit montant', `Nos documents ne donnent pas de minimum pour ${b.nom}. Demande à @R s’il vaut mieux regrouper.`);
  }
  if (c.date) {
    if (c.date > j) a('cond', 'La date est dans le futur', 'Relis-la sur la facture.');
    else if (r.mois) {
      const lim = plusMois(c.date, r.mois), reste = joursEntre(j, lim);
      if (reste < 0) a('non', `Trop ancienne depuis le ${dLong(lim)}`, `${b.nom} demande ${r.mois} mois au plus. Demande à @R ce qu’on peut faire.`);
      else if (reste <= 14) a('cond', `Elle est valable jusqu’au ${dLong(lim)}`, reste === 0 ? 'C’est le dernier jour : elle passe en premier.' : `Il reste ${reste} jour${reste > 1 ? 's' : ''} : elle passe en premier.`);
      else a('ok', `Valable jusqu’au ${dLong(lim)}`, `Il reste ${reste} jours.`);
    } else a('ok', 'Pas d’âge maximum dans nos documents', 'Envoie-la quand même sans attendre.');
  }
  if (c.pays === 'autre') { if (r.pays === 'voisins') a('non', 'Pays refusé', 'Seulement la Belgique, la France, les Pays-Bas, l’Allemagne et le Luxembourg. Dis-le tout de suite à @R.'); else a('cond', 'Entreprise étrangère', 'Pas de règle écrite pour cette banque. Demande à @R avant de préparer l’envoi.'); }
  else if (c.pays === 'voisin') a(r.pays === 'voisins' ? 'ok' : 'cond', r.pays === 'voisins' ? 'Pays voisin accepté' : 'Entreprise d’un pays voisin', r.pays === 'voisins' ? '' : 'Pas de règle écrite pour cette banque. Demande à @R.');
  if (c.propres === 'non') a('non', 'Les fonds propres passent d’abord', 'Le client utilise d’abord son argent prévu pour les travaux.');
  const po = num(c.poste), so = num(c.solde);
  if (m > 0 && po > 0) { if (m > po) a('cond', `Le poste est dépassé de ${eur(m - po)}`, r.poste); else a('ok', 'Le budget du poste suffit', `Il restera ${eur(po - m)} sur ce poste.`); }
  if (m > 0 && so > 0) { if (m > so) a('cond', `La facture dépasse le solde de ${eur(m - so)}`, r.solde); else a('ok', 'Le solde du crédit suffit', `Il restera ${eur(so - m)}.`); }
  const e = L.some(x => x.e === 'non') ? 'non' : L.some(x => x.e === 'cond') ? 'cond' : 'ok';
  return { b, L, e, complet: m > 0 && !!c.date };
}
function ecranControle() {
  const c = S.ctl;
  return `<section class="page">${tete('Contrôler', true)}
    <div class="intro">Une facture, quelques réponses, et tu sais si elle peut partir.</div>
    <div class="carte-sim ctl">
      ${choix('ctl', 'banque', 'Le crédit est chez', D.tranches.banques.map(b => [b.id, b.id === 'bnp' ? 'BNP' : b.nom.split(' ')[0]]))}
      ${choix('ctl', 'doc', 'Le client m’a envoyé', [['facture', 'Une facture'], ['acompte', 'Une facture d’acompte'], ['devis', 'Un devis ou une pro forma'], ['ticket', 'Un ticket']])}
      ${champ('ctl', 'montant', 'Montant TVA comprise', '€', '', '0')}
      <label class="chp"><span class="cl">Date de la facture</span><span class="cv"><input type="date" data-o="ctl" data-k="date" value="${esc(c.date)}" max="${aujourdHui()}"></span></label>
      ${choix('ctl', 'pays', 'L’entreprise est', [['be', 'Belge'], ['voisin', 'D’un pays voisin'], ['autre', 'D’ailleurs']])}
      ${choix('ctl', 'propres', 'Le client a déjà utilisé ses fonds propres ?', [['oui', 'Oui, ou aucun prévu'], ['non', 'Pas encore']])}
      ${champ('ctl', 'poste', 'Budget qui reste pour ce poste', '€', 'Dans le plan de tranches. Facultatif.', '')}
      ${champ('ctl', 'solde', 'Solde du crédit travaux', '€', 'Dans le dernier courrier de la banque. Facultatif.', '')}
    </div><div id="ctl-res">${resultatsCtl()}</div>
    <div class="note">Pas de nom de client ici : rien n’est gardé dans le téléphone.</div>
  </section>`;
}
function resultatsCtl() {
  const r = calculCtl(), M = { ok: ['Elle peut partir', 'Reste ta liste à cocher, puis l’accord de ' + D.equipe.relecteurs_de + '.'], cond: ['Presque', 'Un point demande ton attention avant l’envoi.'], non: ['Pas encore', 'Règle d’abord ce qui bloque.'] };
  const nc = r.L.filter(x => x.e === 'cond').length;
  const t = !r.complet && r.e !== 'non' ? ['On continue', 'Ajoute le montant et la date de la facture.'] : r.e === 'cond' && nc > 1 ? ['Presque', `${nc} points demandent ton attention avant l’envoi.`] : M[r.e];
  const ord = { non: 0, cond: 1, ok: 2 };
  return `<div class="hero-res fin"><div class="hr-b" style="margin-top:0">${badge(r.b)}</div><div class="script">${fx(t[0])}</div><div class="sous">${fx(t[1])}</div></div>
    <div class="ctl-l">${r.L.slice().sort((a, b) => ord[a.e] - ord[b.e]).map(x => `<div class="cl-r ${x.e}"><span class="pm-i">${ic(x.e === 'ok' ? 'check' : x.e === 'cond' ? 'oeil' : 'croix')}</span><div><div class="t">${chiffres(fx(x.t))}</div>${x.d ? `<div class="petit">${chiffres(fx(x.d))}</div>` : ''}</div></div>`).join('')}</div>
    <div class="boutons bas"><button class="btn plein" data-a="tranche-liste" data-v="${r.b.id}">MA LISTE ${fx(court(r.b))}</button><button class="btn gris" data-a="ctl-zero">UNE AUTRE FACTURE</button></div>`;
}

/* ---------- Bureau : ce qui avance se voit ---------- */
function lundi(s) { const d = dateDe(s), k = (d.getDay() + 6) % 7; return plusJours(s, -k); }
function compteurs() { return D.equipe.compteurs.concat(S.mesCompteurs || []); }
function totalJour(j) { return Object.values(S.compteurs[j] || {}).reduce((s, x) => s + x, 0); }
function semaine(ref) {
  const l = lundi(ref || aujourdHui()), jours = [0, 1, 2, 3, 4, 5, 6].map(k => plusJours(l, k)), parJour = jours.map(totalJour), par = {};
  jours.forEach(j => Object.entries(S.compteurs[j] || {}).forEach(([k, v]) => { par[k] = (par[k] || 0) + v; }));
  return { lundi: l, jours, parJour, par, total: parJour.reduce((s, x) => s + x, 0), objectif: S.objectif || D.equipe.objectif };
}
function compter(id, n) {
  const j = aujourdHui(), c = S.compteurs[j] || (S.compteurs[j] = {}), avant = semaine();
  c[id] = Math.max(0, (c[id] || 0) + n); if (!c[id]) delete c[id];
  const s = semaine(); garder();
  if (n > 0 && avant.total < s.objectif && s.total >= s.objectif && gagner('objectif-' + s.lundi, 50)) return 'objectif';
  return '';
}
function prioDuJour() { return (S.prio[aujourdHui()] || []).filter(p => p && p.t); }
function ecranBureau() {
  const s = semaine(), mx = Math.max(1, ...s.parJour), j = aujourdHui(), pr = prioDuJour(), prec = semaine(plusJours(s.lundi, -7)).total;
  const et = D.equipe.etapes, ne = et.filter(e => S.defis[e.id]).length, ge = gestes(), rit = S.rituel[j] || {}, tg = ge.matin.concat(ge.soir), ng = tg.filter(x => rit[x.id]).length;
  const nj = s.parJour[5] || s.parJour[6] ? 7 : 5;
  return `<section class="page">
    ${tete('Mon bureau')}
    <div class="intro">Ce qui avance se voit.</div>
    <div class="carte"><div class="in"><div class="script">Ma semaine</div>
      <div class="montant" style="margin-top:14px">${s.total}<span class="sur">/ ${s.objectif}</span></div>
      <div class="petit">${s.total >= s.objectif ? 'Objectif atteint. Bravo.' : s.total === 0 ? 'Chaque chose finie compte. Commence par une.' : `Encore ${s.objectif - s.total} pour ton objectif.`}${prec ? ` La semaine passée : ${prec}.` : ''}</div>
      <div class="sem">${s.parJour.slice(0, nj).map((v, i) => `<div class="sj${s.jours[i] === j ? ' auj' : ''}"><span class="sv">${v || ''}</span><span class="sb"><i style="height:${Math.round(100 * v / mx)}%"></i></span><span class="sl">${'LMMJVSD'.charAt(i)}</span></div>`).join('')}</div>
      <div class="boutons"><button class="btn gris" data-a="objectif">CHANGER MON OBJECTIF</button></div></div></div>
    <div class="section"><div class="script">J’ai fini quelque chose</div></div>
    <div class="cpts">${compteurs().map(c => `<div class="cpt"><span class="rond">${ic(c.ic || 'etoile')}</span><span class="t">${fx(c.t)}</span><button class="mp" data-a="moins" data-v="${c.id}" aria-label="Enlever" ${(S.compteurs[j] || {})[c.id] ? '' : 'disabled'}>−</button><b>${s.par[c.id] || 0}</b><button class="mp pl" data-a="plus" data-v="${c.id}" aria-label="Ajouter">+</button></div>`).join('')}</div>
    <div class="boutons" style="margin-top:14px"><button class="btn gris" data-a="mon-compteur">+ UN COMPTEUR À MOI</button></div>
    <div class="section"><div class="script">Mes 3 priorités</div></div>
    ${pr.length ? `<div class="coches">${pr.map((p, i) => `<button class="coche-l${p.fait ? ' fait' : ''}" data-a="prio" data-v="${i}"><span class="coche${p.fait ? ' ok' : ''}"></span><span class="t">${fx(p.t)}</span></button>`).join('')}</div><div class="boutons" style="margin-top:14px"><button class="btn gris" data-a="prio-ecrire">MODIFIER</button></div>`
      : `<div class="petit centre" style="margin:4px 34px 0">Écris-les avant d’ouvrir tes mails, la plus importante d’abord.</div><div class="boutons" style="margin-top:14px"><button class="btn plein" data-a="prio-ecrire">ÉCRIRE MES PRIORITÉS</button></div>`}
    <div class="liste" style="margin-top:36px">
      <button class="ligne-l" data-a="page" data-v="etapes"><span class="rond">${ic('escalier')}</span><div class="g"><div class="n">Mon chemin au bureau</div><div class="petit">${ne} étape${ne > 1 ? 's' : ''} sur ${et.length}</div></div><span class="fl">›</span></button>
      <button class="ligne-l" data-a="page" data-v="gestes"><span class="rond">${ic('check')}</span><div class="g"><div class="n">Mes gestes du jour</div><div class="petit">${ng} sur ${tg.length} aujourd’hui</div></div><span class="fl">›</span></button>
      <button class="ligne-l" data-a="page" data-v="carnet"><span class="rond">${ic('carnet')}</span><div class="g"><div class="n">Mon carnet de réussites</div><div class="petit">${S.victoires.length} réussite${S.victoires.length > 1 ? 's' : ''} notée${S.victoires.length > 1 ? 's' : ''}</div></div><span class="fl">›</span></button>
      <button class="ligne-l" data-a="page" data-v="contacts"><span class="rond">${ic('equipe')}</span><div class="g"><div class="n">Qui contacter</div><div class="petit">Banques, experts, assurances, bureau</div></div><span class="fl">›</span></button>
    </div>
    <div class="science"><div class="label">POURQUOI ÇA MARCHE</div><p>Deux chercheurs ont suivi 238 personnes au travail, avec près de 12 000 notes de journal. Ce qui rend une journée bonne, plus que tout le reste, c’est d’avancer sur un travail qui compte, même d’un petit pas.</p><div class="s">Amabile et Kramer, « The Power of Small Wins », 2011</div></div>
  </section>`;
}
function gestes() {
  const g = D.equipe.gestes, f = q => g[q].concat((S.mesGestes || []).filter(x => x.q === q)).filter(x => !(S.gestesOtes || {})[x.id]);
  return { matin: f('matin'), soir: f('soir') };
}
function ecranGestes() {
  const j = aujourdHui(), rit = S.rituel[j] || {}, g = gestes();
  const l = t => t.map(x => `<div class="coche-l${rit[x.id] ? ' fait' : ''}"><button class="coche${rit[x.id] ? ' ok' : ''}" data-a="rituel" data-v="${x.id}" aria-label="Fait"></button><span class="g" data-a="rituel" data-v="${x.id}"><span class="t">${fx(x.t)}</span></span><button class="retirer" data-a="geste-oter" data-v="${x.id}" aria-label="Retirer">×</button></div>`).join('') || '<div class="note" style="margin:14px 0">Ajoute ton premier geste.</div>';
  return `<section class="page">${tete('Mes gestes', true)}
    <div class="intro">Les petites habitudes qui rendent la journée légère.</div>
    <div class="section" style="margin-top:28px"><div class="script">Le matin</div></div><div class="coches mes-defis">${l(g.matin)}</div>
    <div class="boutons" style="margin-top:12px"><button class="btn gris" data-a="geste-ajouter" data-v="matin">+ AJOUTER</button></div>
    <div class="section"><div class="script">Avant de partir</div></div><div class="coches mes-defis">${l(g.soir)}</div>
    <div class="boutons" style="margin-top:12px"><button class="btn gris" data-a="geste-ajouter" data-v="soir">+ AJOUTER</button></div>
    <div class="section"><div class="script">Mes règles d’or</div></div>
    <div class="etapes">${D.equipe.regles_or.map(s => `<div class="etape"><div class="d">${fx(s)}</div></div>`).join('')}</div>
    <div class="science"><div class="label">POURQUOI ÇA MARCHE</div><p>Décider à l’avance « si telle situation arrive, alors je fais ceci » aide nettement à tenir ses objectifs : c’est ce que montre une synthèse de 94 études.</p><div class="s">Gollwitzer et Sheeran, 2006</div></div>
  </section>`;
}
function ecranEtapes() {
  const et = D.equipe.etapes, nd = et.filter(d => S.defis[d.id]).length, cur = et.findIndex(d => !S.defis[d.id]);
  return `<section class="page">${tete('Mon chemin', true)}
    <div class="intro">8 étapes pour être à l’aise partout au bureau.</div>
    <div class="jauge large" style="margin-top:22px"><i style="width:${Math.round(100 * nd / et.length)}%"></i></div>
    <div class="escalier">${et.map((d, k) => { const ok = S.defis[d.id]; return `<button class="marche${ok ? ' fait' : ''}${k === cur ? ' actuelle' : ''}" data-a="defi" data-v="${d.id}"><span class="num">${ok ? ic('check') : k + 1}</span><span class="g"><span class="t">${fx(d.t)}${k === cur ? '<span class="tagn">EN COURS</span>' : ''}</span><span class="petit">${ok ? 'Réussi le ' + dLong(ok) : fx(d.d)}</span></span></button>`; }).join('')}</div>
    <div class="note">Touche une étape quand tu l’as faite. L’ordre est une idée : prends celles qui se présentent.</div>
    <div class="science"><div class="label">POURQUOI UNE LISTE</div><p>Dans 8 hôpitaux, une simple liste à cocher autour des opérations a fait passer les complications de 11 % à 7 % des patients. La tienne sert à la même chose : ne rien oublier, même un jour chargé.</p><div class="s">Haynes et al., New England Journal of Medicine, 2009</div></div>
  </section>`;
}
function ecranCarnet() {
  const v = S.victoires.slice().reverse().slice(0, 40), s = semaine();
  return `<section class="page">${tete('Mon carnet', true)}
    <div class="intro">Une phrase par jour : ce que tu as fini, appris ou débloqué.</div>
    <div class="boutons" style="margin-top:22px"><button class="btn plein" data-a="victoire">+ MA RÉUSSITE DU JOUR</button></div>
    ${v.length ? `<div class="liste">${v.map(x => `<div class="ligne-l"><div class="g"><div class="n" style="font-size:17px">${fx(x.t)}</div><div class="petit">${dLong(x.d)}</div></div></div>`).join('')}</div>` : `<div class="note">Ton carnet est vide. La première page est pour aujourd’hui.</div>`}
    ${s.total ? `<div class="section"><div class="script">Cette semaine</div></div><div class="lignes-b">${compteurs().filter(c => s.par[c.id]).map(c => `<div class="lb"><span>${fx(c.t)}</span><b>${s.par[c.id]}</b></div>`).join('')}<div class="lb total"><span>Total</span><b>${s.total}</b></div></div>` : ''}
    <div class="science"><div class="label">POURQUOI ÇA MARCHE</div><p>Noter ses progrès aide à atteindre ses objectifs, et l’effet est plus fort quand c’est écrit quelque part : c’est le résultat d’une synthèse de 138 études.</p><div class="s">Harkin et al., Psychological Bulletin, 2016</div></div>
  </section>`;
}
function ecranContacts() {
  return `<section class="page">${tete('Qui contacter', true)}
    <div class="intro">La bonne adresse, et le bon ton.</div>
    ${D.equipe.contacts.map(g => `<div class="section"><div class="script">${fx(g.g)}</div></div><div class="liste">${g.l.map(c => `<div class="ct"><div class="n">${fx(c.n)}</div><div class="petit">${fx(c.p)}</div>
      <div class="ca-l"><span class="ad">${esc(c.m)}</span><button class="lien" data-a="copier" data-v="${esc(c.m)}">${V.copie === c.m ? 'COPIÉ' : 'COPIER'}</button></div>${c.tel ? `<div class="ca-l"><a class="ad" href="tel:${esc(c.tel.replace(/\s/g, ''))}">${esc(c.tel)}</a></div>` : ''}${c.x ? `<div class="petit ton">${fx(c.x)}</div>` : ''}</div>`).join('')}</div>`).join('')}
    <div class="note">Les coordonnées d’un client restent dans son dossier.</div>
  </section>`;
}

/* ---------- Flash ---------- */
function ecranFlash() {
  const f = D.flashes.slice().sort((a, b) => b.date.localeCompare(a.date)), vu = S.vuFlash || '';
  return `<section class="page">
    ${tete('Flash')}
    <div class="intro">Les changements de taux et de conditions, dès qu’ils sont dans l’appli.</div>
    <div class="liste" style="margin-top:26px">${f.map(x => `<div class="flash"><div class="h"><span class="b">${fx(nomBanque(x.b).toUpperCase())}${x.date > vu ? '<span class="pastille"></span>' : ''}</span><span class="d">${dCourt(x.date)}</span></div>
      <div class="n">${fx(x.titre)}</div><div class="t">${fx(x.texte)}</div><div class="s">Source : ${fx(x.s)}</div></div>`).join('')}</div>
    <div class="note">Règles à jour au ${dLong(D.maj)}.</div>
  </section>`;
}

/* ---------- Réglages et feuilles ---------- */
function feuille(html) { const f = $('#feuille'); f.innerHTML = `<div class="f">${html}</div>`; f.hidden = false; }
function fermerFeuille() { $('#feuille').hidden = true; $('#feuille').innerHTML = ''; }
function saisie(titre, label, id, action, bouton, ph, valeur) {
  feuille(`<div class="script">${fx(titre)}</div><div class="champ"><div class="label">${fx(label)}</div><textarea id="${id}" maxlength="200" placeholder="${esc(ph || '')}">${esc(valeur || '')}</textarea></div>
    <div class="boutons"><button class="btn plein" data-a="${action}">${bouton}</button><button class="btn gris" data-a="fermer">ANNULER</button></div>`);
  setTimeout(() => { const t = $('#' + id); if (t) t.focus(); }, 50);
}
function feuilleReglages() {
  feuille(`<div class="script">Réglages</div>
    <div class="champ"><div class="label">MON PRÉNOM</div><input id="prenom" value="${esc(prenom())}" autocomplete="off"></div>
    <div class="boutons"><button class="btn plein" data-a="prenom-ok">ENREGISTRER</button></div>
    <div class="boutons"><button class="btn gris" data-a="quiz-zero">REMETTRE MON QUIZ À ZÉRO</button></div>
    <div class="boutons"><button class="btn gris" data-a="oublier">OUBLIER MON CODE SUR CE TÉLÉPHONE</button></div>
    <div class="petit">${NOM_APPLI} ${VERSION_APPLI} · règles à jour au ${D ? dLong(D.maj) : ''}</div>
    <div class="boutons"><button class="btn gris" data-a="fermer">FERMER</button></div>`);
}

/* ---------- Quiz : questions, boîtes et révisions espacées ---------- */
const DELAIS = [1, 3, 7, 14, 30];
function questions() { return (D.quiz || []).map(q => Object.assign({ id: q.b + '-' + hash(q.q) }, q)); }
function questionsDuJour() {
  const j = aujourdHui();
  if (S.jourQuiz && S.jourQuiz.jour === j) return S.jourQuiz;
  const r = graine('hc' + j), toutes = questions();
  const dues = toutes.filter(q => S.q[q.id] && S.q[q.id].next <= j).sort((a, b) => S.q[a.id].box - S.q[b.id].box);
  const neuves = melanger(toutes.filter(q => !S.q[q.id]), r);
  const ids = dues.concat(neuves).slice(0, 5).map(q => q.id);
  S.jourQuiz = { jour: j, ids, faits: [], bons: 0 }; garder();
  return S.jourQuiz;
}
function noter(id, juste) {
  const j = aujourdHui(), e = S.q[id] || { box: 0, vu: 0, bons: 0 };
  e.vu++; if (juste) { e.bons++; e.box = Math.min(e.box + 1, DELAIS.length); e.next = plusJours(j, DELAIS[e.box - 1] || 1); }
  else { e.box = 0; e.next = plusJours(j, 1); }
  S.q[id] = e;
}
function serieAJour() { const j = aujourdHui(); if (!S.serie.jour) return 0; if (S.serie.jour === j || S.serie.jour === plusJours(j, -1)) return S.serie.n; return 0; }
function finirJour() {
  const j = aujourdHui();
  if (S.serie.jour === j) return;
  S.serie = { jour: j, n: S.serie.jour === plusJours(j, -1) ? S.serie.n + 1 : 1 };
  S.serieMax = Math.max(S.serieMax || 0, S.serie.n);
}
function statsQuiz() {
  const t = questions(); let maitrise = 0, revoir = 0;
  t.forEach(q => { const e = S.q[q.id]; if (!e) return; if (e.box >= 3) maitrise++; else if (e.box === 0) revoir++; });
  return { total: t.length, maitrise, revoir, vues: t.filter(q => S.q[q.id]).length };
}


/* ---------- Petits morceaux d'écran ---------- */
function nomBanque(id) { const b = D && matieres().find(x => x.id === id); return b ? b.nom : id; }
const COURTS = { record: 'RECORD', bnp: 'BNP', elantis: 'ELANTIS', creafin: 'CREAFIN', vdk: 'VDK', europabank: 'EUROPABANK', bankb: 'BANKB', bureau: 'BUREAU', tranches: 'LES TRANCHES', metier: 'LES MOTS' };
function court(b) { return COURTS[b.id] || b.nom.split(' ')[0].toUpperCase(); }
function tete(titre, retour, long) { return `<div class="tete">${retour ? `<button class="retour" data-a="retour" aria-label="Retour">‹</button>` : ''}<div class="script${long ? ' long' : ''}">${fx(titre)}</div></div>`; }
function nouveauxFlashs() { return D ? D.flashes.filter(f => f.date > (S.vuFlash || '')).length : 0; }


/* ---------- Repères pédagogiques (version 1.1) : icônes fines, définitions, chiffres surlignés, maîtrise ---------- */
const IC = {
  maison: '<path d="M3.5 11 12 4l8.5 7"/><path d="M5.5 9.5V20h13V9.5"/><path d="M10 20v-5h4v5"/>',
  portefeuille: '<path d="M4 7.5h15a1.5 1.5 0 0 1 1.5 1.5v9a1.5 1.5 0 0 1-1.5 1.5H5A1.5 1.5 0 0 1 3.5 18V6.5A1.5 1.5 0 0 1 5 5h11v2.5"/><path d="M16 13.5h2"/>',
  sablier: '<path d="M7 3.5h10M7 20.5h10"/><path d="M8 3.5c0 4 8 5 8 8.5s-8 4.5-8 8.5M16 3.5c0 4-8 5-8 8.5s8 4.5 8 8.5"/>',
  euro: '<circle cx="12" cy="12" r="8.5"/><path d="M15 8.6a4 4 0 1 0 0 6.8M7.5 11h5.5M7.5 13.2h5.5"/>',
  personne: '<circle cx="12" cy="8" r="3.6"/><path d="M5 20c.8-4 3.6-6 7-6s6.2 2 7 6"/>',
  bouclier: '<path d="M12 3.5 19 6v5.5c0 4.5-3 7.6-7 9-4-1.4-7-4.5-7-9V6z"/><path d="m9 12 2.2 2.2L15.5 10"/>',
  feuille: '<path d="M5 19C5 10.5 10.5 5 19.5 4.5 19.5 13.5 14 19 5.5 19z"/><path d="M5 19 13 11"/>',
  pont: '<path d="M2.5 16.5h19M4.5 16.5V12M19.5 16.5V12M2.5 12.5c4.5-5 14.5-5 19 0M9 16.5v-3M15 16.5v-3"/>',
  alerte: '<path d="M12 4 21 19.5H3z"/><path d="M12 10v4.5M12 17.2v.3"/>',
  liste: '<path d="M9 7h11M9 12h11M9 17h11"/><circle cx="5" cy="7" r=".8"/><circle cx="5" cy="12" r=".8"/><circle cx="5" cy="17" r=".8"/>',
  tel: '<path d="M6.5 4h3l1.6 4.2-2 1.3a10 10 0 0 0 5.4 5.4l1.3-2 4.2 1.6v3a1.5 1.5 0 0 1-1.6 1.5C11 18.5 5.5 13 5 5.6A1.5 1.5 0 0 1 6.5 4z"/>',
  etiquette: '<path d="M3.5 12.5V4h8.5l8.5 8.5-8 8z"/><circle cx="8" cy="8.5" r="1.3"/>',
  etoile: '<path d="m12 4 2.4 5 5.5.6-4.1 3.8 1.1 5.4L12 16.1l-4.9 2.7 1.1-5.4-4.1-3.8 5.5-.6z"/>',
  grille: '<path d="M4 4h16v16H4zM4 9.3h16M4 14.7h16M9.3 4v16M14.7 4v16"/>',
  doc: '<path d="M6.5 3h8l4 4v14h-12z"/><path d="M14 3v4.5h4.5M9 12h6M9 15.5h6"/>',
  mail: '<path d="M3.5 6h17v12h-17z"/><path d="m3.5 6.5 8.5 7 8.5-7"/>',
  bureau: '<path d="M4.5 20.5V5l7-1.5v17M11.5 8.5h8v12M3 20.5h18M7.5 8h1.5M7.5 11.5h1.5M7.5 15h1.5M14.5 12h2M14.5 15.5h2"/>',
  balance: '<path d="M12 4v16M7 20h10M5 7.5h14"/><path d="M5 7.5 2.5 13a2.6 2.6 0 0 0 5 0zM19 7.5 16.5 13a2.6 2.6 0 0 0 5 0z"/>',
  check: '<path d="m5 12.5 4.5 4.5L19 7.5"/>',
  ampoule: '<path d="M9 17.5h6M10 20.5h4"/><path d="M12 3.5a6 6 0 0 0-3.5 10.9c.6.5 1 1.2 1 2V17h5v-.6c0-.8.4-1.5 1-2A6 6 0 0 0 12 3.5z"/>',
  escalier: '<path d="M3.5 20h5v-4.5h4.5V11h4.5V6.5h3"/>',
  trophee: '<path d="M8 4h8v5a4 4 0 0 1-8 0zM8 6H5a3 3 0 0 0 3 4M16 6h3a3 3 0 0 1-3 4M12 13v4M9 20h6"/>',
  coeur: '<path d="M12 20s-7-4.5-7-10a4 4 0 0 1 7-2.6A4 4 0 0 1 19 10c0 5.5-7 10-7 10z"/>',
  livre: '<path d="M4 5.5C6.5 4 9.5 4 12 5.5v14c-2.5-1.5-5.5-1.5-8 0zM20 5.5C17.5 4 14.5 4 12 5.5v14c2.5-1.5 5.5-1.5 8 0z"/>',
  vague: '<path d="M3 9c3-3 6 3 9 0s6 3 9 0M3 15c3-3 6 3 9 0s6 3 9 0"/>'
};
function ic(n, c) { return `<svg class="ic${c ? ' ' + c : ''}" viewBox="0 0 24 24" aria-hidden="true">${IC[n] || IC.doc}</svg>`; }
function iconeTheme(t) {
  const s = sansAccent(t);
  if (/piege/.test(s)) return 'alerte';
  if (/quotit/.test(s)) return 'maison';
  if (/capacit/.test(s)) return 'portefeuille';
  if (/duree|age\b/.test(s)) return 'sablier';
  if (/revenu/.test(s)) return 'euro';
  if (/garant|expertise/.test(s)) return 'bouclier';
  if (/profil/.test(s)) return 'personne';
  if (/energie|peb/.test(s)) return 'feuille';
  if (/pont|terme/.test(s)) return 'pont';
  if (/complet|encoder/.test(s)) return 'liste';
  if (/contact/.test(s)) return 'tel';
  if (/essentiel/.test(s)) return 'etoile';
  if (/matrice/.test(s)) return 'grille';
  if (/ecrire/.test(s)) return 'mail';
  if (/bureau/.test(s)) return 'bureau';
  return 'etiquette';
}
/* « C'est quoi ? » : la notion expliquée en une phrase, en tête de chaque thème */
const NOTIONS = [
  [/quotit/, 'La part du bien financée par le crédit : montant du crédit divisé par la valeur du bien.'],
  [/capacit/, 'Ce que le client peut rembourser chaque mois : la part de ses revenus prise par les crédits (DSTI) et ce qui lui reste pour vivre.'],
  [/duree|age\b/, 'Le nombre d’années pour rembourser, et l’âge du client à la dernière mensualité.'],
  [/revenu/, 'Les revenus que la banque accepte de compter, et pour quelle part.'],
  [/energie|peb/, 'Le PEB du bien : un bon score peut baisser le taux, un mauvais peut demander des travaux.'],
  [/piege/, 'Les erreurs qui font refuser ou retarder un dossier : à vérifier avant d’encoder.']
];
function notion(t) { const s = sansAccent(t); const n = NOTIONS.find(x => x[0].test(s)); return n ? n[1] : ''; }
const DEFS_CMP = {
  'Quotité maximum': 'La part du bien que la banque accepte de financer : montant du crédit divisé par la valeur du bien.',
  'DSTI maximum': 'La part des revenus nets qui part dans les mensualités de tous les crédits du client.',
  'Reste à vivre': 'Ce qui doit rester au ménage chaque mois, une fois les mensualités payées.',
  'Durée maximum': 'La plus longue durée de remboursement acceptée.',
  'Âge au terme': 'L’âge maximum du client à la dernière mensualité.',
  'CDI depuis': 'L’ancienneté minimum chez l’employeur actuel.',
  'Salaire compté': 'Comment la banque passe du salaire net mensuel au revenu qu’elle compte (13e mois, pécule).',
  'Fichage': 'Ce que la banque accepte quand le client est fiché à la Centrale des crédits de la Banque nationale.',
  'Frais d’achat': 'Si les droits d’enregistrement et les frais de notaire peuvent entrer dans le crédit.'
};
/* Les chiffres qui comptent (1 234 €, 90 %, 25 ans, 360 mois) en gras bordeaux, sur un texte déjà échappé */
function chiffres(h) { return String(h).replace(/([−+]?\d+(?:[  ]\d{3})*(?:,\d+)?)([   ])(%|€|ans|mois)(?![\wÀ-ÿ])/g, '<b class="ch">$1$2$3</b>'); }
const SIGLES = { record: 'R', bnp: 'BNP', elantis: 'E', creafin: 'C', vdk: 'VDK', europabank: 'EB', bankb: 'B' };
/* Le logo officiel de chaque banque (dans les données verrouillées, D.logos) ; à défaut, ses initiales */
function logoDe(id) { const L = D && D.logos; if (!L || !id) return ''; return L[id] || L[String(id).split(/[-_ ]/)[0]] || ''; }
function badge(b, cl) {
  const l = logoDe(b.id), c = cl ? ' ' + cl : '';
  if (l) return `<span class="badge logo${c}"><img src="${l}" alt=""></span>`;
  if (b.ic || b.id === 'bureau') return `<span class="badge${c}">${ic(b.ic || 'bureau')}</span>`;
  const s = SIGLES[b.id] || esc(b.nom.charAt(0)); return `<span class="badge${s.length > 2 ? ' long' : ''}${c}">${s}</span>`;
}
function maitriseBanque(id) { const t = questions().filter(q => q.b === id); const m = t.filter(q => S.q[q.id] && S.q[q.id].box >= 3).length; return { n: t.length, m, p: t.length ? Math.round(100 * m / t.length) : 0 }; }
function progression() {
  const p = { m: 0, c: 0, r: 0, n: 0 };
  questions().forEach(q => { const e = S.q[q.id]; if (!e) p.n++; else if (e.box >= 3) p.m++; else if (e.box === 0) p.r++; else p.c++; });
  return p;
}


/* ---------- Banques ---------- */
function ecranBanques() {
  return `<section class="page">
    ${tete('Mes banques')}
    <div class="intro">Les règles de chaque prêteur, avec leur source et leur date.</div>
    <div class="rech"><span class="loupe">⌕</span><input id="rech" type="search" placeholder="Chercher : reste à vivre, PEB, CDD…" value="${esc(V.rech)}" autocomplete="off"><button class="eff" data-a="rech-eff" aria-label="Effacer" ${V.rech ? '' : 'hidden'}>×</button></div>
    <div id="resultats">${V.rech ? resultats(V.rech) : listeBanques()}</div>
  </section>`;
}
function listeBanques() {
  return `<button class="cmp-carte" data-a="page" data-v="comparer"><span class="rond">${ic('balance')}</span><span class="g"><span class="n">Comparer les banques</span><span class="petit">Une règle, toutes les banques côte à côte</span></span><span class="fl">›</span></button>
    <div class="liste">${D.banques.map(b => {
      const n = (b.themes || []).reduce((s, t) => s + t.regles.length, 0), mq = maitriseBanque(b.id);
      const neuf = D.flashes.some(f => f.b === b.id && f.date > (S.vuFlash || ''));
      return `<button class="ligne-l banque-l" data-a="banque" data-v="${b.id}">${badge(b)}<div class="g"><div class="n">${fx(b.nom)}${neuf ? '<span class="tagn">NOUVEAU</span>' : ''}</div>
        <div class="petit">${(b.themes || []).length} thème${(b.themes || []).length > 1 ? 's' : ''} · ${n} règle${n > 1 ? 's' : ''} · ${fx(b.sources[0] ? b.sources[0].d : '')}</div>
        ${mq.n ? `<div class="jauge-l"><div class="jauge"><i style="width:${mq.p}%"></i></div><span>${mq.p} %</span></div>` : ''}</div><span class="fl">›</span></button>`;
    }).join('')}</div>
    <div class="note">Les documents des prêteurs restent la seule référence. Chaque règle dit d’où elle vient.</div>`;
}
function resultats(q) {
  const mots = sansAccent(q).split(/\s+/).filter(Boolean); const res = [];
  D.banques.forEach(b => (b.themes || []).forEach(t => t.regles.forEach(r => { const txt = sansAccent(b.nom + ' ' + t.titre + ' ' + r.t); if (mots.every(m => txt.includes(m))) res.push({ b, t, r }); })));
  if (!res.length) return `<div class="note">Rien trouvé pour « ${esc(q)} ». Essaie un autre mot : quotité, âge, loyers, pont…</div>`;
  return `<div class="liste" style="margin-top:20px">${res.slice(0, 40).map(x => `<div class="regle trouve"><div class="b">${ic(iconeTheme(x.t.titre))}<span>${fx(x.b.nom.toUpperCase())} · ${fx(x.t.titre.toUpperCase())}</span></div><div class="t">${chiffres(fx(x.r.t))}</div><div class="s">${ic('doc')}<span>${fx(x.r.s)}</span></div></div>`).join('')}</div>
    <div class="note">${res.length} règle${res.length > 1 ? 's' : ''} trouvée${res.length > 1 ? 's' : ''}.</div>`;
}
function ecranBanque(id) {
  const b = D.banques.find(x => x.id === id); if (!b) return ecranBanques();
  const ouverts = V.ouverts[id] || { 0: true };
  const nr = (b.themes || []).reduce((s, t) => s + t.regles.length, 0), mq = maitriseBanque(b.id);
  const aide = b.taux ? (b.taux.colonnes.length === 1 ? 'Un taux par formule.' : b.taux.colonnes.some(c => /%/.test(c)) ? 'Choisis la ligne de la formule, puis la colonne de la quotité.' : 'Choisis la ligne de la formule, puis la colonne du profil du client.') : '';
  return `<section class="page">
    ${tete(b.nom, true, b.nom.length > 14)}
    <div class="logo-fiche">${badge(b, 'grand')}</div>
    <div class="intro">${fx(b.resume)}</div>
    <div class="fiche-chiffres"><span>${(b.themes || []).length} thème${(b.themes || []).length > 1 ? 's' : ''}</span><span>${nr} règle${nr > 1 ? 's' : ''}</span>${mq.n ? `<span>${mq.n} questions</span>` : ''}</div>
    ${b.cles && b.cles.length ? `<div class="section"><div class="script">L’essentiel</div></div><div class="cles">${b.cles.map(c => `<div class="cle"><div class="v">${fx(c.v)}</div><div class="l">${fx(c.l.toUpperCase())}</div>${c.d ? `<div class="d">${fx(c.d)}</div>` : ''}</div>`).join('')}</div>` : ''}
    ${b.pourQui && b.pourQui.length ? `<div class="ideal"><div class="label">IDÉAL POUR</div><ul>${b.pourQui.map(x => `<li>${ic('check')}<span>${fx(x)}</span></li>`).join('')}</ul></div>` : ''}
    <div class="section"><div class="script">Les règles</div></div>
    <div class="themes">${(b.themes || []).map((t, i) => { const piege = /piege/.test(sansAccent(t.titre)), no = notion(t.titre); return `<div class="theme${ouverts[i] ? ' ouvert' : ''}${piege ? ' piege' : ''}">
      <button class="th" data-a="theme" data-v="${i}"><span class="rond">${ic(iconeTheme(t.titre))}</span><span class="nt">${fx(t.titre)}</span><span class="cpt">${t.regles.length}<span class="ch">›</span></span></button>
      ${ouverts[i] ? `<div class="corps">${no ? `<div class="notion">${ic('ampoule')}<span><b>C’est quoi ?</b> ${fx(no)}</span></div>` : ''}${t.regles.map(r => `<div class="regle${piege ? ' attention' : ''}">${piege ? `<div class="tag">${ic('alerte')}<span>ATTENTION</span></div>` : ''}<div class="t">${chiffres(fx(r.t))}</div><div class="s">${ic('doc')}<span>${fx(r.s)}</span></div></div>`).join('')}</div>` : ''}
    </div>`; }).join('')}</div>
    ${b.taux ? `<div class="carte taux"><div class="in"><div class="script">Les taux</div><div class="label" style="margin-top:8px">${fx(b.taux.titre.toUpperCase())}</div>
      <div class="aide">${ic('ampoule')}<span>${fx(aide)}</span></div>
      <table><thead><tr><th>EN %</th>${b.taux.colonnes.map(c => `<th>${fx(c.replace(/\s*%$/, ''))}</th>`).join('')}</tr></thead>
      <tbody>${b.taux.lignes.map(l => `<tr>${l.map((c, k) => `<td>${k === 0 ? fx(c) : (c ? fx(c) : '')}</td>`).join('')}</tr>`).join('')}</tbody></table>
      <div class="petit">${fx(b.taux.note)}</div></div></div>
      ${b.taux.reductions && b.taux.reductions.length ? `<div class="mini"><div class="label">RÉDUCTIONS <span class="moins">(le taux baisse)</span></div>${lignesTaux(b.taux.reductions, 'moins')}</div>` : ''}
      ${b.taux.majorations && b.taux.majorations.length ? `<div class="mini"><div class="label">MAJORATIONS <span class="plus">(le taux monte)</span></div>${lignesTaux(b.taux.majorations, 'plus')}</div>` : ''}` : ''}
    <div class="sources"><div class="label">SOURCES</div>${b.sources.map(s => `<p>${ic('doc')}<span>${fx(s.n)} · ${fx(s.d)}</span></p>`).join('')}</div>
    ${mq.n ? `<div class="maitrise-b"><div class="k"><span class="label">MA MAÎTRISE</span><span class="pc">${mq.m} sur ${mq.n} questions</span></div><div class="jauge"><i style="width:${mq.p}%"></i></div>
      <div class="boutons"><button class="btn plein" data-a="quiz-banque" data-v="${b.id}">M’ENTRAÎNER SUR ${fx(court(b))}</button></div></div>` : ''}
  </section>`;
}
/* Une réduction ou une majoration : le cas à gauche, l'effet sur le taux à droite (bleu = baisse, bordeaux = hausse) */
function lignesTaux(l, cl) {
  return l.map(x => { const m = String(x).match(/^(.*?)\s:\s(.*)$/);
    if (m && /^[−+-]?\d/.test(m[2].trim()) && m[2].length <= 40) return `<div class="lt"><span class="a">${fx(m[1])}</span><span class="b ${cl}">${fx(m[2])}</span></div>`;
    /* Une condition longue (Potential, Joker) : le nom en gras, le détail dessous, sur toute la largeur */
    return m ? `<div class="lt col"><span class="a"><b>${fx(m[1])}</b></span><span class="d">${chiffres(fx(m[2]))}</span></div>` : `<div class="lt"><span class="a">${fx(x)}</span></div>`; }).join('');
}
function ecranComparer() {
  const c = D.comparer, l = c.lignes[V.critere] || c.lignes[0];
  return `<section class="page">
    ${tete('Comparer', true)}
    <div class="intro">Une règle, toutes les banques côte à côte.</div>
    <div class="pills">${c.lignes.map((x, i) => `<button class="pill${i === V.critere ? ' actif' : ''}" data-a="critere" data-v="${i}">${fx(x.critere.toUpperCase())}</button>`).join('')}</div>
    ${DEFS_CMP[l.critere] ? `<div class="notion grande">${ic('ampoule')}<span><b>C’est quoi ?</b> ${fx(DEFS_CMP[l.critere])}</span></div>` : ''}
    <div class="cmp">${c.colonnes.map((n, i) => `<div class="r"><div class="n">${fx(n.toUpperCase())}</div><div class="v">${chiffres(fx(l.valeurs[i]))}</div></div>`).join('')}</div>
    <div class="note">${fx(c.source)}.</div>
  </section>`;
}


/* ---------- Quiz ---------- */
function ecranQuiz() {
  if (V.quiz) return ecranQuestion();
  const jq = questionsDuJour(), st = statsQuiz(), fait = jq.faits.length >= jq.ids.length && jq.ids.length > 0;
  const banques = matieres().filter(b => (D.quiz || []).some(q => q.b === b.id));
  return `<section class="page">
    ${tete('M’entraîner')}
    <div class="intro">5 questions par jour. Celles que tu rates reviennent demain ; celles que tu sais reviennent de plus en plus tard.</div>
    <div class="carte"><div class="in">
      <div class="script">Aujourd’hui</div>
      <div class="montant" style="margin-top:12px">${jq.faits.length}<span class="sur">/ ${jq.ids.length}</span></div>
      <div class="points5" aria-hidden="true">${jq.ids.map((x, k) => `<i class="${k < jq.faits.length ? 'ok' : ''}"></i>`).join('')}</div>
      <div class="petit">${fait ? `${jq.bons} bonne${jq.bons > 1 ? 's' : ''} réponse${jq.bons > 1 ? 's' : ''}. À demain.` : 'Moins de 3 minutes.'}</div>
      <div class="boutons">${fait ? `<button class="btn" data-a="quiz-libre" data-v="">10 QUESTIONS EN PLUS</button>` : `<button class="btn plein" data-a="quiz-jour">${jq.faits.length ? 'CONTINUER' : 'COMMENCER'}</button>`}</div>
    </div></div>
    ${(() => { const p = progression(), tot = p.m + p.c + p.r + p.n || 1; return `<div class="section"><div class="script">Ma progression</div></div>
    <div class="petit centre">${st.total} questions · série de ${serieAJour()} jour${serieAJour() > 1 ? 's' : ''}</div>
    <div class="pile" aria-hidden="true">${[['m', p.m], ['c', p.c], ['r', p.r], ['n', p.n]].filter(x => x[1]).map(x => `<i class="${x[0]}" style="flex:${x[1] / tot}"></i>`).join('')}</div>
    <div class="legende"><span><i class="m"></i>Maîtrisées<b>${p.m}</b></span><span><i class="c"></i>En cours<b>${p.c}</b></span><span><i class="r"></i>À revoir<b>${p.r}</b></span><span><i class="n"></i>Nouvelles<b>${p.n}</b></span></div>`; })()}
    <div class="section"><div class="script">Par sujet</div></div>
    <div class="petit centre">Touche un sujet pour 10 questions.</div>
    <div class="liste">${banques.map(b => { const mq = maitriseBanque(b.id); return `<button class="ligne-l banque-l" data-a="quiz-libre" data-v="${b.id}">${badge(b)}<div class="g"><div class="n2">${fx(b.nom)}</div><div class="jauge-l"><div class="jauge"><i style="width:${mq.p}%"></i></div><span>${mq.m}/${mq.n}</span></div></div><span class="fl">›</span></button>`; }).join('')}</div>
    <div class="science"><div class="label">POURQUOI ÇA MARCHE</div><p>Se tester fait mieux retenir que relire : une semaine plus tard, les étudiants qui s’étaient testés se souvenaient de plus de choses que ceux qui avaient relu le même texte.</p><div class="s">Roediger et Karpicke, Psychological Science, 2006</div></div>
    <div class="note">${st.vues} questions vues sur ${st.total}.</div>
  </section>`;
}
function lancerQuiz(ids, jour) { V.quiz = { ids, i: 0, rep: null, bons: 0, jour }; V.page = null; V.onglet = 'quiz'; rendre(); scrollTo(0, 0); }
function ecranQuestion() {
  const Q = V.quiz, toutes = questions();
  if (Q.i >= Q.ids.length) {
    const pc = Q.bons / Q.ids.length, et = pc === 1 ? 3 : pc >= .6 ? 2 : 1;
    if (!Q.fete) { Q.fete = true; if (pc >= .8) setTimeout(() => confettis(pc === 1 ? 90 : 50), 120); }
    return `<section class="page">${tete(pc === 1 ? 'Sans faute' : pc >= .6 ? 'Bravo' : 'Bien joué')}
      <div class="carte resultat"><div class="in"><div class="etoiles">${[0, 1, 2].map(k => `<span class="${k < et ? 'ok' : ''}">${ic('etoile')}</span>`).join('')}</div>
      <div class="montant" style="margin-top:6px">${Q.bons}<span class="sur">/ ${Q.ids.length}</span></div>
      <div class="gain">${ic('diamant')}<b>+${Q.gain || 0}</b> éclats</div>
      <div class="petit">${pc === 1 ? 'Parfait. Ces questions reviendront plus tard, pour que ça reste.' : 'Les questions ratées reviennent demain. C’est comme ça qu’on retient.'}</div>
      <div class="boutons"><button class="btn plein" data-a="quiz-fin">TERMINER</button></div></div></div></section>`;
  }
  const q = toutes.find(x => x.id === Q.ids[Q.i]); if (!q) { Q.i++; return ecranQuestion(); }
  const rep = Q.rep;
  return `<section class="page">
    <div class="q-prog"><div class="label">QUESTION ${Q.i + 1} SUR ${Q.ids.length}</div><div class="barre"><i style="width:${Math.round(100 * Q.i / Q.ids.length)}%"></i></div></div>
    <div class="q-banque">${fx(nomBanque(q.b).toUpperCase())}</div>
    <div class="q-texte">${fx(q.q)}</div>
    <div class="choix">${q.c.map((c, k) => { let cl = ''; if (rep != null) { if (k === q.r) cl = 'juste'; else if (k === rep) cl = 'faux'; else cl = 'eteint'; }
      return `<button class="${cl}" data-a="repondre" data-v="${k}" ${rep != null ? 'disabled' : ''}><span class="lc">${cl === 'juste' ? ic('check') : 'ABCD'.charAt(k)}</span><span class="tx">${fx(c)}</span></button>`; }).join('')}</div>
    ${rep != null ? `<div class="verdict"><div class="script ${rep === q.r ? 'bleu' : 'rouge'}">${rep === q.r ? 'Juste' : 'Pas tout à fait'}</div>${rep === q.r ? `<div class="gain-q">+10 éclats${Q.combo >= 2 ? ` · ${Q.combo} d’affilée` : ''}</div>` : ''}<div class="explic"><div class="label">${ic('ampoule')}<span>À RETENIR</span></div><div class="e">${chiffres(fx(q.e))}</div><div class="s">${ic('doc')}<span>${fx(q.s)}</span></div></div></div>
      <div class="boutons bas"><button class="btn plein" data-a="suivante">${Q.i + 1 < Q.ids.length ? 'SUIVANTE' : 'MON RÉSULTAT'}</button></div>` :
      `<div class="boutons bas"><button class="btn gris" data-a="quiz-quitter">ARRÊTER</button></div>`}
  </section>`;
}


Object.assign(IC, {
  calcul: '<rect x="5" y="3" width="14" height="18" rx="2"/><path d="M8 7h8M8.5 11.5h1M11.5 11.5h1M14.5 11.5h1M8.5 14.5h1M11.5 14.5h1M14.5 14.5h1M8.5 17.5h1M11.5 17.5h1M14.5 17.5h1"/>',
  eclair: '<path d="M13 3 5 13.5h6L10 21l8-10.5h-6z"/>',
  flamme: '<path d="M12 21c-3.6 0-6-2.4-6-5.6 0-3.4 2.6-5.2 3.6-8.4.4 1.8 1.4 3 2.4 3.6.2-2.6 1.4-5 3.4-6.6-.2 3 1.2 4.8 2.2 6.6.8 1.4.4 2.4.4 4.8C18 18.6 15.6 21 12 21z"/>',
  couronne: '<path d="M4 18.5h16M4.5 15.5 3.5 7l5 4L12 5l3.5 6 5-4-1 8.5z"/>',
  sceau: '<path d="M9 3.5h6v4.2a3 3 0 0 1-1 2.2l-.6.6h-2.8l-.6-.6a3 3 0 0 1-1-2.2z"/><path d="M5 14.5h14v3H5zM4 20.5h16M10.6 10.5v4M13.4 10.5v4"/>',
  cloche: '<path d="M6.5 16.5V11a5.5 5.5 0 0 1 11 0v5.5l1.5 2H5z"/><path d="M10 20.5a2 2 0 0 0 4 0"/>',
  cadenas: '<rect x="5.5" y="10.5" width="13" height="10" rx="2"/><path d="M8.5 10.5V8a3.5 3.5 0 0 1 7 0v2.5"/>',
  accueil: '<path d="M3.5 11 12 4l8.5 7"/><path d="M5.5 9.5V20h13V9.5"/><path d="M10 20v-5h4v5"/>',
  cible: '<circle cx="12" cy="12" r="8.5"/><circle cx="12" cy="12" r="5"/><circle cx="12" cy="12" r="1.5"/>',
  diamant: '<path d="M6.5 4h11l3 5-8.5 11L3.5 9z"/><path d="M3.5 9h17M9.5 4 8 9l4 11 4-11-1.5-5"/>',
  courbe: '<path d="M3.5 19.5h17M4 16l4.5-5 3.5 3 7.5-8"/>'
});

/* ---------- Nombres à la belge : 1 234 €, 3,5 % ---------- */
function nf(v, d) { d = d || 0; const s = Math.abs(v).toFixed(d).split('.'); return (v < 0 ? '−' : '') + s[0].replace(/\B(?=(\d{3})+(?!\d))/g, ' ') + (d ? ',' + s[1] : ''); }
const eur = (v, d) => nf(v, d) + ' €';
const pcf = (v, d) => nf(v, d == null ? 1 : d).replace(/,0+$/, '') + ' %';
const num = x => { const v = parseFloat(String(x == null ? '' : x).replace(/[\s  ]/g, '').replace(',', '.')); return isFinite(v) ? v : 0; };
const arr = x => Math.round(x * 100) / 100;


/* ---------- Le jeu : éclats, niveaux, badges, missions du jour ---------- */
const NIVEAUX = [
  { min: 0, n: 'Bienvenue', d: 'Tu découvres la maison, une règle après l’autre.' },
  { min: 150, n: 'Main sûre', d: 'Tes premiers contrôles sont nets.' },
  { min: 400, n: 'Œil précis', d: 'Tu vois ce qui manque avant la banque.' },
  { min: 800, n: 'Gardienne', d: 'Les tranches n’ont plus de secret pour toi.' },
  { min: 1400, n: 'Bras droit', d: 'On te confie un dossier les yeux fermés.' },
  { min: 2200, n: 'Pilier', d: 'Le bureau tient aussi grâce à toi.' },
  { min: 3200, n: 'Référence', d: 'C’est à toi qu’on vient poser les questions.' },
  { min: 4500, n: 'Grande dame', d: 'Tu transmets ce que tu sais.' }
];
function gagner(cle, pts) { if (!S.gains) S.gains = {}; if (S.gains[cle]) return false; S.gains[cle] = aujourdHui(); S.bonus = (S.bonus || 0) + pts; garder(); return true; }
function aGagne(debut) { return Object.keys(S.gains || {}).some(k => k.indexOf(debut) === 0); }
/* Les éclats se recalculent à partir de ce qui est fait : rien n'est perdu, rien n'est compté deux fois.
   Les compteurs rapportent 3 éclats par chose finie, 10 par jour au plus : on compte pour voir, pas pour gonfler. */
function eclats() {
  let x = S.bonus || 0;
  Object.values(S.q || {}).forEach(e => { x += 10 * (e.bons || 0); });
  x += 20 * nbDefisJour() + 50 * Object.keys(S.defis || {}).length + 15 * (S.victoires || []).length;
  Object.values(S.rituel || {}).forEach(r => { x += 5 * Object.values(r).filter(Boolean).length; });
  Object.keys(S.compteurs || {}).forEach(j => { x += 3 * Math.min(10, totalJour(j)); });
  Object.values(S.prio || {}).forEach(l => { x += 10 * l.filter(p => p && p.fait).length; });
  return x;
}
function niveau(x) {
  let i = 0; NIVEAUX.forEach((n, k) => { if (x >= n.min) i = k; });
  const s = NIVEAUX[i + 1];
  return { i, num: i + 1, n: NIVEAUX[i].n, d: NIVEAUX[i].d, x, suivant: s, p: s ? (x - NIVEAUX[i].min) / (s.min - NIVEAUX[i].min) : 1, reste: s ? s.min - x : 0 };
}
const BADGES = [
  { id: 'premier', n: 'Premier pas', d: 'Une première bonne réponse', ic: 'etoile', ok: () => Object.values(S.q).some(e => e.bons > 0) },
  { id: 'parfait', n: 'Sans faute', d: '5 sur 5 aux questions du jour', ic: 'trophee', ok: () => aGagne('parfait-') },
  { id: 'serie3', n: 'En rythme', d: '3 jours de quiz d’affilée', ic: 'flamme', ok: () => (S.serieMax || 0) >= 3 },
  { id: 'serie7', n: 'Une semaine', d: '7 jours de quiz d’affilée', ic: 'flamme', ok: () => (S.serieMax || 0) >= 7 },
  { id: 'controle', n: 'Bon œil', d: 'Ta première liste complète', ic: 'loupe', ok: () => (S.nCtl || 0) >= 1 },
  { id: 'controle10', n: 'Rien n’échappe', d: '10 listes complètes', ic: 'bouclier', ok: () => (S.nCtl || 0) >= 10 },
  { id: 'semaine', n: 'Semaine tenue', d: 'Ton objectif de la semaine', ic: 'cible', ok: () => aGagne('objectif-') },
  { id: 'priorites', n: 'Droit au but', d: 'Tes 3 priorités en 1 jour', ic: 'eclair', ok: () => Object.values(S.prio || {}).some(l => l.filter(p => p && p.fait).length >= 3) },
  { id: 'carnet', n: 'Carnet d’or', d: '3 réussites notées', ic: 'carnet', ok: () => S.victoires.length >= 3 },
  { id: 'chemin', n: 'Mi-chemin', d: '4 étapes au bureau', ic: 'escalier', ok: () => Object.keys(S.defis).length >= 4 },
  { id: 'tranches', n: 'Experte', d: 'Les tranches sues à 80 %', ic: 'tranche', ok: () => maitriseBanque('tranches').p >= 80 },
  { id: 'grande', n: 'Référence', d: 'Le niveau 7', ic: 'couronne', ok: () => eclats() >= 3200 }
];
function badgesObtenus() { return BADGES.filter(b => { try { return b.ok(); } catch (e) { return false; } }); }
function missions() {
  const j = aujourdHui(), jq = questionsDuJour(), g = S.gains || {}, pr = prioDuJour();
  return [
    { t: 'Mes 5 questions', ic: 'etoile', ok: jq.ids.length > 0 && jq.faits.length >= jq.ids.length, a: 'quiz-jour', v: '' },
    { t: 'Une priorité finie', ic: 'cible', ok: pr.some(p => p.fait), a: 'onglet', v: 'bureau' },
    { t: 'Une fiche ou un contrôle', ic: 'loupe', ok: !!(g['fiche-' + j] || g['ctl-' + j]), a: 'onglet', v: 'tranches' }
  ];
}
function confettis(n) {
  if (PHOTO || (window.matchMedia && matchMedia('(prefers-reduced-motion: reduce)').matches)) return;
  const c = document.createElement('div'); c.className = 'confettis';
  const col = ['#5A1A28', '#C9A979', '#E8C9CF', '#F1E4D0', '#B07C87', '#EAD9C4'];
  for (let i = 0; i < (n || 40); i++) {
    const s = document.createElement('i');
    s.style.left = (Math.random() * 100) + '%'; s.style.background = col[i % col.length];
    s.style.animationDelay = (Math.random() * .3) + 's'; s.style.animationDuration = (1.4 + Math.random() * 1.2) + 's';
    s.style.setProperty('--x', ((Math.random() - .5) * 160) + 'px'); s.style.setProperty('--r', (Math.random() * 720 - 360) + 'deg');
    if (i % 3 === 0) s.className = 'r';
    c.appendChild(s);
  }
  document.body.appendChild(c); setTimeout(() => c.remove(), 3000);
}
function feter(sur, titre, texte, icone) {
  confettis(80);
  feuille(`<div class="fete"><div class="medaille grande ok">${ic(icone)}</div><div class="label">${fx(sur.toUpperCase())}</div><div class="script">${fx(titre)}</div><div class="petit">${fx(texte)}</div><div class="boutons"><button class="btn plein" data-a="fermer">MERCI</button></div></div>`);
}
function recompenses() {
  if (P.has('demo') && !P.has('fete')) return;
  if (missions().every(m => m.ok) && gagner('missions-' + aujourdHui(), 20)) message('Journée parfaite : +20 éclats');
  const nv = niveau(eclats()), bo = badgesObtenus().map(b => b.id);
  if (S.niveauVu == null || !S.badgesVus) { S.niveauVu = nv.i; S.badgesVus = bo; garder(); return; }
  const neufs = bo.filter(id => S.badgesVus.indexOf(id) < 0);
  if (nv.i > S.niveauVu) { S.niveauVu = nv.i; S.badgesVus = bo; garder(); feter('Niveau ' + nv.num, nv.n, nv.d, 'couronne'); return; }
  if (neufs.length) { S.badgesVus = bo; garder(); const b = BADGES.find(x => x.id === neufs[0]); feter('Nouveau badge', b.n, b.d, b.ic); }
}
function anneau(p, r) {
  r = r || 27; const C = 2 * Math.PI * r, l = Math.max(0.02, Math.min(1, p)) * C, t = r * 2 + 10;
  return `<svg viewBox="0 0 ${t} ${t}" class="anneau-svg"><circle cx="${t / 2}" cy="${t / 2}" r="${r}" fill="none" stroke="#EEE8E6" stroke-width="1.5"/><circle cx="${t / 2}" cy="${t / 2}" r="${r}" fill="none" stroke="#B8996A" stroke-width="2" stroke-linecap="round" stroke-dasharray="${l.toFixed(1)} ${(C - l).toFixed(1)}" transform="rotate(-90 ${t / 2} ${t / 2})"/></svg>`;
}
function medaille(b, ok) { return `<div class="med${ok ? ' ok' : ''}"><div class="medaille">${ic(b.ic)}</div><div class="mn">${fx(b.n)}</div><div class="md">${fx(b.d)}</div></div>`; }
function ecranBadges() {
  const nv = niveau(eclats()), bo = badgesObtenus().map(b => b.id);
  return `<section class="page">
    ${tete('Mes trophées', true)}
    <div class="intro">Chaque bonne réponse et chaque chose finie te rapportent des éclats.</div>
    <div class="hero mini-hero"><div class="hero-h"><div class="anneau">${anneau(nv.p)}<span class="nn">${nv.num}</span></div>
      <div class="hg"><div class="sur">NIVEAU ${nv.num}</div><div class="nom">${fx(nv.n)}</div><div class="xp"><b>${nf(nv.x)}</b> éclats${nv.suivant ? ` · encore ${nf(nv.reste)} pour ${fx(nv.suivant.n)}` : ''}</div></div></div></div>
    <div class="section"><div class="script">Mes badges</div></div>
    <div class="petit centre">${bo.length} sur ${BADGES.length}</div>
    <div class="medailles">${BADGES.map(b => medaille(b, bo.indexOf(b.id) >= 0)).join('')}</div>
    <div class="section"><div class="script">Mon parcours</div></div>
    <div class="chemin">${NIVEAUX.map((n, k) => `<div class="niv${k < nv.i ? ' fait' : k === nv.i ? ' actuel' : ''}"><span class="nb">${k < nv.i ? ic('check') : k + 1}</span><div class="g"><div class="t">${fx(n.n)}</div><div class="petit">${k === nv.i ? fx(n.d) : nf(n.min) + ' éclats'}</div></div></div>`).join('')}</div>
    <div class="science"><div class="label">COMMENT GAGNER DES ÉCLATS</div><p>Bonne réponse : 10. Questions du jour finies : 20 de plus, 30 si c’est un sans-faute. Priorité finie : 10. Liste complète avant un envoi : 15 par jour. Chose finie et comptée : 3, jusqu’à 10 par jour. Objectif de la semaine : 50. Défi du bureau : 20. Étape de ton chemin : 50. Réussite notée : 15. Geste du jour : 5. Tes 3 missions : 20 de plus.</p></div>
  </section>`;
}

/* ---------- Frais de notaire : même calcul que les calculateurs de notaire.be ----------
   Vérifié le 24/12/2026 sur 19 exemples (achat et crédit, 3 régions, terrains, petits prix) : identique au centime.
   Barème officiel des honoraires (A.R. du 16/12/1950, indexé au 01/01/2026) : [jusqu'à, taux par tranche] */
const NOT = {
  J: { fixe: 285, t: [[7500, .025], [17500, .025], [30000, .0175], [45495, .0171], [64090, .0114], [250095, .0057], [Infinity, .002]] },
  Jbis: { fixe: 257, t: [[7500, .025], [17500, .025], [30000, .02], [45495, .015], [64090, .005], [250095, .00485], [Infinity, .003]] },
  G: { fixe: 285, t: [[7500, .0075], [17500, .0065], [30000, .005], [45495, .004], [64095, .004], [250095, .00228], [Infinity, .00046]] },
  Gbis: { fixe: 0, t: [[7500, .01368], [17500, .01094], [30000, .0073], [45495, .00547], [64090, .00365], [250095, .00182], [Infinity, .00036]] }
};
function bareme(nom, m) {
  const b = NOT[nom]; let h = b.fixe, de = 0;
  if (b.fixe) { if (nom === 'G' && m <= 10000) h -= 200; else if (m <= 20000) h -= 86; }
  b.t.forEach(([a, t]) => { if (m > de) h += (Math.min(m, a) - de) * t; de = a; });
  return Math.max(8.55, arr(h));
}
function anFlandre(o) { return o.an || (aujourdHui() >= '2027-01-01' ? '2027' : '2026'); }
function droitsAchat(o) {
  const p = o.prix, unique = o.unique === 'oui';
  if (o.regime === 'tva') return arr(p * .21);
  if (o.region === 'WL') return arr(p * (unique ? .03 : .125));
  if (o.region === 'BXL') { let base = p; if (unique && o.abatt === 'oui' && p <= 600000) base = Math.max(0, p - (o.bien === 'terrain' ? 100000 : 200000)); return arr(base * .125); }
  if (unique && o.bien !== 'terrain') {
    if (anFlandre(o) === '2027') return arr(p * .03);
    let v = p * .02; if (p <= (o.kern === 'oui' ? 240000 : 220000)) v = Math.max(0, v - 1867); return arr(v);
  }
  return arr(p * .12);
}
function somme(l) { return arr(l.reduce((s, x) => s + x.v, 0)); }
function fraisAchat(o) {
  const dr = droitsAchat(o), h = bareme(o.unique === 'oui' ? 'Jbis' : 'J', o.prix);
  const L = [{ k: o.regime === 'tva' ? 'tvaachat' : 'droits', v: dr, etat: 1 }, { k: 'annexes', v: 100, etat: 1 }, { k: 'honoraires', v: h }, { k: 'admin', v: 855 }, { k: 'debours', v: 309 },
    { k: 'transcription', v: 285, etat: 1 }, { k: 'ecriture', v: 100, etat: 1 }, { k: 'tva', v: arr((h + 855 + 309 + 100) * .21), etat: 1 }];
  return { lignes: L, total: somme(L), impot: dr };
}
function fraisCredit(c, unique, premier) {
  const I = c * 1.1, h = bareme(unique ? 'Gbis' : 'G', c), ad = premier ? 855 : 627, de = premier ? 309 : 55;
  const L = [{ k: 'droitcredit', v: arr(I * .01), etat: 1 }, { k: 'annexes', v: 100, etat: 1 }, { k: 'hypotheque', v: arr(I * .003), etat: 1 }, { k: 'retribution', v: I <= 300000 ? 270 : 1160, etat: 1 },
    { k: 'honoraires', v: h }, { k: 'admin', v: ad }, { k: 'debours', v: de }, { k: 'ecriture', v: 100, etat: 1 }, { k: 'tva', v: arr((h + ad + de + 100) * .21), etat: 1 }];
  return { lignes: L, total: somme(L) };
}
const LIGNES = {
  droits: ['Droits d’enregistrement', 'L’impôt régional sur l’achat. Wallonie : 3 % pour l’habitation propre et unique, 12,5 % sinon. Bruxelles : 12,5 %, avec un abattement de 200 000 € (100 000 € pour un terrain) si le prix ne dépasse pas 600 000 €. Flandre : 2 % pour l’habitation unique, moins 1 867 € jusqu’à 220 000 € (240 000 € dans une commune principale) ; 3 % pour un compromis signé dès le 1er janvier 2027 ; 12 % sinon et pour un terrain seul.'],
  tvaachat: ['TVA sur l’achat', 'Un bien neuf vendu avec TVA : 21 % du prix, à la place des droits d’enregistrement.'],
  annexes: ['Droit pour les annexes', 'Un montant fixe de 100 € que notaire.be compte pour les annexes de l’acte.'],
  honoraires: ['Honoraires du notaire', 'Sa rémunération, fixée par la loi : la même chez tous les notaires. Elle baisse par tranches, avec un barème réduit pour l’habitation propre et unique.'],
  admin: ['Frais administratifs', 'Le forfait légal pour les recherches et les formalités : 855 € hors TVA, ou 627 € pour un 2e acte lié, comme le crédit signé avec l’achat.'],
  debours: ['Débours', 'Ce que le notaire paie à des tiers pour le dossier : 309 €, ou 55 € pour un 2e acte.'],
  transcription: ['Transcription hypothécaire', 'Ce que l’administration perçoit pour inscrire l’achat dans ses registres : 285 €.'],
  ecriture: ['Droit d’écriture', 'Une taxe fixe de 100 € par acte notarié.'],
  tva: ['TVA', '21 % sur les honoraires et les frais du notaire.'],
  droitcredit: ['Droit d’enregistrement', '1 % du montant inscrit : le crédit plus 10 % d’accessoires (les intérêts et frais que l’hypothèque garantit aussi).'],
  hypotheque: ['Droit d’hypothèque', '0,3 % du même montant inscrit.'],
  retribution: ['Rétribution', 'Pour inscrire l’hypothèque : 270 € jusqu’à 300 000 € inscrits, 1 160 € au-delà.']
};

/* ---------- Crédit : mensualité, tableau d'amortissement, TAEG estimé ---------- */
function tauxMensuel(t) { return Math.pow(1 + t / 100, 1 / 12) - 1; }   /* taux mensuel équivalent (actuariel), comme chez Record */
function mensualite(C, t, n) { const r = tauxMensuel(t); return r ? C * r / (1 - Math.pow(1 + r, -n)) : C / n; }
function capitalPour(M, t, n) { const r = tauxMensuel(t); return M <= 0 ? 0 : r ? M * (1 - Math.pow(1 + r, -n)) / r : M * n; }
function amortir(C, t, n, mode) {
  const r = tauxMensuel(t), M = mensualite(C, t, n), ans = [], flux = []; let s = C, tot = 0;
  for (let k = 1; k <= n; k++) {
    const i = s * r, cap = mode === 'capital' ? C / n : M - i, m = cap + i; s -= cap; tot += i; flux.push(m);
    const a = Math.ceil(k / 12) - 1; ans[a] = ans[a] || { an: a + 1, cap: 0, int: 0, mens: 0, solde: 0 }; ans[a].cap += cap; ans[a].int += i; ans[a].mens += m; ans[a].solde = Math.max(0, s);
  }
  return { premiere: flux[0] || 0, derniere: flux[flux.length - 1] || 0, interets: tot, ans, flux };
}
function taeg(net, flux) {
  if (net <= 0 || !flux.length) return null;
  const va = x => flux.reduce((s, m, k) => s + m / Math.pow(1 + x, k + 1), 0);
  let a = 0, b = .05; if (va(a) < net) return null;
  for (let k = 0; k < 80; k++) { const m = (a + b) / 2; if (va(m) > net) a = m; else b = m; }
  return (Math.pow(1 + (a + b) / 2, 12) - 1) * 100;
}
const SIM0 = { prix: '300000', region: 'WL', bien: 'maison', unique: 'oui', regime: 'droits', abatt: 'oui', kern: 'non', an: '', travaux: '0', apport: '30000', auto: 'oui', credit: '250000',
  taux: '3,5', tauxmode: 'auto', formule: 'bas', primo: 'oui', duree: '25', mode: 'annuite', revenus: '', charges: '0', emprunteurs: '2', enfants: '0', age: '', valeur: '', dossier: '', expertise: '', dsti: '50' };
const NOT0 = { acte: 'les2', prix: '300000', region: 'WL', bien: 'maison', unique: 'oui', regime: 'droits', abatt: 'oui', kern: 'non', an: '', credit: '250000', premier: 'oui' };
function projet(s) { return { prix: num(s.prix), region: s.region, bien: s.bien, unique: s.unique, regime: s.regime, abatt: s.abatt, kern: s.kern, an: s.an }; }
function calculSim() {
  const s = S.sim, o = projet(s), prix = o.prix, trav = num(s.travaux), apport = num(s.apport);
  const ans = Math.max(1, Math.min(40, Math.round(num(s.duree)) || 25)), n = ans * 12, unique = s.unique === 'oui', premier = !(prix > 0);
  const achat = prix > 0 ? fraisAchat(o) : { lignes: [], total: 0, impot: 0 };
  let C;
  if (s.auto === 'oui') {
    const base = prix + achat.total + trav - apport; C = Math.max(0, base);
    for (let k = 0; k < 8 && C > 0; k++) C = Math.max(0, base + fraisCredit(C, unique, premier).total);
    C = Math.ceil(C / 100) * 100;            /* arrondi à la centaine supérieure */
  } else C = num(s.credit);
  const credit = C > 0 ? fraisCredit(C, unique, premier) : { lignes: [], total: 0 };
  const budget = prix + achat.total + trav + credit.total;
  const revenus = num(s.revenus), charges = num(s.charges), couple = s.emprunteurs === '2', enfants = Math.max(0, Math.round(num(s.enfants))), age = num(s.age);
  const valeur = num(s.valeur) || (prix + trav);
  const base = { s, C, n, ans, revenus, charges, couple, enfants, age, valeur, primo: s.primo !== 'non',
    quotite: valeur > 0 ? 100 * C / valeur : null, ageTerme: age > 0 ? age + ans : null };
  /* Le taux : d'office le plus bas des grilles, parmi les banques où le dossier passe (chacune jugée à son propre taux) */
  const auto = s.tauxmode !== 'moi';
  let vb = [], best = null;
  if (D.simulateur && C > 0) {
    vb = banquesTaux(base, s.formule || 'bas', auto ? null : num(s.taux));
    const avec = vb.filter(v => v.tb), ok = avec.filter(v => v.st === 'ok'), cond = avec.filter(v => v.st === 'cond');
    (ok.length ? ok : cond.length ? cond : avec).forEach(v => { if (!best || v.tb.t < best.tb.t - 1e-9) best = v; });
  }
  const t = auto && best ? best.tb.t : num(s.taux);
  if (auto) vb = vb.map(v => v.tb ? v : (x => ({ ...v, x, ...critBanque(v.b, x) }))(etatAuTaux(base, t)));   /* sans taux dans sa grille : jugée au taux retenu */
  const am = C > 0 ? amortir(C, t, n, s.mode) : null;
  const M = am ? am.premiere : 0;
  const frais = num(s.dossier) + num(s.expertise) + credit.total;
  return { ...base, o, prix, trav, apport, t, achat, credit, budget, apportReel: budget - C, am, M, vb, best, auto,
    dsti: revenus > 0 ? 100 * (M + charges) / revenus : null, rav: revenus > 0 ? revenus - M - charges : null,
    taeg: am ? taeg(C - frais, am.flux) : null, frais };
}
/* Conditions d'une grille (données chiffrées). Une exigence qu'on ne peut pas encore vérifier (revenus vides) compte comme remplie ;
   une majoration ne s'applique que si on la constate. */
function condOk(si, x) {
  if (!si) return true;
  const seuil = (a, b) => x.couple ? b : a;
  if (si.primo != null && x.primo !== si.primo) return false;
  if (si.rev_seul != null && x.revenus > 0 && x.revenus < seuil(si.rev_seul, si.rev_couple)) return false;
  if (si.dsti_max != null && x.dsti != null && x.dsti > si.dsti_max + 1e-9) return false;
  if (si.q_max != null && x.quotite != null && x.quotite > si.q_max + 1e-9) return false;
  if (si.duree_max != null && x.ans > si.duree_max) return false;
  if (si.rav_min_seul != null && x.rav != null && x.rav < seuil(si.rav_min_seul, si.rav_min_couple)) return false;
  if (si.dsti_sup != null && !(x.dsti != null && x.dsti > si.dsti_sup + 1e-9)) return false;
  if (si.duree_sup != null && !(x.ans > si.duree_sup)) return false;
  if (si.age_min != null && !(x.ageTerme != null && x.ageTerme >= si.age_min)) return false;
  if (si.rav_sous_seul != null && !(x.rav != null && x.rav < seuil(si.rav_sous_seul, si.rav_sous_couple))) return false;
  return true;
}
function premiere(C, t, n, mode) { return mode === 'capital' ? C / n + C * tauxMensuel(t) : mensualite(C, t, n); }
function etatAuTaux(base, t) {
  const M = base.C > 0 ? premiere(base.C, t, base.n, base.s.mode) : 0;
  return { ...base, t, M, dsti: base.revenus > 0 ? 100 * (M + base.charges) / base.revenus : null, rav: base.revenus > 0 ? base.revenus - M - base.charges : null };
}
/* Le meilleur taux d'une banque pour ce dossier : grille selon la quotité (ou le profil), la durée et la formule, plus les majorations */
function tauxBanque(b, base, pref) {
  const T = b.tarif; if (!T || !base.C) return null;
  let best = null;
  T.f.forEach(f => {
    if (pref !== 'bas' && f.type !== pref) return;
    if ((f.dmax && base.ans > f.dmax) || (f.dmin && base.ans < f.dmin)) return;
    const calc = x => {
      if (f.si && !condOk(f.si, x)) return null;
      const notes = []; let idx, plus = 0;
      if (T.profils) { const p = T.profils.find(p => condOk(p.si, x)); if (!p) return null; idx = p.col; notes.push('Profil ' + p.n); }
      else idx = T.q.findIndex(q => x.quotite == null || x.quotite <= q + 1e-9);
      const qg = T.profils ? T.qmax_grille : T.q[T.q.length - 1];
      if (x.quotite != null && x.quotite > qg + 1e-9) {
        const a = T.au_dela; if (!a || x.quotite > a.qmax + 1e-9 || !condOk(a.si, x)) return null;
        plus += a.v; notes.push(a.n); if (!T.profils) idx = T.q.length - 1;
      }
      const v = f.t[idx]; if (v == null || v === '') return null;
      (T.maj || []).forEach(m => { if (condOk(m.si, x)) { plus += m.v; notes.push(m.n); } });
      return { t: Math.round((Number(v) + plus) * 1000) / 1000, grille: Number(v), notes };
    };
    const t0 = Number(f.t.find(v => v != null && v !== '')); if (!t0) return;
    let res = calc(etatAuTaux(base, t0));
    for (let k = 0; k < 4 && res; k++) { const r2 = calc(etatAuTaux(base, res.t)); if (!r2 || Math.abs(r2.t - res.t) < 1e-9) { res = r2; break; } res = r2; }
    if (res && (!best || res.t < best.t - 1e-9)) best = { ...res, f: f.n, type: f.type, cond: f.cond || '' };
  });
  return best ? { ...best, src: T.src, note: T.note || '' } : null;
}
function banquesTaux(base, pref, tauxFixe) {
  const L = (D.simulateur && D.simulateur.banques) || [];
  return L.map(b => {
    const tb = tauxBanque(b, base, pref);
    const x = etatAuTaux(base, tauxFixe != null ? tauxFixe : (tb ? tb.t : num(base.s.taux)));
    return { b, tb, x, ...critBanque(b, x) };
  });
}
/* Chez qui ça passe : les repères chiffrés des banques (données chiffrées), jamais une décision */
function critBanque(b, r) {
  {
    const c = [];
    const st3 = (v, max, etendu) => v <= max + 1e-9 ? 'ok' : (etendu && v <= etendu + 1e-9 ? 'cond' : 'non');
    if (b.primo && b.primo.requis) c.push({ n: 'Premier achat', v: r.primo ? 'oui' : 'non', st: r.primo ? 'ok' : 'non', txt: b.primo.txt });
    if (r.quotite != null) c.push({ n: 'Quotité', v: pcf(r.quotite), st: b.quotite.min && r.quotite < b.quotite.min - 1e-9 ? 'non' : st3(r.quotite, b.quotite.max, b.quotite.etendu), txt: b.quotite.txt });
    if (r.dsti != null) {
      let max = b.dsti.max;
      if (b.dsti.seuil_revenus && r.revenus > b.dsti.seuil_revenus) max = b.dsti.haut;
      if (b.dsti.quotite_haute && r.quotite > b.dsti.quotite_haute) max = b.dsti.bas;
      c.push({ n: 'DSTI', v: pcf(r.dsti), st: st3(r.dsti, max, b.dsti.etendu), txt: b.dsti.txt });
    }
    if (r.rav != null) {
      const v = b.rav; let min;
      if (v.quotite_haute && r.quotite > v.quotite_haute) min = r.couple ? v.couple_haut : v.seul_haut;
      else if (v.avec_enfant && !r.couple && r.enfants > 0) min = v.avec_enfant + v.enfant * Math.max(0, r.enfants - (v.enfant_compris_seul || 0));
      else min = (r.couple ? v.couple : v.seul) + (v.enfant || 0) * r.enfants;
      c.push({ n: 'Reste à vivre', v: eur(r.rav), st: r.rav >= min ? 'ok' : 'non', txt: v.txt + ' Ici : ' + nf(min) + ' € minimum.' });
    }
    c.push({ n: 'Durée', v: r.ans + ' ans', st: st3(r.ans, b.duree.max, b.duree.etendu), txt: b.duree.txt });
    if (r.ageTerme != null) c.push({ n: 'Âge au terme', v: r.ageTerme + ' ans', st: st3(r.ageTerme, b.age.max, b.age.etendu), txt: b.age.txt });
    const st = c.some(x => x.st === 'non') ? 'non' : c.some(x => x.st === 'cond') ? 'cond' : 'ok';
    return { c, st };
  }
}

/* ---------- Écrans du simulateur ---------- */
function champ(o, k, label, suf, aide, ph) {
  return `<label class="chp"><span class="cl">${fx(label)}</span><span class="cv"><input data-o="${o}" data-k="${k}" inputmode="decimal" enterkeyhint="done" value="${esc(S[o][k])}" placeholder="${esc(ph || '')}" autocomplete="off"><em>${suf}</em></span>${aide ? `<span class="ca">${fx(aide)}</span>` : ''}</label>`;
}
function choix(o, k, label, opts, actuel) {
  const a = actuel != null ? actuel : S[o][k];
  return `<div class="chp"><span class="cl">${fx(label)}</span><div class="opts">${opts.map(([v, l]) => `<button class="opt${String(a) === String(v) ? ' actif' : ''}" data-a="sim-set" data-o="${o}" data-k="${k}" data-v="${v}">${fx(l)}</button>`).join('')}</div></div>`;
}
function champsProjet(o) {
  const s = S[o], p = num(s.prix);
  return choix(o, 'region', 'Région', [['WL', 'Wallonie'], ['BXL', 'Bruxelles'], ['VL', 'Flandre']]) +
    champ(o, 'prix', 'Prix du bien', '€') +
    choix(o, 'bien', 'Le bien', [['maison', 'Maison ou appartement'], ['terrain', 'Terrain à bâtir']]) +
    choix(o, 'unique', 'Habitation propre et unique ?', [['oui', 'Oui'], ['non', 'Non']]) +
    (s.bien === 'terrain' ? '' : choix(o, 'regime', 'À l’achat', [['droits', 'Droits d’enregistrement'], ['tva', 'TVA (neuf)']])) +
    (s.region === 'BXL' && s.unique === 'oui' && s.regime !== 'tva' && p <= 600000 ? choix(o, 'abatt', `Abattement de ${s.bien === 'terrain' ? '100 000' : '200 000'} € ?`, [['oui', 'Oui'], ['non', 'Non']]) : '') +
    (s.region === 'VL' && s.unique === 'oui' && s.bien !== 'terrain' && s.regime !== 'tva' ? choix(o, 'an', 'Compromis signé', [['2026', 'En 2026 : 2 %'], ['2027', 'Dès 2027 : 3 %']], anFlandre(s)) +
      (anFlandre(s) === '2026' ? choix(o, 'kern', 'Commune principale ?', [['oui', 'Oui'], ['non', 'Non']]) : '') : '');
}
function blocSim(cle, no, titre, sous, corps) {
  const ouv = V.simOuvert[cle];
  return `<div class="etape-sim${ouv ? ' ouvert' : ''}"><button class="es-h" data-a="sim-bloc" data-v="${cle}"><span class="no">${no}</span><span class="g"><span class="tt">${fx(titre)}</span><span class="petit">${fx(sous)}</span></span><span class="ch">›</span></button>${ouv ? `<div class="es-c">${corps}</div>` : ''}</div>`;
}
function ecranSimuler() {
  const m = V.sim === 'notaire' ? 'notaire' : 'credit';
  return `<section class="page sim">
    ${tete('Simuler', true)}
    <div class="intro">${m === 'credit' ? 'Un crédit complet, et chez qui il passe.' : 'Les frais d’acte, calculés comme sur notaire.be.'}</div>
    <div class="seg"><button class="${m === 'credit' ? 'actif' : ''}" data-a="sim-onglet" data-v="credit">${ic('calcul')}<span>LE CRÉDIT</span></button><button class="${m === 'notaire' ? 'actif' : ''}" data-a="sim-onglet" data-v="notaire">${ic('sceau')}<span>FRAIS DE NOTAIRE</span></button></div>
    ${m === 'notaire' ? ecranNotaire() : ecranCredit()}
    <div class="sim-barre" id="sim-barre">${barreSim()}</div>
  </section>`;
}
function ecranCredit() {
  const s = S.sim;
  return blocSim('projet', 1, 'Le projet', 'Le bien, la région, les travaux, l’apport', champsProjet('sim') + champ('sim', 'travaux', 'Travaux', '€') + champ('sim', 'apport', 'Apport du client', '€')) +
    blocSim('credit', 2, 'Le crédit', 'Montant, taux, durée', choix('sim', 'auto', 'Montant du crédit', [['oui', 'Calculé pour moi'], ['non', 'Je le fixe']]) +
      (s.auto === 'non' ? champ('sim', 'credit', 'Montant', '€') : '') +
      blocTaux() +
      choix('sim', 'formule', 'Formule', [['bas', 'La moins chère'], ['fixe', 'Fixe'], ['variable', 'Variable']]) +
      `<div class="chp"><span class="cl">Durée</span><div class="opts">${[10, 15, 20, 25, 30].map(a => `<button class="opt${num(s.duree) === a ? ' actif' : ''}" data-a="sim-set" data-o="sim" data-k="duree" data-v="${a}">${a} ans</button>`).join('')}</div></div>` +
      champ('sim', 'duree', 'Ou une autre durée', 'ans') +
      choix('sim', 'mode', 'Remboursement', [['annuite', 'Mensualités fixes'], ['capital', 'Capital fixe']])) +
    blocSim('menage', 3, 'Le ménage', 'Pour la quotité, le DSTI et le reste à vivre', champ('sim', 'revenus', 'Revenus nets comptés', '€/mois', 'Les revenus que la banque retient.') + champ('sim', 'charges', 'Autres crédits', '€/mois') +
      choix('sim', 'emprunteurs', 'Emprunteurs', [['1', 'Seul'], ['2', 'À deux']]) + choix('sim', 'primo', 'Premier achat ?', [['oui', 'Oui'], ['non', 'Non']]) +
      champ('sim', 'enfants', 'Enfants à charge', '') + champ('sim', 'age', 'Âge du plus âgé', 'ans') +
      champ('sim', 'valeur', 'Valeur retenue du bien', '€', 'Vide : prix + travaux. Mets la valeur d’expertise si tu l’as.')) +
    blocSim('banque', 4, 'Les frais de la banque', 'Pour un TAEG plus juste', champ('sim', 'dossier', 'Frais de dossier', '€') + champ('sim', 'expertise', 'Expertise', '€')) +
    `<div id="sim-res">${resultatsSim()}</div>`;
}
/* Le taux : une case toujours visible. D'office le plus bas des grilles chez une banque où le dossier passe, avec cette banque dessous ;
   la personne tape un autre taux quand elle veut (la case passe alors en « ton taux ») et revient au plus bas d'un geste. */
function fmtTaux(t) { return (Math.round(t * 100) / 100).toFixed(2).replace('.', ','); }
function infoTaux(r) {
  const bt = r.best;
  if (r.auto) {
    if (!bt) return `<span class="ti-t">${r.C ? 'Pas de grille pour ce dossier : tape ton taux.' : 'Le taux le plus bas s’affiche dès qu’il y a un prix.'}</span>`;
    return `${badge(bt.b)}<span class="ti-t"><b>${fx(bt.b.nom)}</b> · <span class="nw">${fx(bt.tb.f)}</span><span class="ti-s">${bt.st === 'non' ? 'Le plus bas des grilles, mais aucune banque dans les repères' : 'Le plus bas où ça passe. Touche le taux pour mettre le tien.'}</span></span>`;
  }
  return `<span class="ti-t">Ton taux.${bt ? ` Le plus bas où ça passe : <b>${fx(bt.b.nom)}</b> à <span class="nw">${pcf(bt.tb.t, 2)}</span>.` : ''}</span><button class="lien" data-a="taux-auto">REPRENDRE LE PLUS BAS</button>`;
}
function blocTaux() {
  const r = calculSim(), val = r.auto && r.best ? fmtTaux(r.best.tb.t) : S.sim.taux;
  return `<div class="chp taux-chp"><span class="cl">Taux annuel</span><span class="cv"><input id="taux-in" data-o="sim" data-k="taux" inputmode="decimal" enterkeyhint="done" value="${esc(val)}" autocomplete="off"><em>%</em></span>
    <div class="taux-info${r.auto ? ' auto' : ''}" id="taux-info">${infoTaux(r)}</div></div>`;
}
function majTaux() {
  const r = calculSim(), z = $('#taux-info'), inp = $('#taux-in');
  if (z) { z.innerHTML = infoTaux(r); z.classList.toggle('auto', r.auto); }
  if (inp && document.activeElement !== inp && r.auto && r.best) inp.value = fmtTaux(r.best.tb.t);
}
function barreSim() {
  if (V.sim === 'notaire') { const r = calculNotaire(); return r.total ? `<span class="bl">FRAIS D’ACTE</span><b>${eur(r.total)}</b>` : ''; }
  const r = calculSim(); if (!r.C) return '';
  return `<span class="bl">MENSUALITÉ</span><b>${eur(r.M)}</b><span class="pt tx">${r.auto && r.best ? fx(court(r.best.b)) + ' ' : ''}${pcf(r.t, 2)}</span>${r.quotite != null ? `<span class="pt">Q ${pcf(r.quotite, 0)}</span>` : ''}${r.dsti != null ? `<span class="pt">DSTI ${pcf(r.dsti, 0)}</span>` : ''}`;
}
function tuile(l, v, d, cl) { return `<div class="tl-r${cl ? ' ' + cl : ''}"><div class="v">${v}</div><div class="l">${fx(l)}</div>${d ? `<div class="d">${fx(d)}</div>` : ''}</div>`; }
function donut(parts) {
  const tot = parts.reduce((s, p) => s + p.v, 0) || 1, r = 38, C = 2 * Math.PI * r; let off = 0;
  return `<svg class="donut" viewBox="0 0 100 100" aria-hidden="true"><circle cx="50" cy="50" r="${r}" fill="none" stroke="#F3EEEC" stroke-width="10"/>${parts.map(p => { const l = C * p.v / tot; const s = `<circle cx="50" cy="50" r="${r}" fill="none" stroke="${p.c}" stroke-width="10" stroke-dasharray="${l.toFixed(2)} ${(C - l).toFixed(2)}" stroke-dashoffset="${(-off).toFixed(2)}" transform="rotate(-90 50 50)"/>`; off += l; return s; }).join('')}</svg>`;
}
function courbe(ans, C) {
  const W = 330, H = 136, n = ans.length, x = a => 8 + (W - 16) * a / n, y = v => 10 + (H - 34) * (1 - v / C);
  const pts = [[0, C]].concat(ans.map(a => [a.an, a.solde])), d = pts.map((p, i) => (i ? 'L' : 'M') + x(p[0]).toFixed(1) + ' ' + y(p[1]).toFixed(1)).join(' ');
  const mi = Math.round(n / 2), sm = ans[mi - 1] ? ans[mi - 1].solde : 0;
  return `<svg class="courbe" viewBox="0 0 ${W} ${H}" aria-hidden="true"><defs><linearGradient id="gc" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#5A1A28" stop-opacity=".10"/><stop offset="1" stop-color="#4E0710" stop-opacity="0"/></linearGradient></defs>
    <line x1="8" x2="${W - 8}" y1="${y(0)}" y2="${y(0)}" stroke="#E6DDDA"/><path d="${d} L ${x(n)} ${y(0)} L ${x(0)} ${y(0)} Z" fill="url(#gc)"/><path d="${d}" fill="none" stroke="#5A1A28" stroke-width="1.3" stroke-linejoin="round"/>
    <circle cx="${x(mi)}" cy="${y(sm)}" r="3.5" fill="#B8996A"/><text x="${x(mi) + 7}" y="${y(sm) - 7}" class="tv">${nf(sm / 1000)} k€</text>
    <text x="8" y="${H - 8}">Aujourd’hui · ${nf(C / 1000)} k€</text><text x="${x(mi)}" y="${H - 8}" text-anchor="middle">${mi} ans</text><text x="${W - 8}" y="${H - 8}" text-anchor="end">${n} ans</text></svg>`;
}
function resultatsSim() {
  const r = calculSim();
  if (!r.C) return `<div class="vide">${ic('calcul')}<div>Entre un prix ou un montant de crédit : le résultat s’affiche ici.</div></div>`;
  const am = r.am, couleurs = { prix: '#5A1A28', impot: '#B07C87', notaire: '#CDB58F', credit: '#E8D6D0', trav: '#BBAA9E' };
  const notAchat = r.achat.total - r.achat.impot;
  const parts = [{ k: 'prix', l: 'Prix du bien', v: r.prix }, { k: 'impot', l: r.o.regime === 'tva' ? 'TVA sur l’achat' : 'Droits d’enregistrement', v: r.achat.impot }, { k: 'notaire', l: 'Notaire de l’achat', v: notAchat }, { k: 'credit', l: 'Acte de crédit', v: r.credit.total }, { k: 'trav', l: 'Travaux', v: r.trav }].filter(p => p.v > 0);
  const vb = r.vb || [], nok = vb.filter(x => x.st === 'ok').length, bt = r.best;
  const ligneTaux = r.auto ? (bt ? `<div class="hr-b">${badge(bt.b)}<span>${bt.st === 'non' ? 'Aucune banque dans les repères : le plus bas des grilles, ' : 'Le plus bas où ça passe : '}<b>${fx(bt.b.nom)}</b> · <span class="nw">${fx(bt.tb.f)}</span></span></div>` : `<div class="hr-b"><span>Pas de grille pour ce dossier : ton taux de ${pcf(num(r.s.taux), 2)}</span></div>`)
    : `<div class="hr-b"><span>Ton taux${bt ? `. Le plus bas où ça passe : <b>${fx(bt.b.nom)}</b> à <span class="nw">${pcf(bt.tb.t, 2)}</span>` : ''}</span></div>`;
  const cap = r.revenus > 0 ? capitalPour(r.revenus * num(r.s.dsti) / 100 - r.charges, r.t, r.n) : 0;
  const durees = [15, 20, 25, 30]; if (durees.indexOf(r.ans) < 0) { durees.push(r.ans); durees.sort((a, b) => a - b); }
  return `<div class="hero-res">
      <div class="label">LA MENSUALITÉ${r.s.mode === 'capital' ? ' DE DÉPART' : ''}</div><div class="gros">${eur(r.M)}</div>
      <div class="sous">pendant ${r.ans} ans · ${r.n} mensualités${r.s.mode === 'capital' ? ` · la dernière : ${eur(am.derniere)}` : ''}</div>
      <div class="hr-l"><span>Crédit de <b>${eur(r.C)}</b></span><span>au taux de <b>${pcf(r.t, 2)}</b></span></div>${ligneTaux}
    </div>
    <div class="tuiles-r">
      ${tuile('Intérêts sur toute la durée', eur(am.interets))}
      ${tuile('Total remboursé', eur(r.C + am.interets))}
      ${r.quotite != null ? tuile('Quotité', pcf(r.quotite), 'Crédit ÷ ' + eur(r.valeur), 'acc') : ''}
      ${r.dsti != null ? tuile('DSTI', pcf(r.dsti), 'Crédits ÷ revenus', 'acc') : tuile('DSTI', '—', 'Ajoute les revenus au point 3')}
      ${r.rav != null ? tuile('Reste pour vivre', eur(r.rav), 'Par mois, après les crédits') : ''}
      ${r.ageTerme != null ? tuile('Âge au terme', r.ageTerme + ' ans') : ''}
      ${r.taeg != null ? tuile('TAEG estimé', pcf(r.taeg, 2), 'Avec l’acte de crédit' + (num(r.s.dossier) || num(r.s.expertise) ? ', le dossier et l’expertise' : '') + ', sans assurances') : ''}
    </div>
    <div class="section"><div class="script">Le budget</div></div>
    <div class="petit centre">${r.s.auto === 'oui' ? 'Le crédit couvre tout, moins l’apport' + (r.apport ? ' de ' + eur(r.apport) : '') + '.' : `Apport nécessaire : <b>${eur(Math.max(0, r.apportReel))}</b>`}</div>
    <div class="barre-budget">${parts.map(p => `<i style="flex:${p.v};background:${couleurs[p.k]}"></i>`).join('')}</div>
    <div class="lignes-b">${parts.map(p => `<div class="lb"><i style="background:${couleurs[p.k]}"></i><span>${fx(p.l)}</span><b>${eur(p.v)}</b></div>`).join('')}
      <div class="lb total"><span>Budget total</span><b>${eur(r.budget)}</b></div>${r.apport && r.s.auto === 'oui' ? `<div class="lb"><span>Apport</span><b>− ${eur(r.apport)}</b></div>` : ''}</div>
    <div class="notion grande">${ic('ampoule')}<span><b>Le coût du crédit</b> : sur ${eur(r.C + am.interets)} remboursés, <b class="ch">${eur(am.interets)}</b> sont des intérêts, soit ${pcf(100 * am.interets / (r.C + am.interets), 0)}.</span></div>
    ${vb.length ? `<div class="section"><div class="script">Chez qui ça passe ?</div></div>
      <div class="petit centre">${nok ? `${nok} banque${nok > 1 ? 's' : ''} sur ${vb.length} dans les repères` : 'Aucune banque dans les repères pour l’instant'}${bt && bt.st !== 'non' ? ` · le plus bas : ${fx(bt.b.nom)} à ${pcf(bt.tb.t, 2)}` : ''}${r.revenus ? '' : ' · ajoute les revenus pour le DSTI'}</div>
      <div class="bqs">${vb.map((x, i) => { const tb = x.tb, top = bt === x && bt.st !== 'non';
        return `<div class="bq ${x.st}${top ? ' top' : ''}"><button class="bq-h" data-a="bq" data-v="${i}">${badge(x.b)}<span class="n">${fx(x.b.nom)}${top ? '<span class="mieux">LE PLUS BAS</span>' : ''}</span><span class="vd ${x.st}">${x.st === 'ok' ? 'ÇA PASSE' : x.st === 'cond' ? 'SOUS CONDITIONS' : 'ÇA COINCE'}</span></button>
        <div class="taux-b">${tb ? `<b>${pcf(tb.t, 2)}</b><span>${fx(tb.f)}</span>` : `<span>${r.s.formule && r.s.formule !== 'bas' && x.b.tarif && !x.b.tarif.f.some(f => f.type === r.s.formule) ? 'Pas de taux ' + r.s.formule + ' dans sa grille' : 'Pas de taux dans sa grille pour ce dossier'}</span>`}</div>
        <div class="pts">${x.c.map(c => `<span class="pt ${c.st}">${fx(c.n)} ${fx(c.v)}</span>`).join('')}</div>
        ${V.bq[i] ? `<div class="bq-d">${tb ? `<div class="lt col"><span class="a"><b>Taux : ${pcf(tb.t, 2)}, ${fx(tb.f)}</b></span><span class="d">Grille : ${pcf(tb.grille, 2)}${tb.notes.length ? ' ; ' + tb.notes.map(fx).join(' ; ') : ''}.${tb.cond ? ' ' + fx(tb.cond) : ''}${tb.note ? ' ' + fx(tb.note) : ''} Source : ${fx(tb.src)}.</span></div>` : ''}${x.c.map(c => `<div class="lt col"><span class="a"><b>${fx(c.n)} : ${fx(c.v)}</b></span><span class="d">Repère : ${chiffres(fx(c.txt))}</span></div>`).join('')}</div>` : ''}</div>`; }).join('')}</div>
      <div class="note">Des repères tirés du comparatif du bureau, pas une décision : la fiche de chaque banque fait foi. Les taux viennent des grilles du bureau, avec les réductions habituelles (compte, assurances) : à confirmer à l’introduction. ${fx(D.simulateur.source)}.</div>` : ''}
    ${r.revenus > 0 ? `<div class="section"><div class="script">Jusqu’où il peut aller</div></div>
      <div class="pills centre">${['40', '45', '50', '60'].map(v => `<button class="pill${r.s.dsti === v ? ' actif' : ''}" data-a="sim-set" data-o="sim" data-k="dsti" data-v="${v}">DSTI ${v} %</button>`).join('')}</div>
      <div class="cap"><div class="v">${eur(Math.max(0, Math.floor(cap / 1000) * 1000))}</div><div class="petit">au maximum, sur ${r.ans} ans à ${pcf(r.t, 2)}, pour une mensualité de ${eur(Math.max(0, r.revenus * num(r.s.dsti) / 100 - r.charges))}</div></div>` : ''}
    <div class="section"><div class="script">Et si…</div></div>
    <div class="petit centre">La même somme sur d’autres durées</div>
    <div class="etsi">${durees.map(a => { const x = amortir(r.C, r.t, a * 12, r.s.mode); return `<button class="es${a === r.ans ? ' actif' : ''}" data-a="sim-set" data-o="sim" data-k="duree" data-v="${a}"><span class="a">${a} ans</span><span class="m">${eur(x.premiere)}</span><span class="i">${eur(x.interets)} d’intérêts</span></button>`; }).join('')}</div>
    <div class="etsi t">${[-.5, 0, .5].map(d => { const t = Math.max(0, r.t + d), x = amortir(r.C, t, r.n, r.s.mode); return `<div class="es${d === 0 ? ' actif' : ''}"><span class="a">${pcf(t, 2)}</span><span class="m">${eur(x.premiere)}</span><span class="i">${d === 0 ? (r.auto && r.best ? 'le plus bas' : 'ton taux') : (d > 0 ? '+' : '−') + nf(Math.abs(x.premiere - r.M)) + ' €/mois'}</span></div>`; }).join('')}</div>
    <div class="section"><div class="script">Le capital restant dû</div></div>
    <div class="graphe">${courbe(am.ans, r.C)}</div>
    <div class="cap-int">${donut([{ v: r.C, c: '#5A1A28' }, { v: am.interets, c: '#CDB58F' }])}<div class="g"><div class="lb"><i style="background:#5A1A28"></i><span>Capital</span><b>${eur(r.C)}</b></div><div class="lb"><i style="background:#CDB58F"></i><span>Intérêts</span><b>${eur(am.interets)}</b></div></div></div>
    <div class="boutons" style="margin-top:22px"><button class="btn" data-a="sim-tableau">${V.tableau ? 'MASQUER' : 'VOIR'} LE TABLEAU D’AMORTISSEMENT</button></div>
    ${V.tableau ? `<div class="tab-am"><table><thead><tr><th>AN</th><th>CAPITAL</th><th>INTÉRÊTS</th><th>RESTE DÛ</th></tr></thead><tbody>${am.ans.map(a => `<tr><td>${a.an}</td><td>${nf(a.cap)}</td><td>${nf(a.int)}</td><td>${nf(a.solde)}</td></tr>`).join('')}</tbody></table><div class="petit">En euros, année par année. Taux mensuel équivalent : ${pcf(tauxMensuel(r.t) * 100, 4)}.</div></div>` : ''}
    <div class="note">Frais de notaire calculés comme sur notaire.be. Simulation indicative : l’offre de la banque fait foi.</div>`;
}
/* ---------- Écran des frais de notaire ---------- */
function calculNotaire() {
  const s = S.not, o = projet(s), c = num(s.credit), L = [];
  let achat = null, credit = null;
  if (s.acte !== 'credit' && o.prix > 0) achat = fraisAchat(o);
  if (s.acte !== 'achat' && c > 0) credit = fraisCredit(c, s.unique === 'oui', s.acte === 'credit' ? s.premier === 'oui' : false);
  [achat, credit].forEach(x => { if (x) L.push.apply(L, x.lignes); });
  const total = somme(L), etat = arr(L.filter(x => x.etat).reduce((t, x) => t + x.v, 0));
  return { achat, credit, total, etat, notaire: arr(total - etat) };
}
function lignesNot(titre, x, tot) {
  return `<div class="not-bloc"><div class="k"><span class="label">${titre}</span><b>${eur(x.total, 2)}</b></div>${x.lignes.map((l, i) => {
    const id = titre.charAt(0) + i, ouv = V.expl === id;
    return `<button class="nl${ouv ? ' ouvert' : ''}" data-a="expl" data-v="${id}"><span class="h"><span class="n">${fx(LIGNES[l.k][0])}</span><b>${eur(l.v, 2)}</b></span><span class="bar"><i class="${l.etat ? 'e' : 'n'}" style="width:${Math.max(1, 100 * l.v / tot).toFixed(1)}%"></i></span>${ouv ? `<span class="ex">${chiffres(fx(LIGNES[l.k][1]))}</span>` : ''}</button>`;
  }).join('')}</div>`;
}
function ecranNotaire() {
  const s = S.not;
  return `<div class="carte-sim">${choix('not', 'acte', 'Quel acte ?', [['achat', 'L’achat'], ['credit', 'Le crédit'], ['les2', 'Les deux']])}
      ${s.acte !== 'credit' ? champsProjet('not') : ''}
      ${s.acte !== 'achat' ? champ('not', 'credit', 'Montant du crédit', '€') : ''}
      ${s.acte === 'credit' ? choix('not', 'unique', 'Il finance l’achat de l’habitation unique ?', [['oui', 'Oui'], ['non', 'Non']]) + choix('not', 'premier', 'L’acte de crédit est le premier acte ?', [['oui', 'Oui'], ['non', 'Non, l’achat d’abord']]) : ''}
    </div><div id="not-res">${resultatsNotaire()}</div>`;
}
function resultatsNotaire() {
  const r = calculNotaire();
  if (!r.total) return `<div class="vide">${ic('sceau')}<div>Entre un prix ou un montant : les frais s’affichent ici.</div></div>`;
  const s = S.not;
  return `<div class="hero-res or">
      <div class="label">FRAIS D’ACTE ESTIMÉS</div><div class="gros">${eur(r.total, 2)}</div>
      <div class="sous">${s.acte === 'les2' ? 'achat et crédit' : s.acte === 'achat' ? 'pour l’achat' : 'pour le crédit'}${r.achat && num(s.prix) ? ' · ' + pcf(100 * r.achat.total / num(s.prix)) + ' du prix' : ''}</div>
    </div>
    <div class="cap-int">${donut([{ v: r.etat, c: '#B07C87' }, { v: r.notaire, c: '#CDB58F' }])}<div class="g">
      <div class="lb"><i style="background:#B07C87"></i><span>Impôts et taxes</span><b>${eur(r.etat)}</b></div>
      <div class="lb"><i style="background:#CDB58F"></i><span>Notaire : honoraires et frais</span><b>${eur(r.notaire)}</b></div>
      <div class="petit">Le notaire garde ${pcf(100 * r.notaire / r.total, 0)} ; le reste va surtout à l’État.</div></div></div>
    <div class="petit centre" style="margin-top:18px">Touche une ligne pour savoir ce que c’est.</div>
    ${r.achat ? lignesNot('ACHAT', r.achat, r.total) : ''}
    ${r.credit ? lignesNot('CRÉDIT', r.credit, r.total) : ''}
    ${s.region === 'BXL' && s.acte !== 'credit' ? `<div class="notion grande">${ic('ampoule')}<span><b>Bruxelles</b> : l’abattement augmente de 25 000 € par classe énergétique gagnée, si l’acheteur s’engage à améliorer le PEB d’au moins 2 classes. À voir avec le notaire.</span></div>` : ''}
    <div class="science"><div class="label">D’OÙ VIENNENT CES CHIFFRES</div><p>Même calcul que les calculateurs de notaire.be, vérifié sur 19 exemples le 24/12/2026, avec le barème officiel des honoraires indexé au 1er janvier 2026. Comme notaire.be, sans réduction régionale sur l’acte de crédit. Une estimation : seul le notaire donne le montant exact.</p><div class="s">notaire.be · Tarif des honoraires des notaires · vlaanderen.be pour le taux flamand de 2027</div></div>`;
}


/* ---------- Rendu ---------- */
const PAGES = { badges: ['accueil', () => ecranBadges()], comparer: ['banques', () => ecranComparer()], banque: ['banques', () => ecranBanque(V.banque)],
  tranche: ['tranches', () => ecranTranche(V.banque)], 'tr-comparer': ['tranches', () => ecranTrComparer()], lexique: ['tranches', () => ecranLexique()], controle: ['tranches', () => ecranControle()],
  etapes: ['bureau', () => ecranEtapes()], gestes: ['bureau', () => ecranGestes()], carnet: ['bureau', () => ecranCarnet()], contacts: ['bureau', () => ecranContacts()] };
function onglets() {
  const n = nouveauxFlashs(), act = V.onglet === 'simuler' ? 'accueil' : V.onglet;
  const t = [['accueil', 'ACCUEIL'], ['tranches', 'TRANCHES'], ['banques', 'BANQUES'], ['quiz', 'QUIZ'], ['bureau', 'BUREAU'], ['flash', 'FLASH']];
  $('#onglets').innerHTML = t.map(([k, l]) => `<button class="tab${act === k ? ' actif' : ''}" data-a="onglet" data-v="${k}"><span class="tl">${l}${k === 'flash' && n ? '<i class="neuf"></i>' : ''}</span></button>`).join('');
  $('#onglets').hidden = false;
}
function rendre() {
  document.body.classList.remove('sans-onglets');
  if (!D) { $('#onglets').hidden = true; document.body.classList.add('sans-onglets'); $('#app').innerHTML = ecranOuverture(); return; }
  let h;
  if (V.page && PAGES[V.page]) h = PAGES[V.page][1]();
  else h = ({ tranches: ecranTranches, simuler: ecranSimuler, banques: ecranBanques, quiz: ecranQuiz, bureau: ecranBureau, flash: ecranFlash }[V.onglet] || ecranAccueil)();
  $('#app').innerHTML = h;
  insecables($('#app'));
  onglets();
  const pa = document.querySelector('.pills .pill.actif'); if (pa && pa.scrollIntoView) pa.scrollIntoView({ block: 'nearest', inline: 'center' });
  if (V.onglet === 'flash' && !V.page && D.flashes.length) { const m = D.flashes.map(f => f.date).sort().pop(); if (m > (S.vuFlash || '')) { S.vuFlash = m; garder(); } }
  document.body.classList.toggle('avec-barre', V.onglet === 'simuler' && !V.page);
  V.sig = { sim: signature('sim'), not: signature('not') };
  majPastille();
  recompenses();
}
function surPlace() { const y = scrollY; rendre(); scrollTo(0, y); }
function allerPage(v) { V.page = v; V.onglet = PAGES[v][0]; V.copie = ''; rendre(); scrollTo(0, 0); }
/* Typographie française sur tout l'écran : jamais un « : », « % » ou « € » seul en début de ligne */
function insecables(racine) {
  if (!racine) return;
  const w = document.createTreeWalker(racine, NodeFilter.SHOW_TEXT); let n;
  while ((n = w.nextNode())) { const t = n.nodeValue; if (/ [:;?!%€»]/.test(t)) n.nodeValue = t.replace(/ ([:;?!%€»])/g, ' $1'); }
}
function majSim(o) {
  if (o === 'ctl') { const z = $('#ctl-res'); if (z) { z.innerHTML = resultatsCtl(); insecables(z); } const r = calculCtl(); if (r.complet && gagner('ctl-' + aujourdHui(), 5)) message('+5 éclats'); return; }
  const z = o === 'sim' ? $('#sim-res') : $('#not-res');
  if (z) { z.innerHTML = o === 'sim' ? resultatsSim() : resultatsNotaire(); insecables(z); }
  const b = $('#sim-barre'); if (b) b.innerHTML = barreSim();
  if (o === 'sim') majTaux();
}
function majPastille() { try { const n = nouveauxFlashs(); if (navigator.setAppBadge) { n ? navigator.setAppBadge(n) : navigator.clearAppBadge(); } } catch (e) {} }
function ecranOuverture() {
  return `<section class="ouverture-p"><div class="cadre"><div class="in">
    <div class="script">${NOM_APPLI}</div>
    <div class="devise">Ce qui avance se voit.</div>
    ${V.ouvrant ? `<div class="attente">J’ouvre tes règles…</div>` : `
    <div class="champ"><div class="label">MON CODE</div><input id="code" type="password" autocomplete="current-password" autocapitalize="off" autocorrect="off" spellcheck="false" enterkeyhint="go"></div>
    <div class="erreur">${esc(V.erreur)}</div>
    <div class="boutons"><button class="btn plein" data-a="ouvrir">OUVRIR</button></div>`}
  </div></div><div class="note">Les règles des banques sont réservées au bureau : elles s’ouvrent avec ton code, une seule fois sur ce téléphone.</div></section>`;
}
async function ouvrir(code) {
  V.ouvrant = true; rendre();
  const lire = async c => fusionner(await dechiffrer(await lireEnc(), c));
  try {
    try { D = await lire(code); }   /* une majuscule mise par le clavier ne bloque pas */
    catch (e) { const m = code.toLowerCase(); if (e.message !== 'code' || m === code) throw e; D = await lire(m); code = m; }
    S.code = code; garder(); V.erreur = ''; }
  catch (e) { D = null; V.erreur = e.message === 'code' ? 'Ce code ne fonctionne pas.' : 'Pas de connexion : réessaie dans un instant.'; }
  V.ouvrant = false; rendre();
}
async function copier(texte, cle) {
  try { await navigator.clipboard.writeText(texte); V.copie = cle; message('Copié. Colle-le où tu veux.'); surPlace(); }
  catch (e) { message('Garde le doigt sur le texte pour le copier.'); }
}

/* ---------- Gestes ---------- */
document.addEventListener('click', e => {
  const el = e.target.closest('[data-a]'); if (!el) { if (e.target.id === 'feuille') fermerFeuille(); return; }
  const a = el.dataset.a, v = el.dataset.v;
  switch (a) {
    case 'onglet': V.onglet = v; V.page = null; V.quiz = null; rendre(); scrollTo(0, 0); break;
    case 'page': allerPage(v); break;
    case 'retour': if (V.onglet === 'simuler') V.onglet = 'accueil'; if (V.retour) { const r = V.retour; V.retour = null; allerPage(r); break; } V.page = null; rendre(); scrollTo(0, 0); break;
    case 'banque': V.banque = v; if (gagner('fiche-' + aujourdHui(), 5)) message('+5 éclats'); allerPage('banque'); break;
    case 'tranche': V.banque = v; if (gagner('fiche-' + aujourdHui(), 5)) message('+5 éclats'); allerPage('tranche'); break;
    case 'tranche-liste': { V.banque = v; allerPage('tranche'); const z = $('#liste-' + v); if (z) z.scrollIntoView({ block: 'start' }); break; }
    case 'controle-go': S.ctl.banque = v; allerPage('controle'); break;
    case 'ctl-zero': S.ctl = Object.assign({}, CTL0, { banque: S.ctl.banque }); rendre(); scrollTo(0, 0); break;
    case 'tr-coche': { const c = V.coches[V.banque] || (V.coches[V.banque] = {}); c[v] = !c[v]; const b = trBanque(V.banque);
      if (b.controle.every((x, i) => c[i]) && !c.fini) { c.fini = true; S.nCtl = (S.nCtl || 0) + 1; garder(); if (gagner('liste-' + aujourdHui(), 15)) message('Liste complète : +15 éclats'); confettis(40); } surPlace(); break; }
    case 'tr-zero': V.coches[V.banque] = {}; V.compte[V.banque] = false; surPlace(); { const z = $('#liste-' + V.banque); if (z) z.scrollIntoView({ block: 'start' }); } break;
    case 'tr-compter': { V.compte[V.banque] = true; const o = compter('tranches', 1); surPlace(); if (o) feter('Objectif de la semaine', 'Bravo', 'Tu as tenu ton objectif : +50 éclats.', 'cible'); else message('Comptée dans ta semaine.'); break; }
    case 'critere-t': V.critereT = Number(v); rendre(); break;
    case 'cas': V.cas[v] = !V.cas[v]; surPlace(); break;
    case 'cas-jour': V.casVu = true; surPlace(); break;
    case 'copier': copier(v, v); break;
    case 'copier-mail': copier(trBanque(v).mail.corps, 'mail-' + v); break;
    case 'plus': { const o = compter(v, 1); surPlace(); if (o) feter('Objectif de la semaine', 'Bravo', 'Tu as tenu ton objectif : +50 éclats.', 'cible'); else message('Une chose de plus.'); break; }
    case 'moins': compter(v, -1); surPlace(); break;
    case 'mon-compteur': saisie('Mon compteur', 'CE QUE JE VEUX COMPTER', 'mcpt', 'mon-compteur-ok', 'AJOUTER', 'Par exemple : clients rappelés'); break;
    case 'mon-compteur-ok': { const t = ($('#mcpt').value || '').trim(); if (t) { S.mesCompteurs.push({ id: 'c' + Date.now().toString(36), t: t.slice(0, 40), ic: 'etoile' }); garder(); } fermerFeuille(); surPlace(); break; }
    case 'objectif': feuille(`<div class="script">Mon objectif</div><div class="champ"><div class="label">CHOSES FINIES PAR SEMAINE</div><input id="obj" inputmode="numeric" value="${semaine().objectif}"></div><div class="petit">Choisis un nombre que tu peux tenir : le but est d’avancer, pas de courir.</div>
      <div class="boutons"><button class="btn plein" data-a="objectif-ok">GARDER</button><button class="btn gris" data-a="fermer">ANNULER</button></div>`); break;
    case 'objectif-ok': { const n = Math.round(num($('#obj').value)); if (n > 0 && n < 1000) { S.objectif = n; garder(); } fermerFeuille(); surPlace(); break; }
    case 'prio-ecrire': { const l = S.prio[aujourdHui()] || []; feuille(`<div class="script">Mes 3 priorités</div>${[0, 1, 2].map(i => `<div class="champ"><div class="label">${['D’ABORD', 'ENSUITE', 'ET SI J’AI LE TEMPS'][i]}</div><input id="pr${i}" maxlength="90" value="${esc(l[i] ? l[i].t : '')}" autocomplete="off"></div>`).join('')}
      <div class="boutons"><button class="btn plein" data-a="prio-ok">GARDER</button><button class="btn gris" data-a="fermer">ANNULER</button></div>`); setTimeout(() => { const t = $('#pr0'); if (t) t.focus(); }, 50); break; }
    case 'prio-ok': { const av = S.prio[aujourdHui()] || []; S.prio[aujourdHui()] = [0, 1, 2].map(i => { const t = ($('#pr' + i).value || '').trim(), x = av.find(p => p.t === t); return { t, fait: x ? x.fait : false }; }).filter(p => p.t); garder(); fermerFeuille(); surPlace(); break; }
    case 'prio': { const p = prioDuJour()[v]; if (p) { p.fait = !p.fait; garder(); if (p.fait) { confettis(24); message('Une priorité de moins : +10 éclats'); } surPlace(); } break; }
    case 'rituel': { const j = aujourdHui(); const r = S.rituel[j] || (S.rituel[j] = {}); r[v] = !r[v]; garder(); surPlace(); break; }
    case 'geste-ajouter': V.quand = v; saisie('Mon geste', v === 'matin' ? 'CHAQUE MATIN, JE…' : 'AVANT DE PARTIR, JE…', 'mges', 'geste-ok', 'AJOUTER', ''); break;
    case 'geste-ok': { const t = ($('#mges').value || '').trim(); if (t) { S.mesGestes.push({ id: 'g' + Date.now().toString(36), t, q: V.quand }); garder(); } fermerFeuille(); surPlace(); break; }
    case 'geste-oter': if (confirm('Retirer ce geste ?')) { S.gestesOtes[v] = true; garder(); surPlace(); } break;
    case 'defi': if (S.defis[v]) delete S.defis[v]; else { S.defis[v] = aujourdHui(); confettis(40); message('Une étape de plus : +50 éclats'); } garder(); surPlace(); break;
    case 'defi-jour-fait': { const j = aujourdHui(), x = S.defisJour[j] || (S.defisJour[j] = {}); x.i = defiDuJour().i; x.fait = true; garder(); message('Bravo : +20 éclats'); surPlace(); break; }
    case 'defi-jour-autre': { const j = aujourdHui(), x = S.defisJour[j] || (S.defisJour[j] = {}); x.saut = (x.saut || 0) + 1; garder(); surPlace(); break; }
    case 'victoire': saisie('Ma réussite', 'AUJOURD’HUI, J’AI…', 'vic', 'victoire-ok', 'GARDER', ''); break;
    case 'victoire-ok': { const t = ($('#vic').value || '').trim(); if (t) { S.victoires.push({ d: aujourdHui(), t }); garder(); message('Notée : +15 éclats'); } fermerFeuille(); rendre(); break; }
    case 'sim-go': V.onglet = 'simuler'; V.page = null; V.quiz = null; V.sim = v || 'credit'; rendre(); scrollTo(0, 0); break;
    case 'sim-onglet': V.sim = v; rendre(); break;
    case 'sim-set': { const o = el.dataset.o; S[o][el.dataset.k] = v; garder(); surPlace(); if (o === 'ctl') { const r = calculCtl(); if (r.complet && gagner('ctl-' + aujourdHui(), 5)) message('+5 éclats'); } break; }
    case 'sim-bloc': V.simOuvert[v] = !V.simOuvert[v]; surPlace(); break;
    case 'taux-auto': S.sim.tauxmode = 'auto'; garder(); surPlace(); break;
    case 'bq': V.bq[v] = !V.bq[v]; majSim('sim'); break;
    case 'expl': V.expl = V.expl === v ? null : v; majSim('not'); break;
    case 'sim-tableau': V.tableau = !V.tableau; majSim('sim'); break;
    case 'theme': { const o = V.ouverts[V.banque] || { 0: true }; o[v] = !o[v]; V.ouverts[V.banque] = o; surPlace(); break; }
    case 'critere': V.critere = Number(v); rendre(); break;
    case 'rech-eff': V.rech = ''; rendre(); break;
    case 'quiz-jour': { const jq = questionsDuJour(); lancerQuiz(jq.ids.filter(id => !jq.faits.includes(id)), true); break; }
    case 'quiz-libre': case 'quiz-banque': { const r = graine('libre' + Date.now()); const t = questions().filter(q => !v || q.b === v);
      const tri = melanger(t, r).sort((x, y) => ((S.q[x.id] || { box: -1 }).box) - ((S.q[y.id] || { box: -1 }).box)); lancerQuiz(tri.slice(0, 10).map(q => q.id), false); break; }
    case 'repondre': { const Q = V.quiz; const q = questions().find(x => x.id === Q.ids[Q.i]); Q.rep = Number(v); const juste = Q.rep === q.r; if (juste) Q.bons++; noter(q.id, juste);
      Q.combo = juste ? (Q.combo || 0) + 1 : 0; Q.gain = (Q.gain || 0) + (juste ? 10 : 0);
      if (Q.jour) { const jq = questionsDuJour(); if (!jq.faits.includes(q.id)) { jq.faits.push(q.id); if (juste) jq.bons++; }
        if (jq.faits.length >= jq.ids.length) { finirJour(); const j = aujourdHui(); if (gagner('quiz-' + j, 20)) Q.gain += 20; if (jq.bons === jq.ids.length && gagner('parfait-' + j, 30)) Q.gain += 30; } }
      garder(); rendre(); if (juste) { confettis(Q.combo >= 3 ? 50 : 22); message(Q.combo >= 3 ? Q.combo + ' d’affilée · +10 éclats' : '+10 éclats'); } break; }
    case 'suivante': V.quiz.i++; V.quiz.rep = null; rendre(); scrollTo(0, 0); break;
    case 'quiz-fin': case 'quiz-quitter': V.quiz = null; rendre(); scrollTo(0, 0); break;
    case 'reglages': feuilleReglages(); break;
    case 'prenom-ok': S.prenom = ($('#prenom').value || '').trim(); garder(); fermerFeuille(); rendre(); break;
    case 'quiz-zero': if (confirm('Remettre ton quiz à zéro ?')) { S.q = {}; S.jourQuiz = null; S.serie = { jour: '', n: 0 }; garder(); fermerFeuille(); rendre(); } break;
    case 'oublier': if (confirm('Oublier ton code sur ce téléphone ?')) { S.code = ''; garder(); D = null; fermerFeuille(); rendre(); } break;
    case 'fermer': fermerFeuille(); break;
    case 'ouvrir': { const c = ($('#code').value || '').trim(); if (c) ouvrir(c); break; }
  }
});
document.addEventListener('input', e => {
  const k = e.target.dataset && e.target.dataset.k;
  if (k && e.target.dataset.o) { if (k === 'taux' && e.target.dataset.o === 'sim') S.sim.tauxmode = 'moi'; S[e.target.dataset.o][k] = e.target.value; garder(); majSim(e.target.dataset.o); return; }
  if (e.target.id === 'rech') { V.rech = e.target.value; const r = $('#resultats'); if (r) r.innerHTML = V.rech ? resultats(V.rech) : listeBanques(); const x = $('.rech .eff'); if (x) x.hidden = !V.rech; }
});
/* En quittant un champ du simulateur, l'écran se redessine (les questions qui dépendent du prix apparaissent) */
function signature(o) { const s = S[o]; return [s.region, s.unique, s.bien, s.regime, num(s.prix) <= 600000].join('|'); }
document.addEventListener('change', e => {
  const o = e.target.dataset && e.target.dataset.o;
  if (e.target.id === 'taux-in' && !String(e.target.value).trim()) { S.sim.tauxmode = 'auto'; garder(); surPlace(); return; }   /* case vidée : retour au plus bas */
  if ((o === 'sim' || o === 'not') && e.target.dataset.k && signature(o) !== (V.sig || {})[o]) surPlace();
});
document.addEventListener('keydown', e => {
  if (e.key === 'Enter' && e.target.id === 'code') { const c = e.target.value.trim(); if (c) ouvrir(c); }
  if (e.key === 'Enter' && e.target.dataset && e.target.dataset.k) e.target.blur();
});

/* ---------- Démarrage ---------- */
(async function demarrer() {
  iconesEnPlus();
  Object.assign(IC, { oeil: '<path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z"/><circle cx="12" cy="12" r="2.6"/>', croix: '<path d="m6.5 6.5 11 11M17.5 6.5l-11 11"/>' });
  S.sim = Object.assign({}, SIM0, S.sim || {}); S.not = Object.assign({}, NOT0, S.not || {}); S.ctl = Object.assign({}, CTL0);
  ['gains', 'compteurs', 'prio', 'gestesOtes', 'rituel', 'defis', 'defisJour', 'q'].forEach(k => { S[k] = S[k] || {}; }); ['mesCompteurs', 'mesGestes', 'victoires'].forEach(k => { S[k] = S[k] || []; });
  if (!S.serieMax) S.serieMax = serieAJour();
  if (P.has('simparams')) P.get('simparams').split(';').forEach(x => { const [k, v] = x.split('='); if (k) { if (k.indexOf('not.') === 0) S.not[k.slice(4)] = v; else S.sim[k] = v; } });
  if (P.has('ctl')) P.get('ctl').split(';').forEach(x => { const [k, v] = x.split('='); if (k) S.ctl[k] = v; });
  if (P.has('eclats')) S.bonus = Number(P.get('eclats'));
  if ('serviceWorker' in navigator && location.protocol === 'https:') navigator.serviceWorker.register('sw.js').catch(() => {});
  if (P.has('demo') && window.DONNEES_ESSAI) {
    D = fusionner(window.DONNEES_ESSAI);
    const j = aujourdHui();
    if (P.has('vu')) S.vuFlash = P.get('vu');
    if (P.has('serie')) { S.serie = { jour: j, n: Number(P.get('serie')) }; S.serieMax = S.serie.n; }
    if (P.has('etapes')) D.equipe.etapes.slice(0, Number(P.get('etapes'))).forEach((d, i) => S.defis[d.id] = plusJours(j, -10 + i));
    if (P.has('progres')) { const r = graine('progres'); questions().forEach(q => { const x = r(); if (x < .62) S.q[q.id] = { box: x < .22 ? 5 : x < .36 ? 3 : x < .5 ? 1 : 0, vu: 1, bons: 1, next: plusJours(j, 3) }; }); }
    if (P.has('semaine')) { const l = lundi(j), m = [[2, 1, 0, 2, 1], [1, 2, 1, 1, 0], [1, 0, 1, 0, 0]], ids = ['tranches', 'factures', 'mails']; ids.forEach((id, a) => m[a].forEach((n, k) => { const jj = plusJours(l, k); if (n && jj <= j) { (S.compteurs[jj] = S.compteurs[jj] || {})[id] = n; } })); }
    if (P.has('prio')) S.prio[j] = [{ t: 'Contrôler les 2 factures de toiture', fait: true }, { t: 'Ranger le dossier du nouveau client', fait: false }, { t: 'Relire la fiche Elantis', fait: false }];
    if (P.has('victoires')) S.victoires = [{ d: plusJours(j, -2), t: 'J’ai trouvé une facture trop ancienne avant l’envoi.' }, { d: plusJours(j, -1), t: 'J’ai rangé un dossier complet du premier coup.' }];
    if (P.has('coches')) { V.coches[V.banque] = {}; const n = Number(P.get('coches')); for (let i = 0; i < n; i++) V.coches[V.banque][i] = true; }
    if (P.has('cas')) P.get('cas').split(',').forEach(i => { V.cas[i] = true; });
    if (P.has('casvu')) V.casVu = true;
    if (P.has('theme')) V.ouverts[V.banque] = Object.fromEntries(P.get('theme').split(',').map(n => [n, true]));
    if (P.has('critere')) V.critere = V.critereT = Number(P.get('critere'));
    if (P.has('rech')) V.rech = P.get('rech');
    if (P.has('sujet')) { lancerQuiz(questions().filter(q => q.b === P.get('sujet')).slice(0, 10).map(q => q.id), false); if (P.get('rep')) V.quiz.rep = Number(P.get('rep')); }
    const pg = P.get('page'); if (pg && PAGES[pg]) { V.page = pg; V.onglet = PAGES[pg][0]; }
    rendre();
    if (P.has('essai') && typeof essais === 'function') essais();
    return;
  }
  if (P.has('code')) { await ouvrir(P.get('code')); return; }
  if (S.code) { await ouvrir(S.code); if (!D && V.erreur === 'Ce code ne fonctionne pas.') { S.code = ''; garder(); } return; }
  rendre();
})();
