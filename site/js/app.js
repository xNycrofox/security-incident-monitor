import { load, esc, setSources, fmtNum, ago, matcher, srcName, resetData, syncClock, copyText, download } from './lib.js';
import { vulnRow, incidentRow, articleRow, panel } from './common.js';
import * as overview from './views/overview.js';
import * as vulns from './views/vulns.js';
import * as vulnDetail from './views/vuln-detail.js';
import * as incidents from './views/incidents.js';
import * as topics from './views/topics.js';
import * as breachView from './views/breaches.js';
import * as trends from './views/trends.js';
import * as sources from './views/sources.js';
import * as about from './views/about.js';
import * as archive from './views/archive.js';
import { t, lang, setLang } from './i18n.js';

const main = document.getElementById('main');

// Theme: dark unless the visitor chose light. Storage can be unavailable in embedded frames.
const MODE_KEY = 'pwnorama:mode';
const MOON = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/></svg>';
const SUN = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></svg>';

function applyMode(mode) {
  const root = document.documentElement;
  if (mode === 'light') root.dataset.mode = 'light';
  else delete root.dataset.mode;
  const button = document.getElementById('mode-toggle');
  if (button) {
    button.innerHTML = mode === 'light' ? MOON : SUN;
    button.setAttribute('aria-label', mode === 'light' ? t('Switch to dark theme') : t('Switch to light theme'));
    button.title = button.getAttribute('aria-label');
  }
}

let mode = 'dark';
function initMode() {
  try {
    if (localStorage.getItem(MODE_KEY) === 'light') mode = 'light';
  } catch {
    // keep the default
  }
  applyMode(mode);
  document.getElementById('mode-toggle')?.addEventListener('click', () => {
    mode = mode === 'light' ? 'dark' : 'light';
    applyMode(mode);
    try {
      localStorage.setItem(MODE_KEY, mode);
    } catch {
      // not persisted; the choice still holds for this page view
    }
  });
}
initMode();
let searchQuery = '';

async function searchView(el) {
  const q = searchQuery.trim();
  const [rows, incs, news] = await Promise.all([load('vulns'), load('incidents'), load('news')]);
  const match = matcher(q);
  const v = q ? rows.filter((r) => match(`${r.id} ${r.t} ${r.v} ${r.p}`)).sort((a, b) => b.h - a.h) : [];
  const i = q ? incs.filter((x) => match(`${x.title} ${x.summary} ${x.entities.join(' ')} ${x.cves.join(' ')}`)).sort((a, b) => b.score - a.score) : [];
  const n = q ? news.filter((a) => match(`${a.title} ${a.summary} ${a.cves.join(' ')} ${srcName(a.src)}`)) : [];
  const section = (title, list, rowFn, moreHref, limit) =>
    list.length
      ? panel({
          title: `${title} (${fmtNum(list.length)})`,
          more: list.length > limit && moreHref ? `<a class="more" href="${moreHref}" data-carry-query>${esc(t('Show all'))}</a>` : '',
          body: `<div class="rows">${list.slice(0, limit).map(rowFn).join('')}</div>`,
          flush: true,
        })
      : '';
  el.innerHTML = `
    <div class="page-head">
      <h1>${q ? esc(t('Results for “{q}”', { q })) : esc(t('Search'))}</h1>
      <p>${esc(q ? t('{v} vulnerabilities, {i} incidents and {n} news items match.', { v: fmtNum(v.length), i: fmtNum(i.length), n: fmtNum(n.length) }) : t('Type a CVE id, product, vendor, organisation or keyword in the search box above.'))}</p>
    </div>
    ${section(t('Incidents'), i, incidentRow, '#incidents', 10)}
    ${section(t('Vulnerabilities'), v, vulnRow, '#vulnerabilities', 15)}
    ${section(t('News and research'), n, articleRow, '', 15)}
    ${q && !v.length && !i.length && !n.length ? `<p class="empty">${esc(t('Nothing matches. Pwnorama only holds the last 30 days of reporting and a selected set of vulnerabilities; an older or minor CVE may simply not be tracked.'))}</p>` : ''}`;
  for (const a of el.querySelectorAll('[data-carry-query]')) {
    a.addEventListener('click', () => {
      carryQuery = q;
    });
  }
}

let carryQuery = null;
const takeQuery = () => {
  const q = carryQuery;
  carryQuery = null;
  return q;
};

// Views are addressed by a plain hash name; detail pages use the record id.
const ROUTES = {
  overview: (el) => overview.render(el),
  incidents: (el) => incidents.render(el, { query: takeQuery() }),
  vulnerabilities: (el) => vulns.render(el, { mode: 'all', query: takeQuery() }),
  exploited: (el) => vulns.render(el, { mode: 'exploited', query: takeQuery() }),
  ransomware: (el) => topics.ransomware(el),
  'supply-chain': (el) => topics.supplyChain(el),
  breaches: (el) => breachView.render(el),
  advisories: (el) => topics.advisories(el),
  news: (el) => topics.news(el),
  trends: (el) => trends.render(el),
  sources: (el) => sources.render(el),
  feeds: (el) => sources.render(el, { focus: 'feeds' }),
  about: (el) => about.render(el),
  archive: (el) => archive.render(el),
  search: (el) => searchView(el),
};

function resolve(hash) {
  const name = decodeURIComponent(hash.replace(/^#/, '')).trim();
  if (!name) return { nav: 'overview', run: ROUTES.overview, title: 'Overview' };
  const cve = /^cve-(\d{4})-(\d{4,7})$/i.exec(name);
  if (cve) {
    const id = `CVE-${cve[1]}-${cve[2]}`;
    return { nav: 'vulnerabilities', run: (el) => vulnDetail.render(el, { id }), title: id };
  }
  const inc = /^inc-([a-z0-9]{4,12})$/i.exec(name);
  if (inc) return { nav: 'incidents', run: (el) => incidents.renderDetail(el, { id: inc[1].toLowerCase() }), title: 'Incident' };
  const month = /^archive-(\d{4}-\d{2})$/.exec(name);
  if (month) return { nav: 'archive', run: (el) => archive.render(el, { month: month[1] }), title: 'Archive' };
  if (ROUTES[name]) return { nav: name === 'feeds' ? 'sources' : name, run: ROUTES[name], title: name };
  return { nav: 'overview', run: ROUTES.overview, title: 'Overview' };
}

let renderToken = 0;
async function route({ keepScroll = false } = {}) {
  const token = ++renderToken;
  syncClock();
  const r = resolve(location.hash);
  for (const a of document.querySelectorAll('#nav a')) {
    if (a.dataset.view === r.nav) {
      a.setAttribute('aria-current', 'page');
      a.scrollIntoView({ block: 'nearest', inline: 'nearest' });
    } else a.removeAttribute('aria-current');
  }
  // Render off-screen so a slow dataset never leaves a half-drawn page.
  const next = document.createElement('div');
  next.style.display = 'contents';
  try {
    await r.run(next);
  } catch (err) {
    next.innerHTML = `<div class="page-head"><h1>${esc(t('This page could not be loaded'))}</h1><p>${esc(err.message)}. ${esc(t('The data files may still be generating; reload in a moment.'))}</p></div>`;
    console.error(err);
  }
  if (token !== renderToken) return;
  main.replaceChildren(next);
  if (!keepScroll) window.scrollTo(0, 0);
  const h1 = main.querySelector('h1');
  document.title = h1 && r.nav !== 'overview' ? `${h1.textContent.slice(0, 70)} · Pwnorama` : 'Pwnorama';
  if (location.hash === '#feeds') main.querySelector('#feeds')?.scrollIntoView();
}

// Copy and download buttons of reference blocks, wherever a view renders one.
main.addEventListener('click', async (e) => {
  const btn = e.target.closest('[data-cite] button');
  if (!btn) return;
  const box = btn.closest('[data-cite]');
  const data = JSON.parse(box.querySelector('script[type="application/json"]').textContent);
  const status = box.querySelector('.cite-status');
  if (btn.dataset.copy) {
    const ok = await copyText(data[btn.dataset.copy]);
    status.textContent = ok ? t('Copied to the clipboard.') : t('Copying is blocked here. Select the text and copy it by hand.');
  } else if (btn.dataset.file) {
    const [name, body, type] = data.files[Number(btn.dataset.file)];
    download(name, body, type);
    status.textContent = t('{name} saved.', { name });
  }
});

let meta = null;

// Header and footer text lives outside the routed view, so it is repainted on a language switch.
function paintShell() {
  document.documentElement.lang = lang();
  for (const el of document.querySelectorAll('[data-i18n]')) el.textContent = t(el.dataset.i18n);
  for (const el of document.querySelectorAll('[data-i18n-placeholder]')) el.placeholder = t(el.dataset.i18nPlaceholder);
  for (const el of document.querySelectorAll('[data-i18n-aria]')) el.setAttribute('aria-label', t(el.dataset.i18nAria));
  for (const b of document.querySelectorAll('#lang-toggle button')) b.setAttribute('aria-pressed', String(b.dataset.lang === lang()));
  document.getElementById('lang-toggle').setAttribute('aria-label', t('Language'));
  applyMode(mode);
  document.getElementById('foot').innerHTML = `
    <p><strong>Pwnorama</strong> ${esc(t('is open source and aggregates public data. Every item links to its original source; check there before acting. Ransomware claims are statements by criminals and are not verified. Headlines and summaries stay in the language of their source.'))}</p>
    <p><a href="#about">${esc(t('About and citing'))}</a> · <a href="#archive">${esc(t('Archive'))}</a> · <a href="#sources">${esc(t('Sources and method'))}</a> · <a href="#feeds">${esc(t('Feeds'))}</a> · <a href="incident/">${esc(t('Archive as plain pages'))}</a>${meta?.repository ? ` · <a href="${esc(meta.repository)}" target="_blank" rel="noopener noreferrer">${esc(t('Source code'))}</a>` : ''}</p>`;
  paintFresh();
}

// Header line with the age of the snapshot. Late means the schedule missed
// several runs; with an unknown schedule a quarter of a day counts as late.
function paintFresh() {
  if (!meta) return;
  const ageMin = (Date.now() - Date.parse(meta.generatedAt)) / 60_000;
  const { sourcesOk, sources: total } = meta.counts;
  const late = meta.interval ? Math.max(meta.interval * 4, 90) : 360;
  const cls = ageMin > 26 * 60 ? 'bad' : ageMin > late || sourcesOk / total < 0.6 ? 'warn' : '';
  const pending = updateWaiting ? `<button type="button" class="linkbtn" id="apply-update">${esc(t('New data – show'))}</button>` : `<a href="#sources">${esc(t('{ok} of {total} sources reached', { ok: fmtNum(sourcesOk), total: fmtNum(total) }))}</a>`;
  document.getElementById('fresh').innerHTML = `<span class="dot ${cls}"></span>${esc(t('Updated'))} <b>${esc(ago(meta.generatedAt))}</b><br>${pending}`;
}

// The data files are replaced every few minutes. The page looks for a newer
// snapshot and redraws itself, unless that would pull a list from under the reader.
const POLL_MS = 4 * 60_000;
let updateWaiting = false;

function busy() {
  const el = document.activeElement;
  return window.scrollY > 320 || (el && /^(INPUT|SELECT|TEXTAREA)$/.test(el.tagName) && el.id !== 'q');
}

async function checkForUpdate() {
  if (!meta || document.hidden) return;
  syncClock();
  let next;
  try {
    const res = await fetch('data/meta.json', { cache: 'no-store' });
    if (!res.ok) return;
    next = await res.json();
  } catch {
    return;
  }
  if (next.generatedAt !== meta.generatedAt) {
    meta = next;
    resetData({ meta: next });
    setSources(meta.sources);
    if (busy()) updateWaiting = true;
    else route({ keepScroll: true });
  }
  paintFresh();
}

document.getElementById('fresh').addEventListener('click', (e) => {
  if (!e.target.closest('#apply-update')) return;
  updateWaiting = false;
  paintFresh();
  route();
});
setInterval(checkForUpdate, POLL_MS);
document.addEventListener('visibilitychange', checkForUpdate);
window.addEventListener('hashchange', () => {
  // Navigating loads the new snapshot anyway.
  if (updateWaiting) {
    updateWaiting = false;
    paintFresh();
  }
});

document.getElementById('lang-toggle').addEventListener('click', (e) => {
  const next = e.target.closest('button[data-lang]')?.dataset.lang;
  if (!next || next === lang()) return;
  setLang(next);
  paintShell();
  if (meta) route();
});

async function boot() {
  paintShell();
  try {
    meta = await load('meta');
    setSources(meta.sources);
    paintShell();
  } catch (err) {
    main.innerHTML = `<div class="page-head"><h1>${esc(t('No data yet'))}</h1><p>${esc(err.message)}. ${esc(t('Run the collector to generate the datasets.'))} <code>npm run collect</code></p></div>`;
    return;
  }
  window.addEventListener('hashchange', route);
  route();
}

document.getElementById('global-search').addEventListener('submit', (e) => {
  e.preventDefault();
  const q = document.getElementById('q').value.trim();
  if (!q) return;
  const cve = /^cve-\d{4}-\d{4,7}$/i.exec(q);
  if (cve) {
    location.hash = `#${q.toLowerCase()}`;
    return;
  }
  searchQuery = q;
  if (location.hash === '#search') route();
  else location.hash = '#search';
});

boot();
