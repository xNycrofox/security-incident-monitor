// Shared helpers: escaping, formatting, data access.
import { t, lang, locale } from './i18n.js';

const ESC = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
export const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ESC[c]);

/** Only http(s) links are ever rendered; anything else becomes an inert anchor. */
export const safeUrl = (u) => (/^https?:\/\//i.test(String(u || '')) ? esc(u) : '#');

export const extLink = (url, text, cls = '') =>
  `<a href="${safeUrl(url)}" target="_blank" rel="noopener noreferrer"${cls ? ` class="${cls}"` : ''}>${esc(text)}</a>`;

const cache = new Map();
/** Fetch a JSON dataset once; later callers share the same promise. */
export function load(name) {
  if (!cache.has(name)) {
    cache.set(
      name,
      // Revalidate with the server: the files are replaced every few minutes.
      fetch(`data/${name}.json`, { cache: 'no-cache' }).then((r) => {
        if (!r.ok) throw new Error(`Could not load ${name}.json (HTTP ${r.status})`);
        return r.json();
      }),
    );
    cache.get(name).catch(() => cache.delete(name));
  }
  return cache.get(name);
}

/** Forget loaded datasets after a newer snapshot was published. `keep` seeds the new cache. */
export function resetData(keep = {}) {
  cache.clear();
  for (const [name, value] of Object.entries(keep)) cache.set(name, Promise.resolve(value));
}

/**
 * Incident record from the permanent archive. Ids absorbed by a merge resolve
 * to the record that replaced them; `alias` then holds the current id.
 */
export async function loadArchived(id) {
  const index = await load('archive/index');
  const target = index.aliases[id] || id;
  const month = index.ids[target];
  if (!month) return null;
  const record = (await load(`archive/incidents/${month}`))[target];
  return record ? { record, alias: target === id ? null : target } : null;
}

/** Address of the site root, for permanent links and references. */
export const siteRoot = (meta) => meta?.siteUrl || new URL('.', location.href.split('#')[0]).href;

/** Hand a generated text file to the browser. */
export function download(filename, text, type = 'text/plain') {
  const url = URL.createObjectURL(new Blob([text], { type: `${type};charset=utf-8` }));
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}

/** Copy to the clipboard; falls back to a hidden text field where the API is blocked. */
export async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    const area = document.createElement('textarea');
    area.value = text;
    area.setAttribute('readonly', '');
    area.style.cssText = 'position:fixed;opacity:0;pointer-events:none';
    document.body.append(area);
    area.select();
    let ok = false;
    try {
      ok = document.execCommand('copy');
    } catch {
      ok = false;
    }
    area.remove();
    return ok;
  }
}

export function shardOf(id, shards) {
  let h = 0;
  for (let i = 0; i < id.length; i++) h = (h * 31 + id.charCodeAt(i)) >>> 0;
  return h % shards;
}

const DAY = 86_400_000;
// One reading of the clock per render keeps every "x ago" on a page consistent.
let clock = Date.now();
export const now = () => clock;
export const syncClock = () => {
  clock = Date.now();
};

// One set of formatters per interface language, built on first use.
const formatters = {};
function fmt() {
  const key = lang();
  if (!formatters[key]) {
    const loc = locale();
    const numLoc = key === 'de' ? 'de-DE' : 'en-US';
    formatters[key] = {
      date: new Intl.DateTimeFormat(loc, { day: 'numeric', month: 'short', year: 'numeric', timeZone: 'UTC' }),
      dateShort: new Intl.DateTimeFormat(loc, { day: 'numeric', month: 'short', timeZone: 'UTC' }),
      dateTime: new Intl.DateTimeFormat(loc, { day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', timeZone: 'UTC' }),
      monthShort: new Intl.DateTimeFormat(loc, { month: 'short', year: '2-digit', timeZone: 'UTC' }),
      monthLong: new Intl.DateTimeFormat(loc, { month: 'long', year: 'numeric', timeZone: 'UTC' }),
      num: new Intl.NumberFormat(numLoc),
      compact: new Intl.NumberFormat(numLoc, { notation: 'compact', maximumFractionDigits: 1 }),
    };
  }
  return formatters[key];
}

const parse = (v) => (v ? Date.parse(v.length === 10 ? `${v}T00:00:00Z` : v) : NaN);
export const fmtDate = (v) => (Number.isNaN(parse(v)) ? '–' : fmt().date.format(parse(v)));
export const fmtDateShort = (v) => (Number.isNaN(parse(v)) ? '–' : fmt().dateShort.format(parse(v)));
export const fmtDateTime = (v) => (Number.isNaN(parse(v)) ? '–' : `${fmt().dateTime.format(parse(v))} UTC`);
/** "2026-12" as "Dec 26" or, with long = true, "December 2026". */
export const fmtMonth = (m, long = false) => fmt()[long ? 'monthLong' : 'monthShort'].format(Date.parse(`${m}-01T00:00:00Z`));
export const fmtNum = (n) => (n === null || n === undefined ? '–' : fmt().num.format(n));
export const fmtCompact = (n) => (n === null || n === undefined ? '–' : n < 10000 ? fmt().num.format(n) : fmt().compact.format(n));
export const daysSince = (v) => (clock - parse(v)) / DAY;

export function ago(v) {
  const ts = parse(v);
  if (Number.isNaN(ts)) return '–';
  const s = Math.max(0, (clock - ts) / 1000);
  if (s < 90) return t('just now');
  if (s < 3600) return t('{n} min ago', { n: Math.round(s / 60) });
  if (s < 36 * 3600) return t('{n} h ago', { n: Math.round(s / 3600) });
  const d = Math.round(s / 86400);
  if (d < 45) return t('{n} days ago', { n: d });
  if (d < 365) return t('{n} months ago', { n: Math.round(d / 30) });
  return t('{n} years ago', { n: fmt().num.format(Number((d / 365).toFixed(1))) });
}

/** Clock time of a timestamp in UTC, "14:05". */
export const fmtTime = (v) => (Number.isNaN(parse(v)) ? '' : new Date(parse(v)).toISOString().slice(11, 16));

/** Calendar-day distance for all-day dates such as KEV deadlines. */
export function dueLabel(day) {
  const ts = parse(day);
  if (Number.isNaN(ts)) return '';
  const today = Date.parse(`${new Date(clock).toISOString().slice(0, 10)}T00:00:00Z`);
  const d = Math.round((ts - today) / DAY);
  if (d === 0) return t('due today');
  if (d === 1) return t('due tomorrow');
  if (d > 1) return t('due in {n} days', { n: d });
  if (d === -1) return t('due yesterday');
  return t('was due {n} days ago', { n: -d });
}

export const sevOf = (score) =>
  score === null || score === undefined ? 'unknown' : score >= 9 ? 'critical' : score >= 7 ? 'high' : score >= 4 ? 'medium' : score > 0 ? 'low' : 'none';
// Label maps translate on access, so they can be used like plain objects.
const translated = (labels) => new Proxy(labels, { get: (o, k) => (typeof k === 'string' && k in o ? t(o[k]) : undefined) });
export const SEV_LABEL = translated({ critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', none: 'None', unknown: 'Not scored' });
export const sevChip = (score) => {
  const s = sevOf(score);
  return `<span class="chip sev ${s}">${score === null || score === undefined ? t('CVSS n/a') : `${SEV_LABEL[s]} ${Number(score).toFixed(1)}`}</span>`;
};
export const heatClass = (h) => (h >= 60 ? 'h3' : h >= 40 ? 'h2' : h >= 25 ? 'h1' : '');
export const heatBox = (h) => `<div class="heat ${heatClass(h)}" style="--h:${Math.max(0, Math.min(100, h))}%" title="${esc(t('Heat score {n} of 100', { n: h }))}"><span>${h}<small>heat</small></span></div>`;

export const TYPE_LABEL = translated({
  'supply-chain': 'Supply chain',
  ransomware: 'Ransomware',
  breach: 'Breach',
  exploitation: 'Active exploitation',
  espionage: 'Espionage',
  malware: 'Malware',
  fraud: 'Fraud & phishing',
  disruption: 'Disruption',
  vulnerability: 'Vulnerability',
  'law-enforcement': 'Law enforcement',
  policy: 'Policy & legal',
  other: 'Other',
});
export const INCIDENT_TYPES = ['breach', 'ransomware', 'supply-chain', 'exploitation', 'espionage', 'malware', 'fraud', 'disruption'];
export const typeChip = (type) => `<span class="chip type t-${esc(type)}">${esc(TYPE_LABEL[type] || type)}</span>`;

let sourceNames = new Map();
export const setSources = (sources) => {
  sourceNames = new Map(sources.map((s) => [s.id, s.name]));
};
export const srcName = (id) => sourceNames.get(id) || id;

export const pct = (x, digits = 1) => (x === null || x === undefined ? '–' : `${(x * 100).toFixed(x * 100 < 10 ? digits : 0)}%`);
/** "1 report" / "3 reports"; both forms are dictionary keys of the shape "{n} report". */
export const plural = (n, one, many = `${one}s`) => t(`{n} ${n === 1 ? one : many}`, { n: fmtNum(n) });

const regionNames = {};
function regions() {
  const key = lang();
  if (!(key in regionNames)) {
    try {
      regionNames[key] = new Intl.DisplayNames([key], { type: 'region' });
    } catch {
      regionNames[key] = null;
    }
  }
  return regionNames[key];
}
export const countryName = (code) => {
  if (!code) return t('Unknown');
  try {
    return regions()?.of(code) || code;
  } catch {
    return code;
  }
};

/** Persist small view preferences; storage can be unavailable in embedded frames. */
export const prefs = {
  get(key, fallback) {
    try {
      const v = sessionStorage.getItem(`pwnorama:${key}`);
      return v === null ? fallback : JSON.parse(v);
    } catch {
      return fallback;
    }
  },
  set(key, value) {
    try {
      sessionStorage.setItem(`pwnorama:${key}`, JSON.stringify(value));
    } catch {
      /* preference is simply not remembered */
    }
  },
};

export function debounce(fn, ms = 160) {
  let t;
  return (...a) => {
    clearTimeout(t);
    t = setTimeout(() => fn(...a), ms);
  };
}

/** Case-insensitive match of every whitespace-separated term. */
export function matcher(query) {
  const terms = String(query || '').toLowerCase().split(/\s+/).filter(Boolean);
  if (!terms.length) return () => true;
  return (haystack) => {
    const h = haystack.toLowerCase();
    return terms.every((t) => h.includes(t));
  };
}

export const EXPLOIT_BITS = [
  [1, 'Metasploit module'],
  [2, 'Nuclei template'],
  [4, 'Exploit-DB entry'],
  [8, 'Public PoC'],
];
