// Shared helpers: escaping, formatting, data access.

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
      fetch(`data/${name}.json`).then((r) => {
        if (!r.ok) throw new Error(`Could not load ${name}.json (HTTP ${r.status})`);
        return r.json();
      }),
    );
    cache.get(name).catch(() => cache.delete(name));
  }
  return cache.get(name);
}

export function shardOf(id, shards) {
  let h = 0;
  for (let i = 0; i < id.length; i++) h = (h * 31 + id.charCodeAt(i)) >>> 0;
  return h % shards;
}

const DAY = 86_400_000;
const clock = Date.now();
export const now = () => clock;

const dateFmt = new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'short', year: 'numeric', timeZone: 'UTC' });
const dateShortFmt = new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'short', timeZone: 'UTC' });
const dateTimeFmt = new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', timeZone: 'UTC' });
const numFmt = new Intl.NumberFormat('en-US');
const compactFmt = new Intl.NumberFormat('en-US', { notation: 'compact', maximumFractionDigits: 1 });

const parse = (v) => (v ? Date.parse(v.length === 10 ? `${v}T00:00:00Z` : v) : NaN);
export const fmtDate = (v) => (Number.isNaN(parse(v)) ? '–' : dateFmt.format(parse(v)));
export const fmtDateShort = (v) => (Number.isNaN(parse(v)) ? '–' : dateShortFmt.format(parse(v)));
export const fmtDateTime = (v) => (Number.isNaN(parse(v)) ? '–' : `${dateTimeFmt.format(parse(v))} UTC`);
export const fmtNum = (n) => (n === null || n === undefined ? '–' : numFmt.format(n));
export const fmtCompact = (n) => (n === null || n === undefined ? '–' : n < 10000 ? numFmt.format(n) : compactFmt.format(n));
export const daysSince = (v) => (clock - parse(v)) / DAY;

export function ago(v) {
  const t = parse(v);
  if (Number.isNaN(t)) return '–';
  const s = Math.max(0, (clock - t) / 1000);
  if (s < 90) return 'just now';
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  if (s < 36 * 3600) return `${Math.round(s / 3600)} h ago`;
  const d = Math.round(s / 86400);
  if (d < 45) return `${d} days ago`;
  if (d < 365) return `${Math.round(d / 30)} months ago`;
  return `${(d / 365).toFixed(1)} years ago`;
}

/** Calendar-day distance for all-day dates such as KEV deadlines. */
export function dueLabel(day) {
  const t = parse(day);
  if (Number.isNaN(t)) return '';
  const today = Date.parse(`${new Date(clock).toISOString().slice(0, 10)}T00:00:00Z`);
  const d = Math.round((t - today) / DAY);
  if (d === 0) return 'due today';
  if (d === 1) return 'due tomorrow';
  if (d > 1) return `due in ${d} days`;
  if (d === -1) return 'due yesterday';
  return `was due ${-d} days ago`;
}

export const sevOf = (score) =>
  score === null || score === undefined ? 'unknown' : score >= 9 ? 'critical' : score >= 7 ? 'high' : score >= 4 ? 'medium' : score > 0 ? 'low' : 'none';
export const SEV_LABEL = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', none: 'None', unknown: 'Not scored' };
export const sevChip = (score) => {
  const s = sevOf(score);
  return `<span class="chip sev ${s}">${score === null || score === undefined ? 'CVSS n/a' : `${SEV_LABEL[s]} ${Number(score).toFixed(1)}`}</span>`;
};
export const heatClass = (h) => (h >= 60 ? 'h3' : h >= 40 ? 'h2' : h >= 25 ? 'h1' : '');
export const heatBox = (h) => `<div class="heat ${heatClass(h)}" title="Heat score ${h} of 100"><span>${h}<small>heat</small></span></div>`;

export const TYPE_LABEL = {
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
};
export const INCIDENT_TYPES = ['breach', 'ransomware', 'supply-chain', 'exploitation', 'espionage', 'malware', 'fraud', 'disruption'];
export const typeChip = (t) => `<span class="chip type t-${esc(t)}">${esc(TYPE_LABEL[t] || t)}</span>`;

let sourceNames = new Map();
export const setSources = (sources) => {
  sourceNames = new Map(sources.map((s) => [s.id, s.name]));
};
export const srcName = (id) => sourceNames.get(id) || id;

export const pct = (x, digits = 1) => (x === null || x === undefined ? '–' : `${(x * 100).toFixed(x * 100 < 10 ? digits : 0)}%`);
export const plural = (n, one, many = `${one}s`) => `${fmtNum(n)} ${n === 1 ? one : many}`;

const REGION = (() => {
  try {
    return new Intl.DisplayNames(['en'], { type: 'region' });
  } catch {
    return null;
  }
})();
export const countryName = (code) => {
  if (!code) return 'Unknown';
  try {
    return REGION?.of(code) || code;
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
