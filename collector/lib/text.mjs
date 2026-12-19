const NAMED_ENTITIES = {
  amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ', ndash: '–', mdash: '—',
  hellip: '…', lsquo: '‘', rsquo: '’', ldquo: '“', rdquo: '”', laquo: '«', raquo: '»',
  copy: '©', reg: '®', trade: '™', euro: '€', pound: '£', middot: '·', bull: '•',
  auml: 'ä', ouml: 'ö', uuml: 'ü', Auml: 'Ä', Ouml: 'Ö', Uuml: 'Ü', szlig: 'ß',
  eacute: 'é', egrave: 'è', agrave: 'à', ccedil: 'ç', ntilde: 'ñ',
};

export function decodeEntities(s) {
  if (!s) return '';
  return String(s).replace(/&(#x[0-9a-f]+|#\d+|[a-z][a-z0-9]*);/gi, (m, e) => {
    if (e[0] === '#') {
      const code = e[1] === 'x' || e[1] === 'X' ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
      if (!Number.isFinite(code) || code <= 0 || code > 0x10ffff) return ' ';
      try {
        return String.fromCodePoint(code);
      } catch {
        return ' ';
      }
    }
    return Object.hasOwn(NAMED_ENTITIES, e) ? NAMED_ENTITIES[e] : m;
  });
}

/** Reduce an HTML fragment to plain text with collapsed whitespace. */
export function stripHtml(html) {
  if (!html) return '';
  let s = String(html);
  s = s.replace(/<(script|style|noscript|iframe|svg)[\s\S]*?<\/\1>/gi, ' ');
  s = s.replace(/<br\s*\/?>|<\/(p|div|li|h[1-6]|tr|blockquote)>/gi, ' ');
  s = s.replace(/<[^>]*>/g, ' ');
  // Feeds frequently double-encode, so decode twice.
  s = decodeEntities(decodeEntities(s));
  return s.replace(/[\u0000-\u001f\u007f\u200b-\u200f\ufeff]/g, ' ').replace(/\s+/g, ' ').trim();
}

export function truncate(s, max) {
  if (!s || s.length <= max) return s || '';
  const cut = s.slice(0, max);
  const lastSpace = cut.lastIndexOf(' ');
  return (lastSpace > max * 0.6 ? cut.slice(0, lastSpace) : cut).replace(/[\s,;:.–—-]+$/, '') + '…';
}

const CVE_RE = /\bCVE[-‑–](\d{4})[-‑–](\d{4,7})\b/gi;

export function extractCves(...texts) {
  const out = new Set();
  for (const t of texts) {
    if (!t) continue;
    for (const m of String(t).matchAll(CVE_RE)) out.add(`CVE-${m[1]}-${m[2]}`);
  }
  return [...out];
}

export const isCveId = (s) => /^CVE-\d{4}-\d{4,7}$/.test(s || '');

/** Parse the many date notations seen in feeds; returns an ISO string or null. */
export function toIso(value) {
  if (value === null || value === undefined || value === '') return null;
  if (typeof value === 'number') {
    const ms = value < 1e12 ? value * 1000 : value;
    const d = new Date(ms);
    return Number.isNaN(d.getTime()) ? null : d.toISOString();
  }
  let s = String(value).trim();
  // "2026-12-18 10:11:12.123456" (no zone) is treated as UTC.
  if (/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}/.test(s)) s = s.replace(' ', 'T');
  if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d+)?)?$/.test(s)) s += 'Z';
  if (/^\d{4}-\d{2}-\d{2}$/.test(s)) s += 'T00:00:00Z';
  // Trim sub-millisecond precision that Date.parse rejects.
  s = s.replace(/(\.\d{3})\d+/, '$1');
  let t = Date.parse(s);
  if (Number.isNaN(t)) {
    // RFC 822 with unusual zone names.
    t = Date.parse(s.replace(/\b(CEST|CET|MESZ|MEZ)\b/, (z) => (z === 'CEST' || z === 'MESZ' ? '+0200' : '+0100')));
  }
  if (Number.isNaN(t)) return null;
  return new Date(t).toISOString();
}

export function hostOf(url) {
  try {
    return new URL(url).hostname.replace(/^www\./, '');
  } catch {
    return '';
  }
}

/** Stable short hash for ids derived from URLs or titles. */
export function shortHash(s) {
  let h1 = 0xdeadbeef;
  let h2 = 0x41c6ce57;
  for (let i = 0; i < s.length; i++) {
    const ch = s.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 2654435761);
    h2 = Math.imul(h2 ^ ch, 1597334677);
  }
  h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
  h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
  const n = 4294967296 * (2097151 & h2) + (h1 >>> 0);
  return n.toString(36).padStart(10, '0').slice(0, 10);
}

export const daysAgo = (iso, now = Date.now()) => (now - Date.parse(iso)) / 86_400_000;
export const dayOf = (iso) => (iso ? iso.slice(0, 10) : null);

/** Remove syndication boilerplate that feeds append to their teaser text. */
export function tidySummary(s) {
  return String(s || '')
    .replace(/\s*The post .{0,200}? (appeared first on|first appeared on) .{0,80}$/i, '')
    .replace(/\s*(\[(…|\.\.\.|&#8230;)\]|Read more\s*(»|›|→)?|Continue reading\s*(»|›|→)?)\s*$/i, '')
    .trim();
}
