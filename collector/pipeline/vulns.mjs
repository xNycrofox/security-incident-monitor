import { cweName } from '../lib/cwe.mjs';
import { parseVector, severityFromScore } from '../lib/cvss.mjs';
import { truncate, isCveId } from '../lib/text.mjs';

const MENTION_KINDS = new Set(['news', 'research', 'community']);
const day = 86_400_000;

function isNetworkUnauth(cvss) {
  const m = parseVector(cvss?.vector)?.metrics;
  return Boolean(m && m.AV === 'N' && m.PR === 'N');
}

/**
 * Decide which CVEs the dashboard tracks and in which order their full
 * records should be fetched.
 */
export function selectCandidates({ kev, nvd, euvd, osv, articles, now, cfg }) {
  const tracked = new Set();
  const priority = new Map();
  const bump = (id, p) => {
    if (!isCveId(id)) return;
    tracked.add(id);
    if ((priority.get(id) || 0) < p) priority.set(id, p);
  };

  for (const k of kev) {
    const age = (now - Date.parse(k.added)) / day;
    bump(k.id, age <= 60 ? 100 : age <= 400 ? 60 : 20);
  }

  const mentionCount = new Map();
  for (const a of articles) {
    if (!MENTION_KINDS.has(a.kind) || a.cves.length > 10) continue;
    for (const cve of a.cves) mentionCount.set(cve, (mentionCount.get(cve) || 0) + 1);
  }
  for (const [cve, n] of mentionCount) bump(cve, 70 + Math.min(n, 20));

  for (const e of euvd) {
    if (!e.cve) continue;
    if (e.lists.includes('exploited')) bump(e.cve, 65);
    else if (e.lists.includes('critical')) bump(e.cve, 35);
  }

  for (const n of nvd) {
    const age = (now - Date.parse(n.published)) / day;
    if (n.cvss?.sev === 'critical' && age <= cfg.criticalDays) bump(n.id, 40 - Math.min(age, 30) / 3);
    else if (n.cvss?.sev === 'high' && age <= cfg.highDays && isNetworkUnauth(n.cvss)) bump(n.id, 10);
  }

  for (const o of osv) {
    if (o.kind === 'advisory' && o.cve && (o.sev === 'critical' || o.sev === 'high')) bump(o.cve, o.sev === 'critical' ? 30 : 8);
  }

  // NVD already supplies enough for plain high-severity entries; fetch full records for the rest.
  const enrich = [...priority]
    .filter(([, p]) => p >= 20)
    .sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? 1 : -1))
    .map(([id]) => id);
  return { tracked, enrich };
}

const VERSION_RANK = { '3.1': 4, '4.0': 3, '3.0': 2, '2.0': 1 };
const sourceRank = (src) => (src === 'NVD' ? 3 : src === 'CNA' ? 2 : /CISA/i.test(src) ? 1 : 0);
const sourceLabel = (src) => (/nvd@nist\.gov/i.test(src) ? 'NVD' : /@|^[0-9a-f]{8}-[0-9a-f]{4}-/i.test(src) ? 'CNA' : src || 'CNA');

function bestCvss(list) {
  const valid = list.filter((c) => c && typeof c.score === 'number');
  if (!valid.length) return null;
  return valid
    .slice()
    .sort(
      (a, b) =>
        (VERSION_RANK[b.version] || 0) - (VERSION_RANK[a.version] || 0) ||
        sourceRank(b.src) - sourceRank(a.src) ||
        b.score - a.score,
    )[0];
}

function decay(ageDays, halfLife, floor = 0) {
  return Math.max(floor, 0.5 ** (Math.max(0, ageDays) / halfLife));
}

/**
 * Heat is a 0-100 triage score: how much attention a vulnerability deserves
 * right now. It rewards confirmed exploitation, exploit availability,
 * predicted exploitation (EPSS), current reporting and severity, and fades
 * as the events it is based on age.
 */
export function heatScore(v, now) {
  const parts = {};
  const pubAge = v.published ? (now - Date.parse(v.published)) / day : 9999;
  if (v.kev) {
    const age = (now - Date.parse(v.kev.added)) / day;
    parts.exploited = 32 * decay(age, 30, 0.12) + (v.kev.ransomware ? 5 : 0);
  } else if (v.exploited) {
    parts.exploited = 22 * decay(pubAge, 30, 0.12);
  }
  if (v.epss) parts.epss = 16 * v.epss.score;
  const ex = v.exploits;
  if (ex) {
    parts.exploits = Math.min(12, (ex.msf?.length ? 6 : 0) + (ex.nuclei ? 4 : 0) + (ex.edb?.length ? 3 : 0) + Math.min(5, Math.log2(1 + (ex.pocCount || 0)) * 1.5));
  }
  if (v.m7 || v.m30) parts.coverage = Math.min(22, 6 * Math.log2(1 + (v.m7 || 0)) + 2 * Math.log2(1 + (v.m30 || 0)));
  if (v.cvss) parts.severity = v.cvss.score;
  parts.recency = pubAge <= 7 ? 8 : pubAge <= 30 ? 4 : 0;
  const total = Math.min(100, Object.values(parts).reduce((a, b) => a + b, 0));
  return { total: Math.round(total), parts: Object.fromEntries(Object.entries(parts).map(([k, x]) => [k, Math.round(x * 10) / 10])) };
}

const firstSentence = (s) => {
  const m = /^(.{30,160}?[.!?])\s/.exec(`${s} `);
  return m ? m[1] : truncate(s, 140);
};

export function buildVulns(input) {
  const { tracked, kev, nvd, nvdRecent, euvd, osv, articles, records, epss, exploits, now } = input;
  const kevById = new Map(kev.map((k) => [k.id, k]));
  const nvdById = new Map(nvd.map((n) => [n.id, n]));
  const euvdByCve = new Map();
  for (const e of euvd) if (e.cve && !euvdByCve.has(e.cve)) euvdByCve.set(e.cve, e);
  const osvByCve = new Map();
  for (const o of osv) {
    if (o.kind !== 'advisory' || !o.cve) continue;
    const list = osvByCve.get(o.cve);
    if (list) list.push(o);
    else osvByCve.set(o.cve, [o]);
  }
  const mentions = new Map();
  for (const a of articles) {
    for (const cve of a.cves) {
      if (!tracked.has(cve)) continue;
      const list = mentions.get(cve);
      if (list) list.push(a);
      else mentions.set(cve, [a]);
    }
  }

  const out = [];
  for (const id of tracked) {
    const k = kevById.get(id);
    const n = nvdById.get(id) || nvdRecent.get(id);
    const rec = records.get(id);
    const eu = euvdByCve.get(id);
    const adv = osvByCve.get(id) || [];
    // An id seen only in a headline with no record anywhere yet is kept as a placeholder.
    const desc = rec?.desc || n?.desc || k?.desc || eu?.desc || adv[0]?.details || '';

    let products = rec?.products?.length ? rec.products : n?.products?.length ? n.products : eu?.products || [];
    if (!products.length && k) products = [{ vendor: k.vendor, product: k.product, versions: '' }];
    const packages = [];
    for (const a of adv) for (const p of a.packages) packages.push(p);
    if (!products.length && packages.length) {
      products = packages.slice(0, 4).map((p) => ({ vendor: p.ecosystem, product: p.name, versions: p.fixed ? `before ${p.fixed}` : '' }));
    }
    const vendor = k?.vendor || products[0]?.vendor || eu?.vendor || '';
    const product = k?.product || products[0]?.product || '';

    const cwes = new Map();
    for (const c of rec?.cwes || []) cwes.set(c.id, cweName(c.id, c.name));
    for (const c of [...(n?.cwes || []), ...(k?.cwes || []), ...adv.flatMap((a) => a.cwes || [])]) {
      if (/^CWE-\d+$/.test(c) && !cwes.has(c)) cwes.set(c, cweName(c));
    }

    const cvssAll = [];
    const seenCvss = new Set();
    for (const c of [n?.cvss, ...(rec?.cvss || []), eu?.cvss, ...adv.map((a) => a.cvss)]) {
      if (!c || typeof c.score !== 'number') continue;
      const key = `${c.version}|${c.vector}|${c.score}`;
      if (seenCvss.has(key)) continue;
      seenCvss.add(key);
      cvssAll.push({ ...c, src: sourceLabel(c.src) });
    }
    let cvss = bestCvss(cvssAll);
    if (cvss) cvss = { score: cvss.score, sev: severityFromScore(cvss.score), vector: cvss.vector, version: cvss.version };

    const cweLabel = [...cwes.values()].find(Boolean);
    let title = k?.name || rec?.title || adv[0]?.summary || '';
    if (!title) {
      // "Oracle Corporation" + "Oracle Database Server" reads better without the vendor.
      const vendorWord = vendor.toLowerCase().split(/\s+/)[0];
      const subject = [vendor && !product.toLowerCase().startsWith(vendorWord) ? vendor : '', product].filter(Boolean).join(' ');
      title = subject && cweLabel ? `${subject}: ${cweLabel}` : subject ? `${subject} vulnerability` : desc ? firstSentence(desc) : id;
    }

    const ms = (mentions.get(id) || []).slice().sort((a, b) => (a.date < b.date ? 1 : -1));
    const press = ms.filter((a) => MENTION_KINDS.has(a.kind));
    const official = ms.filter((a) => !MENTION_KINDS.has(a.kind));
    const m7 = press.filter((a) => now - Date.parse(a.date) <= 7 * day).length;
    const m30 = press.length;

    const edb = exploits.edb.get(id) || [];
    const msf = exploits.msf.get(id) || [];
    const nuc = exploits.nuclei.get(id) || null;
    const poc = exploits.poc.get(id) || [];
    const hasExploit = edb.length || msf.length || nuc || poc.length;

    const euExploited = Boolean(eu?.lists.includes('exploited'));
    const ssvcActive = rec?.ssvc?.exploitation === 'active';
    const e = epss.get(id) || (eu?.epss !== null && eu?.epss !== undefined ? { score: eu.epss > 1 ? eu.epss / 100 : eu.epss, pct: null } : null);

    const published = rec?.published || n?.published || eu?.published || (k ? `${k.added}T00:00:00.000Z` : null);
    const refs = (rec?.refs?.length ? rec.refs : (n?.refs || []).map((r) => ({ url: r.url, tags: r.tags, name: '' }))).slice(0, 25);
    for (const u of eu?.refs || []) if (refs.length < 25 && !refs.some((r) => r.url === u)) refs.push({ url: u, tags: [], name: '' });

    const v = {
      id,
      title: truncate(title, 170),
      desc,
      vendor,
      product,
      published,
      updated: rec?.updated || n?.modified || null,
      cvss,
      epss: e ? { score: Math.round(e.score * 10000) / 10000, pct: e.pct === null || e.pct === undefined ? null : Math.round(e.pct * 10000) / 10000 } : null,
      kev: k ? { added: k.added, due: k.due, action: k.action, ransomware: k.ransomware, notes: k.notes.filter((x) => /^https?:\/\//.test(x)).slice(0, 6) } : null,
      exploited: Boolean(k || ssvcActive || euExploited),
      exploitedBy: [k && 'CISA KEV', ssvcActive && 'CISA SSVC', euExploited && 'ENISA EUVD'].filter(Boolean),
      ssvc: rec?.ssvc || null,
      cwes: [...cwes].map(([cid, name]) => ({ id: cid, name })).slice(0, 6),
      products: products.slice(0, 12),
      productCount: rec?.productCount || products.length,
      packages: packages.slice(0, 8),
      cvssAll: cvssAll.slice(0, 5),
      exploits: hasExploit
        ? {
            edb: edb.slice(0, 5),
            msf: msf.slice(0, 5),
            nuclei: nuc,
            poc: poc.slice(0, 6),
            pocCount: poc.length,
          }
        : null,
      solution: rec?.solution || '',
      workaround: rec?.workaround || '',
      assigner: rec?.assigner || '',
      euvd: eu?.euvdId || null,
      ghsa: adv.map((a) => a.id).slice(0, 4),
      refs,
      m7,
      m30,
      mentions: press.slice(0, 25).map((a) => ({ src: a.src, title: a.title, url: a.url, date: a.date })),
      advisories: official.slice(0, 15).map((a) => ({ src: a.src, title: a.title, url: a.url, date: a.date })),
      // Filled in once incidents have been clustered.
      incidents: [],
      status: n?.status || '',
    };
    const heat = heatScore(v, now);
    v.heat = heat.total;
    v.heatParts = heat.parts;
    out.push(v);
  }
  out.sort((a, b) => b.heat - a.heat || (a.published < b.published ? 1 : -1));
  return out;
}

/** Slim row used by list views; everything else is loaded on demand. */
export function toRow(v) {
  return {
    id: v.id,
    t: v.title,
    v: v.vendor,
    p: v.product,
    d: v.published ? v.published.slice(0, 10) : null,
    s: v.cvss ? v.cvss.score : null,
    e: v.epss ? v.epss.score : null,
    k: v.kev ? v.kev.added : null,
    kd: v.kev ? v.kev.due : null,
    r: v.kev?.ransomware ? 1 : 0,
    x: v.exploited ? 1 : 0,
    // Exploit availability bitmask: 1 Metasploit, 2 Nuclei, 4 Exploit-DB, 8 GitHub PoC.
    xp: v.exploits ? (v.exploits.msf.length ? 1 : 0) | (v.exploits.nuclei ? 2 : 0) | (v.exploits.edb.length ? 4 : 0) | (v.exploits.pocCount ? 8 : 0) : 0,
    m: v.m30,
    m7: v.m7,
    h: v.heat,
    c: v.cwes[0]?.id || null,
    n: v.cvss ? (isNetworkUnauth(v.cvss) ? 1 : 0) : 0,
  };
}
