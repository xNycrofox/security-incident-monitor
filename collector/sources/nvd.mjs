import { spawn } from 'node:child_process';
import { getJson, getBuffer, unxz, sleep } from '../lib/http.mjs';
import { severityFromScore, compactVector } from '../lib/cvss.mjs';
import { truncate } from '../lib/text.mjs';

export const meta = {
  id: 'nvd',
  name: 'NIST National Vulnerability Database',
  kind: 'catalogue',
  official: true,
  home: 'https://nvd.nist.gov/',
  description: 'Stream of newly published and modified CVE records with CVSS scores, weakness types and affected products.',
};

const API = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
// Community-maintained mirror of the NVD feeds, rebuilt from the API every two hours.
const MIRROR = 'https://github.com/fkie-cad/nvd-json-data-feeds/releases/latest/download';

const METRIC_ORDER = ['cvssMetricV31', 'cvssMetricV40', 'cvssMetricV30', 'cvssMetricV2'];

function pickCvss(metrics) {
  if (!metrics) return null;
  for (const key of METRIC_ORDER) {
    const list = metrics[key];
    if (!Array.isArray(list) || !list.length) continue;
    const m = list.find((x) => x.type === 'Primary') || list[0];
    const d = m.cvssData || {};
    if (typeof d.baseScore !== 'number') continue;
    return {
      score: d.baseScore,
      sev: severityFromScore(d.baseScore),
      vector: compactVector(d.vectorString || ''),
      version: d.version || key.replace('cvssMetricV', '').replace(/(\d)(\d)/, '$1.$2'),
      src: m.source || '',
    };
  }
  return null;
}

function versionRange(v) {
  if (!v || v.status === 'unaffected') return null;
  const from = v.version && v.version !== '0' && v.version !== '*' && v.version !== 'n/a' ? v.version : '';
  if (v.lessThan) return `${from ? `${from} – ` : ''}before ${v.lessThan}`;
  if (v.lessThanOrEqual) return `${from ? `${from} – ` : 'up to '}${v.lessThanOrEqual}`;
  return from || null;
}

function productsFrom(cve) {
  const out = [];
  const seen = new Set();
  const push = (vendor, product, versions) => {
    vendor = (vendor || '').trim();
    product = (product || '').trim();
    if (!product || /^n\/a$/i.test(product)) return;
    if (/^n\/a$/i.test(vendor)) vendor = '';
    const key = `${vendor}|${product}`.toLowerCase();
    if (seen.has(key)) return;
    seen.add(key);
    out.push({ vendor, product, versions: versions || '' });
  };
  // CNA-supplied product data as republished by the mirror.
  for (const a of cve.affected || []) {
    for (const d of a.affectedData || []) {
      const ranges = (d.versions || []).map(versionRange).filter(Boolean).slice(0, 4).join('; ');
      push(d.vendor, d.product, ranges);
    }
  }
  // NVD's own CPE applicability statements.
  for (const cfg of cve.configurations || []) {
    for (const node of cfg.nodes || []) {
      for (const m of node.cpeMatch || []) {
        if (!m.vulnerable || !m.criteria) continue;
        const p = m.criteria.split(':');
        if (p.length < 6) continue;
        const pretty = (s) => s.replace(/\\/g, '').replace(/_/g, ' ');
        let ver = '';
        if (m.versionEndExcluding) ver = `before ${m.versionEndExcluding}`;
        else if (m.versionEndIncluding) ver = `up to ${m.versionEndIncluding}`;
        else if (p[5] && p[5] !== '*' && p[5] !== '-') ver = p[5];
        push(pretty(p[3]), pretty(p[4]), ver);
      }
    }
  }
  return out.slice(0, 8);
}

/** Reduce an NVD CVE object (API 2.0 schema) to the fields the dashboard uses. */
export function normalize(cve) {
  if (!cve?.id || cve.vulnStatus === 'Rejected') return null;
  const desc = (cve.descriptions || []).find((d) => d.lang === 'en')?.value || '';
  if (/^\*\* ?REJECT|^Rejected reason:/i.test(desc)) return null;
  const cwes = new Set();
  for (const w of cve.weaknesses || []) {
    for (const d of w.description || []) {
      if (/^CWE-\d+$/.test(d.value)) cwes.add(d.value);
    }
  }
  const iso = (s) => (s ? (s.endsWith('Z') ? s : `${s}Z`) : null);
  return {
    id: cve.id,
    published: iso(cve.published),
    modified: iso(cve.lastModified),
    status: cve.vulnStatus || '',
    desc: truncate(desc.replace(/\s+/g, ' ').trim(), 1200),
    cvss: pickCvss(cve.metrics),
    cwes: [...cwes],
    products: productsFrom(cve),
    refs: (cve.references || []).slice(0, 12).map((r) => ({ url: r.url, tags: r.tags || [] })),
    kevInNvd: Boolean(cve.cisaExploitAdd),
  };
}

async function fromApi(params, log) {
  const out = [];
  let startIndex = 0;
  const pageSize = 2000;
  const headers = process.env.NVD_API_KEY ? { apiKey: process.env.NVD_API_KEY } : {};
  for (let page = 0; page < 40; page++) {
    const qs = new URLSearchParams({ ...params, resultsPerPage: String(pageSize), startIndex: String(startIndex) });
    const doc = await getJson(`${API}?${qs}`, { timeout: 90_000, retries: 3, headers });
    for (const v of doc.vulnerabilities || []) {
      const n = normalize(v.cve);
      if (n) out.push(n);
    }
    startIndex += pageSize;
    if (startIndex >= (doc.totalResults || 0)) break;
    // Unauthenticated clients are limited to 5 requests per rolling 30 seconds.
    await sleep(process.env.NVD_API_KEY ? 800 : 6500);
  }
  log(`NVD API returned ${out.length} records`);
  return out;
}

async function fromMirror(feeds, log) {
  const out = new Map();
  for (const feed of feeds) {
    const buf = await getBuffer(`${MIRROR}/CVE-${feed}.json.xz`, { timeout: 120_000, maxBytes: 200 * 1024 * 1024 });
    const doc = JSON.parse((await unxz(buf)).toString('utf8'));
    for (const cve of doc.cve_items || []) {
      const n = normalize(cve);
      if (n) out.set(n.id, n);
    }
    log(`NVD mirror feed "${feed}": ${doc.cve_items?.length ?? 0} records`);
  }
  return [...out.values()];
}

/**
 * Walk a decompressed feed stream and hand every element of its top-level
 * `cve_items` array to `onItem` without holding the whole document in memory.
 */
function streamFeedItems(readable, onItem) {
  return new Promise((resolve, reject) => {
    let depth = 0;
    let inString = false;
    let escaped = false;
    let parts = null;
    readable.on('data', (chunk) => {
      let start = parts ? 0 : -1;
      for (let i = 0; i < chunk.length; i++) {
        const c = chunk[i];
        if (inString) {
          if (escaped) escaped = false;
          else if (c === 0x5c) escaped = true;
          else if (c === 0x22) inString = false;
          continue;
        }
        if (c === 0x22) inString = true;
        else if (c === 0x7b || c === 0x5b) {
          if (c === 0x7b && depth === 2) {
            parts = [];
            start = i;
          }
          depth++;
        } else if (c === 0x7d || c === 0x5d) {
          depth--;
          if (c === 0x7d && depth === 2 && parts) {
            parts.push(chunk.subarray(start, i + 1));
            try {
              onItem(JSON.parse(Buffer.concat(parts).toString('utf8')));
            } catch (err) {
              reject(err);
              return;
            }
            parts = null;
            start = -1;
          }
        }
      }
      if (parts) parts.push(chunk.subarray(start === -1 ? 0 : start));
    });
    readable.on('end', resolve);
    readable.on('error', reject);
  });
}

/** One-off backfill from the mirror's per-year archives when no state exists yet. */
async function fromMirrorYears(sinceMs, nowMs, log) {
  const out = new Map();
  const years = new Set([new Date(sinceMs).getUTCFullYear(), new Date(nowMs).getUTCFullYear()]);
  const sinceIso = new Date(sinceMs).toISOString().slice(0, 19);
  for (const year of years) {
    const buf = await getBuffer(`${MIRROR}/CVE-${year}.json.xz`, { timeout: 300_000, maxBytes: 400 * 1024 * 1024 });
    const child = spawn('xz', ['-dc'], { stdio: ['pipe', 'pipe', 'ignore'] });
    child.on('error', () => {});
    child.stdin.on('error', () => {});
    child.stdin.end(buf);
    let scanned = 0;
    await streamFeedItems(child.stdout, (cve) => {
      scanned++;
      if (!cve.published || cve.published < sinceIso) return;
      const n = normalize(cve);
      if (n) out.set(n.id, n);
    });
    log(`NVD mirror archive ${year}: scanned ${scanned} records, kept ${out.size}`);
  }
  return [...out.values()];
}

/**
 * Returns CVEs published or modified recently. With an empty state the
 * published window is `bootstrapDays`; afterwards only the last two days of
 * modifications are requested and merged into the stored window.
 */
export async function collect({ state, now, log, cfg }) {
  let bootstrapFromOverride = null;
  const win = state.load('nvd-window', { updatedAt: null, coveredFrom: null, items: {}, seen: {} });
  const fresh = !win.updatedAt || now - Date.parse(win.updatedAt) > 6 * 86_400_000;
  const isoParam = (ms) => new Date(ms).toISOString().replace('Z', '+00:00');
  const bootstrapFrom = now - cfg.nvdBootstrapDays * 86_400_000;
  let records;
  let via;
  try {
    if (cfg.nvdMirrorOnly) throw new Error('mirror forced');
    const params = fresh
      ? { pubStartDate: isoParam(bootstrapFrom), pubEndDate: isoParam(now) }
      : { lastModStartDate: isoParam(now - 2 * 86_400_000), lastModEndDate: isoParam(now) };
    records = await fromApi(params, log);
    via = 'services.nvd.nist.gov';
  } catch (err) {
    log(`NVD API unavailable (${err.message}); using the GitHub mirror`);
    via = 'github.com/fkie-cad/nvd-json-data-feeds';
    records = await fromMirror(['recent', 'modified'], log);
    if (fresh) {
      try {
        const known = new Set(records.map((r) => r.id));
        for (const r of await fromMirrorYears(bootstrapFrom, now, log)) if (!known.has(r.id)) records.push(r);
      } catch (err2) {
        // The rolling feeds alone still give the last eight days.
        log(`NVD mirror backfill failed (${err2.message})`);
        bootstrapFromOverride = now - 7 * 86_400_000;
      }
    }
  }
  // First day for which every published CVE is known; statistics start here.
  if (fresh) win.coveredFrom = new Date((bootstrapFromOverride ?? bootstrapFrom) + 86_400_000).toISOString().slice(0, 10);

  const cutoff = now - cfg.nvdKeepDays * 86_400_000;
  for (const r of records) {
    if (!r.published || Date.parse(r.published) < cutoff) continue;
    const sev = r.cvss?.sev || 'unknown';
    // Every CVE counts towards the daily statistics; only high and critical
    // ones are kept in full for the dashboard.
    win.seen[r.id] = [r.published.slice(0, 10), sev];
    if (sev === 'critical' || sev === 'high') win.items[r.id] = r;
    else delete win.items[r.id];
  }
  const cutoffDay = new Date(cutoff).toISOString().slice(0, 10);
  for (const [id, [day]] of Object.entries(win.seen)) {
    if (day < cutoffDay) {
      delete win.seen[id];
      delete win.items[id];
    }
  }
  win.updatedAt = new Date(now).toISOString();
  state.save('nvd-window', win);

  return {
    items: Object.values(win.items),
    seen: win.seen,
    coveredFrom: win.coveredFrom,
    // Records from this run, including medium/low ones, for cheap enrichment of mentioned CVEs.
    recent: new Map(records.map((r) => [r.id, r])),
    count: Object.keys(win.seen).length,
    info: { via, fetched: records.length },
  };
}
