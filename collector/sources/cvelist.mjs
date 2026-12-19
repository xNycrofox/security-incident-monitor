import { request, mapPool } from '../lib/http.mjs';
import { severityFromScore, compactVector } from '../lib/cvss.mjs';
import { truncate } from '../lib/text.mjs';

export const meta = {
  id: 'cve-list',
  name: 'CVE Program record list (cvelistV5)',
  kind: 'catalogue',
  official: true,
  home: 'https://www.cve.org/',
  description: 'Authoritative CVE records including the CISA Vulnrichment (SSVC) assessments. Used to enrich every tracked vulnerability.',
};

const RAW = 'https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves';

export function recordUrl(id) {
  const m = /^CVE-(\d{4})-(\d{4,7})$/.exec(id);
  if (!m) return null;
  const bucket = `${m[2].slice(0, -3)}xxx`;
  return `${RAW}/${m[1]}/${bucket}/${id}.json`;
}

function versionRange(v) {
  if (!v || v.status === 'unaffected') return null;
  const from = v.version && !['0', '*', 'n/a', 'unspecified'].includes(v.version) ? v.version : '';
  if (v.lessThan && v.lessThan !== '*') return `${from ? `${from} – ` : ''}before ${v.lessThan}`;
  if (v.lessThanOrEqual && v.lessThanOrEqual !== '*') return `${from ? `${from} – ` : 'up to '}${v.lessThanOrEqual}`;
  return from || null;
}

function cvssEntries(metrics, src) {
  const out = [];
  for (const m of metrics || []) {
    for (const key of ['cvssV4_0', 'cvssV3_1', 'cvssV3_0', 'cvssV2_0']) {
      const d = m[key];
      if (!d || typeof d.baseScore !== 'number') continue;
      out.push({
        score: d.baseScore,
        sev: severityFromScore(d.baseScore),
        vector: compactVector(d.vectorString || ''),
        version: d.version || key.slice(5).replace('_', '.'),
        src,
      });
    }
  }
  return out;
}

const firstEn = (list) => (list || []).find((d) => (d.lang || '').toLowerCase().startsWith('en'))?.value || list?.[0]?.value || '';

/** Reduce a CVE JSON 5.x record to the fields the dashboard uses. */
export function normalize(rec) {
  const metaD = rec?.cveMetadata;
  if (!metaD?.cveId) return null;
  if (metaD.state && metaD.state !== 'PUBLISHED') return { id: metaD.cveId, rejected: true };
  const cna = rec.containers?.cna || {};
  const adps = rec.containers?.adp || [];

  const products = [];
  const seen = new Set();
  for (const a of cna.affected || []) {
    const product = (a.product || a.packageName || '').trim();
    let vendor = (a.vendor || '').trim();
    if (!product || /^n\/a$/i.test(product)) continue;
    if (/^n\/a$/i.test(vendor)) vendor = '';
    const key = `${vendor}|${product}`.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    const versions = (a.versions || []).map(versionRange).filter(Boolean).slice(0, 5).join('; ');
    products.push({ vendor, product, versions });
  }

  const cwes = new Map();
  const addCwes = (problemTypes) => {
    for (const pt of problemTypes || []) {
      for (const d of pt.descriptions || []) {
        const id = d.cweId || (/CWE-\d+/.exec(d.description || '') || [])[0];
        if (!id) continue;
        const name = (d.description || '').replace(/^CWE-\d+:?\s*/, '').trim();
        if (!cwes.has(id) || (!cwes.get(id) && name)) cwes.set(id, name);
      }
    }
  };
  addCwes(cna.problemTypes);

  let cvss = cvssEntries(cna.metrics, 'CNA');
  let ssvc = null;
  let kevAdded = null;
  for (const adp of adps) {
    const who = adp.providerMetadata?.shortName || 'ADP';
    cvss = cvss.concat(cvssEntries(adp.metrics, who));
    addCwes(adp.problemTypes);
    for (const m of adp.metrics || []) {
      const o = m.other;
      if (o?.type === 'ssvc' && Array.isArray(o.content?.options)) {
        const flat = Object.assign({}, ...o.content.options);
        ssvc = {
          exploitation: flat.Exploitation || null,
          automatable: flat.Automatable || null,
          impact: flat['Technical Impact'] || null,
          at: o.content.timestamp || null,
        };
      }
      if (o?.type === 'kev' && o.content?.dateAdded) kevAdded = o.content.dateAdded;
    }
  }

  const refs = [];
  const refSeen = new Set();
  for (const r of [...(cna.references || []), ...adps.flatMap((a) => a.references || [])]) {
    if (!r?.url || refSeen.has(r.url) || !/^https?:\/\//.test(r.url)) continue;
    refSeen.add(r.url);
    refs.push({ url: r.url, tags: r.tags || [], name: r.name && r.name !== r.url ? truncate(r.name, 90) : '' });
  }

  return {
    id: metaD.cveId,
    title: (cna.title || '').trim(),
    desc: truncate(firstEn(cna.descriptions).replace(/\s+/g, ' ').trim(), 2400),
    published: metaD.datePublished || null,
    updated: metaD.dateUpdated || null,
    assigner: metaD.assignerShortName || '',
    products: products.slice(0, 12),
    productCount: products.length,
    cvss,
    cwes: [...cwes].map(([id, name]) => ({ id, name })),
    ssvc,
    kevAdded,
    solution: truncate(firstEn(cna.solutions).replace(/\s+/g, ' ').trim(), 700),
    workaround: truncate(firstEn(cna.workarounds).replace(/\s+/g, ' ').trim(), 700),
    exploitNote: truncate(firstEn(cna.exploits).replace(/\s+/g, ' ').trim(), 400),
    refs: refs.slice(0, 30),
  };
}

/**
 * Fetch and cache CVE records. Young records are refreshed daily because
 * CNAs and CISA keep amending them; older ones weekly.
 */
export async function collect({ state, now, log, cfg }, ids) {
  const cache = state.load('cve-records', {});
  const want = [];
  for (const id of ids) {
    const c = cache[id];
    if (!c) {
      want.push(id);
      continue;
    }
    const age = now - c.at;
    const recAge = c.rec?.published ? now - Date.parse(c.rec.published) : Infinity;
    const ttl = c.missing ? 12 * 3600_000 : recAge < 45 * 86_400_000 ? 24 * 3600_000 : 7 * 86_400_000;
    if (age > ttl) want.push(id);
  }
  const batch = want.slice(0, cfg.cveFetchLimit);
  let ok = 0;
  let missing = 0;
  let failed = 0;
  await mapPool(batch, 10, async (id) => {
    const url = recordUrl(id);
    if (!url) return;
    try {
      const res = await request(url, { as: 'json', timeout: 25_000, retries: 1, allowStatus: [404] });
      if (res.status === 404) {
        cache[id] = { at: now, missing: true };
        missing++;
        return;
      }
      cache[id] = { at: now, rec: normalize(res.body) };
      ok++;
    } catch {
      failed++;
    }
  });
  // Drop cache entries nobody asked for in a long time.
  const wanted = new Set(ids);
  for (const [id, c] of Object.entries(cache)) {
    if (!wanted.has(id) && now - c.at > 30 * 86_400_000) delete cache[id];
  }
  state.save('cve-records', cache);
  log(`CVE records: ${ok} fetched, ${missing} not yet published, ${failed} failed, ${want.length - batch.length} deferred, ${ids.length - want.length} cached`);
  if (batch.length && failed === batch.length) throw new Error('All CVE record requests failed');

  const out = new Map();
  for (const id of ids) {
    const rec = cache[id]?.rec;
    if (rec && !rec.rejected) out.set(id, rec);
  }
  return { records: out, count: out.size, info: { fetched: ok, deferred: want.length - batch.length } };
}
