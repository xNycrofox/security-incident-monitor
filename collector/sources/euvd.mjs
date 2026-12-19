import { getJson } from '../lib/http.mjs';
import { toIso, truncate, extractCves } from '../lib/text.mjs';
import { severityFromScore, compactVector } from '../lib/cvss.mjs';

export const meta = {
  id: 'euvd',
  name: 'ENISA EU Vulnerability Database',
  kind: 'catalogue',
  official: true,
  home: 'https://euvd.enisa.europa.eu/',
  description: 'The European Union vulnerability database: latest, critical and exploited vulnerabilities as assessed by ENISA and the EU CSIRT network.',
};

const BASE = 'https://euvdservices.enisa.europa.eu/api';

const lines = (s) =>
  String(s || '')
    .split(/\r?\n/)
    .map((x) => x.trim())
    .filter(Boolean);

function normalize(v, list) {
  const aliases = lines(v.aliases);
  const cve = extractCves(aliases.join(' '), v.id, v.description)[0] || null;
  const score = typeof v.baseScore === 'number' && v.baseScore >= 0 ? v.baseScore : null;
  const vendors = (v.enisaIdVendor || []).map((x) => x?.vendor?.name).filter(Boolean);
  const products = (v.enisaIdProduct || [])
    .map((x) => ({ product: x?.product?.name || '', versions: x?.product_version || '' }))
    .filter((p) => p.product);
  return {
    euvdId: v.id,
    cve,
    aliases,
    desc: truncate(String(v.description || '').replace(/\s+/g, ' ').trim(), 1200),
    published: toIso(v.datePublished),
    updated: toIso(v.dateUpdated),
    cvss:
      score === null
        ? null
        : {
            score,
            sev: severityFromScore(score),
            vector: compactVector(v.baseScoreVector || ''),
            version: String(v.baseScoreVersion || ''),
            src: 'EUVD',
          },
    epss: typeof v.epss === 'number' ? v.epss : null,
    assigner: v.assigner || '',
    vendor: vendors[0] || '',
    products: products.slice(0, 6).map((p) => ({ vendor: vendors[0] || '', ...p })),
    refs: lines(v.references).filter((u) => /^https?:\/\//.test(u)).slice(0, 12),
    exploitedSince: toIso(v.exploitedSince),
    lists: [list],
  };
}

export async function collect({ log }) {
  const byId = new Map();
  const errors = [];
  for (const [list, path] of [
    ['exploited', 'exploitedvulnerabilities'],
    ['critical', 'criticalvulnerabilities'],
    ['latest', 'lastvulnerabilities'],
  ]) {
    try {
      const doc = await getJson(`${BASE}/${path}`, { timeout: 45_000 });
      const rows = Array.isArray(doc) ? doc : doc?.items || doc?.content || [];
      for (const row of rows) {
        if (!row?.id) continue;
        const n = normalize(row, list);
        const prev = byId.get(n.euvdId);
        if (prev) prev.lists.push(list);
        else byId.set(n.euvdId, n);
      }
      log(`EUVD ${list}: ${rows.length} records`);
    } catch (err) {
      errors.push(`${list}: ${err.message}`);
    }
  }
  if (!byId.size) throw new Error(errors.join('; ') || 'EUVD returned no records');
  return { items: [...byId.values()], count: byId.size, info: errors.length ? { partial: errors } : {} };
}
