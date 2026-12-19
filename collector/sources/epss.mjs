import { getGzipText, getJson } from '../lib/http.mjs';

export const meta = {
  id: 'epss',
  name: 'FIRST EPSS',
  kind: 'score',
  official: true,
  home: 'https://www.first.org/epss/',
  description: 'Exploit Prediction Scoring System: daily probability that a CVE will be exploited in the next 30 days.',
};

const BULK = 'https://epss.empiricalsecurity.com/epss_scores-current.csv.gz';
const API = 'https://api.first.org/data/v1/epss';

/** Returns a Map of CVE id -> { score, pct } for the requested ids. */
export async function collect({ log }, ids) {
  const want = new Set(ids);
  const out = new Map();
  let scoreDate = null;
  try {
    const csv = await getGzipText(BULK, { timeout: 90_000 });
    let pos = 0;
    while (pos < csv.length) {
      let end = csv.indexOf('\n', pos);
      if (end === -1) end = csv.length;
      const line = csv.slice(pos, end);
      pos = end + 1;
      if (line[0] === '#') {
        scoreDate = /score_date:([^,\s]+)/.exec(line)?.[1] || null;
        continue;
      }
      const c1 = line.indexOf(',');
      const id = line.slice(0, c1);
      if (!want.has(id)) continue;
      const c2 = line.indexOf(',', c1 + 1);
      const score = Number(line.slice(c1 + 1, c2));
      const pct = Number(line.slice(c2 + 1));
      if (Number.isFinite(score)) out.set(id, { score, pct: Number.isFinite(pct) ? pct : null });
    }
    if (!out.size && want.size) throw new Error('Bulk EPSS file contained none of the requested CVEs');
    return { scores: out, count: out.size, info: { via: 'bulk csv', scoreDate } };
  } catch (err) {
    log(`EPSS bulk download failed (${err.message}); falling back to the API`);
  }

  const list = [...want];
  for (let i = 0; i < list.length; i += 80) {
    const chunk = list.slice(i, i + 80);
    const doc = await getJson(`${API}?cve=${chunk.join(',')}&limit=100`, { timeout: 30_000 });
    for (const row of doc.data || []) {
      const score = Number(row.epss);
      if (Number.isFinite(score)) out.set(row.cve, { score, pct: Number(row.percentile) });
      scoreDate = row.date || scoreDate;
    }
  }
  return { scores: out, count: out.size, info: { via: 'api.first.org', scoreDate } };
}
