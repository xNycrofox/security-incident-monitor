import { request, mapPool } from '../lib/http.mjs';
import { truncate, extractCves } from '../lib/text.mjs';
import { scoreV3, severityFromScore } from '../lib/cvss.mjs';

export const meta = {
  id: 'osv',
  name: 'OSV.dev (GitHub Advisories + OpenSSF Malicious Packages)',
  kind: 'catalogue',
  official: true,
  home: 'https://osv.dev/',
  description: 'Open source vulnerability database. Supplies reviewed GitHub Security Advisories and the OpenSSF malicious-package reports for the major package registries.',
};

const BUCKET = 'https://osv-vulnerabilities.storage.googleapis.com';

export const ECOSYSTEMS = ['npm', 'PyPI', 'Go', 'Maven', 'crates.io', 'RubyGems', 'NuGet', 'Packagist', 'GitHub Actions', 'VSCode', 'Hex', 'Pub'];

function stripSourceBoilerplate(details) {
  // Malicious-package reports wrap their text in per-source sections.
  return String(details || '')
    .replace(/_-= Per source details\. Do not edit below this line\.=-_/g, ' ')
    .replace(/^## Source: .*$/gm, ' ')
    .replace(/^---$/gm, ' ')
    .replace(/```[\s\S]*?```/g, ' ')
    .replace(/[#*_`>]+/g, ' ')
    .replace(/\[([^\]]+)\]\([^)]+\)/g, '$1')
    .replace(/\s+/g, ' ')
    .trim();
}

function normalize(rec, ecosystem) {
  const isMalware = rec.id.startsWith('MAL-');
  const packages = [];
  const seen = new Set();
  let versionCount = 0;
  for (const a of rec.affected || []) {
    const name = a.package?.name;
    if (!name) continue;
    versionCount += (a.versions || []).length;
    const key = `${a.package.ecosystem}|${name}`;
    if (seen.has(key)) continue;
    seen.add(key);
    let fixed = '';
    for (const range of a.ranges || []) {
      for (const ev of range.events || []) if (ev.fixed) fixed = ev.fixed;
    }
    packages.push({ ecosystem: (a.package.ecosystem || ecosystem).split(':')[0], name, fixed });
  }
  if (!packages.length) return null;

  let cvss = null;
  for (const s of rec.severity || []) {
    if (s.type === 'CVSS_V3' && s.score) {
      const score = scoreV3(s.score);
      if (score !== null) cvss = { score, sev: severityFromScore(score), vector: s.score, version: s.score.slice(5, 8), src: 'GHSA' };
    }
  }
  const ghsaSev = String(rec.database_specific?.severity || '').toLowerCase();
  const sev = cvss?.sev || ({ critical: 'critical', high: 'high', moderate: 'medium', medium: 'medium', low: 'low' }[ghsaSev] ?? 'unknown');
  const origins = [...new Set((rec.database_specific?.['malicious-packages-origins'] || []).map((o) => o.source).filter(Boolean))];

  return {
    id: rec.id,
    kind: isMalware ? 'malware' : 'advisory',
    ecosystem: packages[0].ecosystem,
    packages: packages.slice(0, 6),
    packageCount: packages.length,
    versionCount,
    summary: truncate((rec.summary || '').trim(), 220),
    details: truncate(stripSourceBoilerplate(rec.details), isMalware ? 500 : 360),
    published: rec.published || null,
    modified: rec.modified || null,
    aliases: (rec.aliases || []).slice(0, 6),
    cve: extractCves((rec.aliases || []).join(' '))[0] || null,
    sev,
    cvss,
    cwes: (rec.database_specific?.cwe_ids || []).slice(0, 4),
    origins,
    refs: (rec.references || [])
      .filter((r) => /^https?:\/\//.test(r.url || ''))
      .slice(0, 5)
      .map((r) => ({ url: r.url, type: r.type || '' })),
    withdrawn: Boolean(rec.withdrawn),
  };
}

/**
 * Reads the head of each ecosystem's modification index, then downloads the
 * records that changed since the previous run.
 */
export async function collect({ state, now, log, cfg }) {
  const cache = state.load('osv-records', { modified: {}, items: {} });
  const since = new Date(now - cfg.osvWindowDays * 86_400_000).toISOString();
  const todo = [];
  const errors = [];

  await mapPool(ECOSYSTEMS, 4, async (eco) => {
    try {
      const res = await request(`${BUCKET}/${encodeURIComponent(eco)}/modified_id.csv`, {
        headers: { range: 'bytes=0-399999' },
        timeout: 45_000,
      });
      const linesArr = res.body.split('\n');
      // A ranged response may end mid-line.
      if (res.status === 206) linesArr.pop();
      for (const line of linesArr) {
        const comma = line.indexOf(',');
        if (comma < 0) continue;
        const modified = line.slice(0, comma);
        const id = line.slice(comma + 1).trim();
        if (modified < since) break;
        if (!/^(MAL|GHSA)-/.test(id)) continue;
        if (cache.modified[id] === modified) continue;
        todo.push({ eco, id, modified });
      }
    } catch (err) {
      errors.push(`${eco}: ${err.message}`);
    }
  });
  if (errors.length === ECOSYSTEMS.length) throw new Error(errors[0]);

  // The same advisory can be listed under several ecosystems.
  const unique = [...new Map(todo.map((t) => [t.id, t])).values()].slice(0, cfg.osvFetchLimit);
  let fetched = 0;
  await mapPool(unique, 12, async ({ eco, id, modified }) => {
    try {
      const res = await request(`${BUCKET}/${encodeURIComponent(eco)}/${id}.json`, {
        as: 'json',
        timeout: 25_000,
        retries: 1,
        allowStatus: [404],
      });
      cache.modified[id] = modified;
      if (res.status === 404) return;
      const n = normalize(res.body, eco);
      if (n && !n.withdrawn) cache.items[id] = n;
      else delete cache.items[id];
      fetched++;
    } catch {
      /* retried on the next run */
    }
  });

  const keepSince = new Date(now - cfg.osvKeepDays * 86_400_000).toISOString();
  for (const [id, item] of Object.entries(cache.items)) {
    if (!item.published || item.published < keepSince) delete cache.items[id];
  }
  const pruneSince = new Date(now - (cfg.osvWindowDays + 7) * 86_400_000).toISOString();
  for (const [id, modified] of Object.entries(cache.modified)) {
    if (modified < pruneSince) delete cache.modified[id];
  }
  state.save('osv-records', cache);
  log(`OSV: ${fetched} records fetched, ${Object.keys(cache.items).length} within the display window`);

  return {
    items: Object.values(cache.items),
    count: Object.keys(cache.items).length,
    info: { fetched, ...(errors.length ? { partial: errors } : {}) },
  };
}
