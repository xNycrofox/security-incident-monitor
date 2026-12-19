import { getJson } from '../lib/http.mjs';
import { stripHtml, truncate, toIso } from '../lib/text.mjs';

export const hibpMeta = {
  id: 'hibp',
  name: 'Have I Been Pwned – breach catalogue',
  kind: 'incident',
  home: 'https://haveibeenpwned.com/PwnedWebsites',
  description: 'Data breaches whose leaked account data has been verified and loaded into Have I Been Pwned.',
};

export async function hibp({ cfg, now }) {
  const doc = await getJson('https://haveibeenpwned.com/api/v3/breaches', { timeout: 45_000 });
  if (!Array.isArray(doc)) throw new Error('Unexpected response shape');
  const cutoff = new Date(now - cfg.breachKeepDays * 86_400_000).toISOString();
  const items = doc
    .filter((b) => b.Name && b.AddedDate)
    .map((b) => ({
      id: b.Name,
      title: b.Title || b.Name,
      domain: b.Domain || '',
      breachDate: b.BreachDate || null,
      added: toIso(b.AddedDate),
      accounts: Number(b.PwnCount) || 0,
      data: Array.isArray(b.DataClasses) ? b.DataClasses.slice(0, 14) : [],
      summary: truncate(stripHtml(b.Description), 520),
      verified: Boolean(b.IsVerified),
      sensitive: Boolean(b.IsSensitive),
      stealerLog: Boolean(b.IsStealerLog),
      spamList: Boolean(b.IsSpamList),
      malware: Boolean(b.IsMalware),
    }))
    .filter((b) => b.added && b.added >= cutoff)
    .sort((a, b) => (a.added < b.added ? 1 : -1));
  return { items, count: items.length, info: { catalogueSize: doc.length } };
}

export const edgarMeta = {
  id: 'sec-8k',
  name: 'SEC EDGAR – Form 8-K Item 1.05',
  kind: 'incident',
  official: true,
  home: 'https://www.sec.gov/edgar/search/',
  description: 'Material cybersecurity incidents disclosed by US-listed companies under Form 8-K Item 1.05.',
};

/**
 * Full-text search for 8-K filings that report a material cybersecurity
 * incident. The SEC asks automated clients to identify themselves, so set
 * PWNORAMA_USER_AGENT to "Name contact@example.org" when running this at scale.
 */
export async function edgar({ now, cfg }) {
  const day = (ms) => new Date(ms).toISOString().slice(0, 10);
  const qs = new URLSearchParams({
    q: '"Item 1.05"',
    forms: '8-K',
    dateRange: 'custom',
    startdt: day(now - cfg.breachKeepDays * 86_400_000),
    enddt: day(now),
  });
  const doc = await getJson(`https://efts.sec.gov/LATEST/search-index?${qs}`, { timeout: 45_000 });
  const hits = doc?.hits?.hits;
  if (!Array.isArray(hits)) throw new Error('Unexpected response shape');
  const seen = new Set();
  const items = [];
  for (const h of hits) {
    const s = h._source || {};
    // Full-text matches include filings that merely mention the item; keep true 1.05 filings.
    if (Array.isArray(s.items) && s.items.length && !s.items.includes('1.05')) continue;
    const adsh = s.adsh || String(h._id || '').split(':')[0];
    if (!adsh || seen.has(adsh)) continue;
    seen.add(adsh);
    const display = Array.isArray(s.display_names) ? s.display_names[0] : '';
    const company = String(display || '').replace(/\s*\(CIK \d+\)\s*$/, '').trim();
    const cik = String((s.ciks || [])[0] || '').replace(/^0+/, '');
    const file = String(h._id || '').split(':')[1] || '';
    items.push({
      id: adsh,
      company,
      filed: s.file_date || null,
      form: s.form || s.file_type || '8-K',
      url: cik
        ? `https://www.sec.gov/Archives/edgar/data/${cik}/${adsh.replace(/-/g, '')}/${file}`
        : `https://www.sec.gov/cgi-bin/browse-edgar?action=getcompany&filenum=${encodeURIComponent(adsh)}`,
    });
  }
  items.sort((a, b) => (a.filed < b.filed ? 1 : -1));
  return { items, count: items.length, info: {} };
}
