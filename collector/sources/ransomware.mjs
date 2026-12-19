import { getJson } from '../lib/http.mjs';
import { toIso, truncate, hostOf, shortHash } from '../lib/text.mjs';

export const meta = {
  id: 'ransomware-live',
  name: 'Ransomware.live',
  kind: 'incident',
  home: 'https://www.ransomware.live/',
  description: 'Tracks victim claims posted on ransomware and extortion leak sites. Claims are made by criminals and are not verified.',
};

const API = 'https://api.ransomware.live/v2';

function normalize(v) {
  const victim = String(v.victim ?? v.post_title ?? '').trim();
  const group = String(v.group ?? v.group_name ?? '').trim().toLowerCase();
  const discovered = toIso(v.discovered ?? v.published);
  if (!victim || !group || !discovered) return null;
  const page = typeof v.url === 'string' && /^https:\/\/(www\.)?ransomware\.live\//.test(v.url) ? v.url : '';
  const domain = String(v.domain ?? v.website ?? '').trim().toLowerCase();
  return {
    id: shortHash(`${group}|${victim}|${discovered.slice(0, 10)}`),
    victim: truncate(victim, 120),
    group,
    discovered,
    attackDate: toIso(v.attackdate ?? v.attack_date),
    country: String(v.country || '').trim().toUpperCase().slice(0, 2),
    sector: String(v.activity ?? v.sector ?? '').trim().replace(/^Not Found$/i, ''),
    domain: /^[a-z0-9.-]+\.[a-z]{2,}$/.test(domain) ? domain : hostOf(domain),
    summary: truncate(String(v.description || '').replace(/\s+/g, ' ').trim(), 280),
    // Only the tracker's own page is linked; leak-site addresses are never republished.
    url: page,
  };
}

export async function collect({ state, now, log, cfg }) {
  const store = state.load('ransomware', { items: {} });
  const doc = await getJson(`${API}/recentvictims`, { timeout: 60_000 });
  const rows = Array.isArray(doc) ? doc : doc?.victims || doc?.data || [];
  let fresh = 0;
  for (const row of rows) {
    const n = normalize(row);
    if (!n) continue;
    if (!store.items[n.id]) fresh++;
    store.items[n.id] = n;
  }
  const cutoff = new Date(now - cfg.ransomwareKeepDays * 86_400_000).toISOString();
  for (const [id, item] of Object.entries(store.items)) {
    if (item.discovered < cutoff) delete store.items[id];
  }
  state.save('ransomware', store);
  log(`Ransomware.live: ${rows.length} recent claims (${fresh} new)`);
  if (!rows.length) throw new Error('No victims returned');
  return { items: Object.values(store.items), count: Object.keys(store.items).length, info: { fresh } };
}
