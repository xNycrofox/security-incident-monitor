import { request, getJson, mapPool } from '../lib/http.mjs';
import { validators, validatorsFrom } from '../lib/httpcache.mjs';
import { parseFeed } from '../lib/feed.mjs';
import { truncate, extractCves, shortHash, hostOf, toIso, stripHtml } from '../lib/text.mjs';
import { FEEDS } from '../feeds.config.mjs';

const FEED_ACCEPT = 'application/rss+xml, application/atom+xml, application/xml;q=0.9, text/xml;q=0.8, */*;q=0.5';

function toArticle(feed, item, nowIso) {
  let date = item.date;
  // Missing or future-dated timestamps fall back to the time of first sight.
  if (!date || date > new Date(Date.parse(nowIso) + 36 * 3600_000).toISOString()) date = nowIso;
  return {
    id: shortHash(item.url),
    src: feed.id,
    kind: feed.kind,
    lang: feed.lang || 'en',
    title: truncate(item.title, 240),
    url: item.url,
    date,
    summary: truncate(item.summary, 420),
    cves: extractCves(item.title, item.summary, item.body).slice(0, 40),
    tags: [...new Set(item.categories.map((c) => c.toLowerCase()))].slice(0, 6),
    firstSeen: nowIso,
  };
}

/**
 * Fetch every registered feed; one failing feed never affects the others.
 * Feeds are polled with their validators from the previous run. A feed that
 * answers 304 contributes no items: everything it carried is already in the
 * article store.
 */
export async function collectFeeds({ log, state, force = false, minAgeMs = 0 }, now) {
  const nowIso = new Date(now).toISOString();
  const seen = state ? state.load('feed-validators', {}) : {};
  const results = await mapPool(FEEDS, 10, async (feed) => {
    const started = Date.now();
    const prev = seen[feed.id]?.url === feed.url ? seen[feed.id] : null;
    const unchanged = (checkedAt) => ({ feed, ok: true, unchanged: true, articles: [], count: prev.count, checkedAt, ms: Date.now() - started });
    if (prev && !force && now - Date.parse(prev.checkedAt) < minAgeMs) return unchanged(prev.checkedAt);
    try {
      const res = await request(feed.url, {
        headers: { accept: FEED_ACCEPT, ...(force ? {} : validators(prev)) },
        timeout: 25_000,
        retries: 1,
        maxBytes: 25 * 1024 * 1024,
        allowStatus: prev && !force ? [304] : [],
      });
      if (res.status === 304) {
        prev.checkedAt = nowIso;
        return unchanged(nowIso);
      }
      const parsed = parseFeed(res.body);
      const articles = parsed.items.map((it) => toArticle(feed, it, nowIso));
      seen[feed.id] = { url: feed.url, ...validatorsFrom(res.headers), checkedAt: nowIso, count: articles.length };
      return { feed, ok: true, articles, count: articles.length, checkedAt: nowIso, ms: Date.now() - started };
    } catch (err) {
      return { feed, ok: false, error: err.message, articles: [], count: 0, ms: Date.now() - started };
    }
  });
  if (state) state.save('feed-validators', seen);
  const okCount = results.filter((r) => r.ok).length;
  const same = results.filter((r) => r.unchanged).length;
  log(`Feeds: ${okCount}/${FEEDS.length} reachable, ${same} unchanged, ${results.reduce((n, r) => n + r.articles.length, 0)} items read`);
  return results;
}

export const hnMeta = {
  id: 'hackernews',
  name: 'Hacker News',
  kind: 'community',
  home: 'https://news.ycombinator.com/',
  description: 'Security stories that gained traction on Hacker News, via the Algolia search API.',
};

const HN_QUERIES = ['vulnerability', 'CVE', 'breach', 'ransomware', 'hacked', 'zero-day', 'supply chain attack', 'malware', 'backdoor', 'exploit', 'security incident', 'compromised'];

export async function hackerNews({ now }) {
  const since = Math.floor((now - 4 * 86_400_000) / 1000);
  const byId = new Map();
  let failures = 0;
  await mapPool(HN_QUERIES, 3, async (q) => {
    const qs = new URLSearchParams({
      query: q,
      tags: 'story',
      hitsPerPage: '30',
      numericFilters: `created_at_i>${since},points>40`,
    });
    try {
      const doc = await getJson(`https://hn.algolia.com/api/v1/search_by_date?${qs}`, { timeout: 20_000, retries: 1 });
      for (const hit of doc.hits || []) {
        if (!hit.objectID || !hit.title) continue;
        byId.set(hit.objectID, hit);
      }
    } catch {
      failures++;
    }
  });
  if (failures === HN_QUERIES.length) throw new Error('All Hacker News queries failed');
  const nowIso = new Date(now).toISOString();
  const articles = [...byId.values()].map((hit) => {
    const discussion = `https://news.ycombinator.com/item?id=${hit.objectID}`;
    const url = hit.url && /^https?:\/\//.test(hit.url) ? hit.url : discussion;
    return {
      id: shortHash(`hn:${hit.objectID}`),
      src: 'hackernews',
      kind: 'community',
      lang: 'en',
      title: truncate(stripHtml(hit.title), 240),
      url,
      discussion,
      date: toIso(hit.created_at) || nowIso,
      summary: `${hit.points} points and ${hit.num_comments ?? 0} comments on Hacker News · ${hostOf(url)}`,
      cves: extractCves(hit.title, hit.url),
      tags: [],
      points: hit.points || 0,
      firstSeen: nowIso,
    };
  });
  return { articles, count: articles.length, info: failures ? { failedQueries: failures } : {} };
}
