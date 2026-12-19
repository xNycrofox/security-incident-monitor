#!/usr/bin/env node
import { mkdirSync, writeFileSync, readFileSync, readdirSync, rmSync, cpSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

import { State } from './lib/state.mjs';
import { tidySummary } from './lib/text.mjs';
import { FEEDS, OFFICIAL_KINDS } from './feeds.config.mjs';
import * as kevSrc from './sources/kev.mjs';
import * as nvdSrc from './sources/nvd.mjs';
import * as cveSrc from './sources/cvelist.mjs';
import * as epssSrc from './sources/epss.mjs';
import * as euvdSrc from './sources/euvd.mjs';
import * as osvSrc from './sources/osv.mjs';
import * as exploitSrc from './sources/exploits.mjs';
import * as ransomSrc from './sources/ransomware.mjs';
import * as breachSrc from './sources/breaches.mjs';
import { collectFeeds, hackerNews, hnMeta } from './sources/feeds.mjs';
import { classify } from './pipeline/classify.mjs';
import { selectCandidates, buildVulns, toRow } from './pipeline/vulns.mjs';
import { buildIncidents } from './pipeline/incidents.mjs';
import { buildOverview, slimIncident } from './pipeline/stats.mjs';
import { buildSyndication } from './pipeline/syndication.mjs';
import { updateArchive, archivedRecords, idMapFromArchive, ARCHIVE_SCHEMA } from './pipeline/archive.mjs';
import { incidentPage, archiveIndexPage, sitemap } from './pipeline/pages.mjs';

const { values: args } = parseArgs({
  options: {
    out: { type: 'string', default: 'site/data' },
    'feeds-out': { type: 'string', default: 'site/feeds' },
    'pages-out': { type: 'string', default: 'site/incident' },
    state: { type: 'string', default: '.state' },
    archive: { type: 'string', default: process.env.PWNORAMA_ARCHIVE_DIR || 'archive' },
    force: { type: 'boolean', default: process.env.PWNORAMA_FORCE === '1' },
    'site-url': { type: 'string', default: process.env.PWNORAMA_SITE_URL || '' },
    'nvd-mirror-only': { type: 'boolean', default: process.env.PWNORAMA_NVD_MIRROR_ONLY === '1' },
  },
});

// Minutes between two requests to the same source. The collector is meant to
// run every few minutes; these keep it from asking for data more often than
// the source publishes it. NVD asks automated clients for two hours.
const REFRESH = {
  feeds: 10,
  'cisa-kev': 30,
  nvd: 120,
  euvd: 60,
  osv: 30,
  'ransomware-live': 30,
  hackernews: 30,
  hibp: 180,
  'sec-8k': 180,
  epss: 180,
  exploits: 180,
};

const cfg = {
  nvdMirrorOnly: args['nvd-mirror-only'],
  nvdBootstrapDays: 30,
  nvdKeepDays: 35,
  criticalDays: 30,
  highDays: 10,
  cveFetchLimit: 1500,
  osvWindowDays: 14,
  osvKeepDays: 30,
  osvFetchLimit: 2500,
  ransomwareKeepDays: 45,
  breachKeepDays: 120,
  articleKeepDays: 30,
  shards: 16,
};

const now = Date.now();
const nowIso = new Date(now).toISOString();
const state = new State(resolve(args.state));
const log = (msg) => console.log(`[${new Date().toISOString().slice(11, 19)}] ${msg}`);
const ctx = { state, now, log, cfg };
const pkg = JSON.parse(readFileSync(join(dirname(fileURLToPath(import.meta.url)), '..', 'package.json'), 'utf8'));
const httpCache = { dir: join(resolve(args.state), 'http'), now, force: args.force, minAgeMs: REFRESH.exploits * 60_000 - 120_000 };

const sourceReports = [];

/**
 * Run one source. A failure is recorded and answered with the last good
 * snapshot (when `snapshot` is set), so a single outage never empties a page.
 * With `every` (minutes) the source is only contacted when its previous
 * answer is older than that; in between, the stored answer is used.
 */
async function run(meta, fn, { snapshot = false, empty, every = 0, interval = every } = {}) {
  const started = Date.now();
  const report = {
    id: meta.id,
    name: meta.name,
    kind: meta.kind,
    official: Boolean(meta.official),
    home: meta.home || '',
    description: meta.description || '',
    ...(interval ? { interval } : {}),
  };
  const fetchLog = state.load('fetch-log', {});
  const fallback = () => {
    const snap = snapshot ? state.load(`snap-${meta.id}`, null) : null;
    if (snap) return { result: snap.result, at: snap.at };
    return { result: typeof empty === 'function' ? empty() : empty, at: null };
  };
  const last = fetchLog[meta.id];
  // Two minutes of slack so a slightly early scheduler tick still counts.
  if (every && !args.force && last && now - Date.parse(last.at) < every * 60_000 - 120_000) {
    const { result } = fallback();
    sourceReports.push({ ...report, status: 'ok', count: last.count, info: last.info, fetchedAt: last.at, ms: 0 });
    return result;
  }
  try {
    const result = await fn();
    Object.assign(report, { status: 'ok', count: result.count ?? 0, info: result.info || {}, fetchedAt: result.fetchedAt || nowIso });
    if (snapshot) state.save(`snap-${meta.id}`, { at: nowIso, result: snapshot(result) });
    fetchLog[meta.id] = { at: nowIso, count: report.count, info: report.info };
    state.save('fetch-log', fetchLog);
    sourceReports.push({ ...report, ms: Date.now() - started });
    return result;
  } catch (err) {
    const message = String(err?.message || err).slice(0, 300);
    log(`✗ ${meta.name}: ${message}`);
    const { result, at } = fallback();
    if (at) {
      sourceReports.push({ ...report, status: 'stale', error: message, count: result.count ?? 0, fetchedAt: at, ms: Date.now() - started });
      return result;
    }
    sourceReports.push({ ...report, status: 'error', error: message, count: 0, fetchedAt: null, ms: Date.now() - started });
    return result;
  }
}

const mapToEntries = (m) => [...m];

async function main() {
  log(`Pwnorama collector starting (state: ${args.state})`);
  const [exEdbMeta, exMsfMeta, exNucleiMeta, exPocMeta] = exploitSrc.meta;
  const keepItems = (r) => ({ items: r.items, count: r.count, info: r.info });
  const emptyMap = { map: new Map(), count: 0 };

  // ── 1. Fetch everything that does not depend on other sources ───────────
  const [kev, nvd, euvd, osv, ransomware, hibp, filings, hn, feedResults, edb, msf, nuclei, poc] = await Promise.all([
    run(kevSrc.meta, () => kevSrc.collect(ctx), { snapshot: keepItems, empty: { items: [], count: 0 }, every: REFRESH[kevSrc.meta.id] }),
    run(nvdSrc.meta, () => nvdSrc.collect(ctx), {
      every: REFRESH.nvd,
      empty: () => {
        const win = state.load('nvd-window', { updatedAt: null, coveredFrom: null, items: {}, seen: {} });
        return { items: Object.values(win.items), seen: win.seen, coveredFrom: win.coveredFrom, recent: new Map(), count: 0 };
      },
    }),
    run(euvdSrc.meta, () => euvdSrc.collect(ctx), { snapshot: keepItems, empty: { items: [], count: 0 }, every: REFRESH.euvd }),
    run(osvSrc.meta, () => osvSrc.collect(ctx), {
      every: REFRESH.osv,
      empty: () => ({ items: Object.values(state.load('osv-records', { modified: {}, items: {} }).items), count: 0 }),
    }),
    run(ransomSrc.meta, () => ransomSrc.collect(ctx), {
      every: REFRESH[ransomSrc.meta.id],
      empty: () => ({ items: Object.values(state.load('ransomware', { items: {} }).items), count: 0 }),
    }),
    run(breachSrc.hibpMeta, () => breachSrc.hibp(ctx), { snapshot: keepItems, empty: { items: [], count: 0 }, every: REFRESH[breachSrc.hibpMeta.id] }),
    run(breachSrc.edgarMeta, () => breachSrc.edgar(ctx), { snapshot: keepItems, empty: { items: [], count: 0 }, every: REFRESH[breachSrc.edgarMeta.id] }),
    run(hnMeta, () => hackerNews(ctx), { empty: { articles: [], count: 0 }, every: REFRESH.hackernews }),
    collectFeeds({ ...ctx, force: args.force, minAgeMs: REFRESH.feeds * 60_000 }, now),
    run(exEdbMeta, () => exploitSrc.exploitDb(httpCache), { empty: null, interval: REFRESH.exploits }),
    run(exMsfMeta, () => exploitSrc.metasploit(httpCache), { empty: null, interval: REFRESH.exploits }),
    run(exNucleiMeta, () => exploitSrc.nuclei(httpCache), { empty: null, interval: REFRESH.exploits }),
    run(exPocMeta, () => exploitSrc.pocInGithub(httpCache), { empty: null, interval: REFRESH.exploits }),
  ]);

  for (const r of feedResults) {
    sourceReports.push({
      id: r.feed.id,
      name: r.feed.name,
      kind: r.feed.kind,
      official: OFFICIAL_KINDS.has(r.feed.kind),
      home: r.feed.url,
      feed: true,
      lang: r.feed.lang || 'en',
      region: r.feed.region || '',
      status: r.ok ? 'ok' : 'error',
      error: r.ok ? undefined : String(r.error).slice(0, 300),
      count: r.count,
      fetchedAt: r.ok ? r.checkedAt : null,
      interval: REFRESH.feeds,
      ms: r.ms,
    });
  }

  // ── 2. Merge new feed items into the rolling article store ──────────────
  const store = state.load('articles', {});
  for (const a of [...feedResults.flatMap((r) => r.articles), ...hn.articles]) {
    const prev = store[a.id];
    // Keep the original first-seen time and date so entries never jump around.
    store[a.id] = prev ? { ...a, firstSeen: prev.firstSeen, date: prev.date } : a;
  }
  const articleCutoff = new Date(now - cfg.articleKeepDays * 86_400_000).toISOString();
  for (const [id, a] of Object.entries(store)) if (a.date < articleCutoff) delete store[id];
  state.save('articles', store);
  const articles = Object.values(store).map((a) => {
    const summary = tidySummary(a.summary);
    return { ...a, summary, ...classify(a.title, summary) };
  });
  log(`Articles in the ${cfg.articleKeepDays}-day window: ${articles.length}`);

  // ── 3. Vulnerability selection and enrichment ───────────────────────────
  const { tracked, enrich } = selectCandidates({ kev: kev.items, nvd: nvd.items, euvd: euvd.items, osv: osv.items, articles, now, cfg });
  log(`Tracking ${tracked.size} vulnerabilities; ${enrich.length} qualify for full records`);

  const trackedIds = [...tracked];
  const [cveRecords, epss] = await Promise.all([
    run(cveSrc.meta, () => cveSrc.collect(ctx, enrich), { empty: { records: new Map(), count: 0 } }),
    run(epssSrc.meta, () => epssSrc.collect(ctx, trackedIds), {
      every: REFRESH.epss,
      snapshot: (r) => ({ scores: mapToEntries(r.scores), count: r.count, info: r.info }),
      empty: { scores: new Map(), count: 0 },
    }),
  ]);
  const epssScores = epss.scores instanceof Map ? epss.scores : new Map(epss.scores);

  // Exploit indexes are large, so only the part that concerns tracked CVEs is kept as a fallback.
  const exploitFallback = state.load('snap-exploits', { edb: [], msf: [], nuclei: [], poc: [] });
  const exploitMaps = {};
  for (const [key, res] of [['edb', edb], ['msf', msf], ['nuclei', nuclei], ['poc', poc]]) {
    exploitMaps[key] = res?.map || new Map(exploitFallback[key]);
  }
  state.save('snap-exploits', Object.fromEntries(Object.entries(exploitMaps).map(([key, m]) => [key, trackedIds.filter((id) => m.has(id)).map((id) => [id, m.get(id)])])));

  const feedsById = new Map(FEEDS.map((f) => [f.id, f]));
  feedsById.set('hackernews', { id: 'hackernews', name: 'Hacker News', kind: 'community', weight: 4 });

  // NVD only hands out medium and low records in the run that fetched them.
  // The tracked ones are kept so their scores do not come and go between runs.
  const nvdRecent = new Map(state.load('snap-nvd-recent', []));
  for (const [id, rec] of nvd.recent || []) nvdRecent.set(id, rec);
  for (const id of nvdRecent.keys()) if (!tracked.has(id)) nvdRecent.delete(id);
  state.save('snap-nvd-recent', [...nvdRecent]);

  const vulns = buildVulns({
    tracked,
    kev: kev.items,
    nvd: nvd.items,
    nvdRecent,
    euvd: euvd.items,
    osv: osv.items,
    articles,
    records: cveRecords.records,
    epss: epssScores,
    exploits: exploitMaps,
    now,
  });

  // ── 4. Incidents ────────────────────────────────────────────────────────
  const advisories = articles.filter((a) => OFFICIAL_KINDS.has(a.kind));
  const vulnHeat = new Map(vulns.map((v) => [v.id, v.heat]));
  const exploited = new Set(vulns.filter((v) => v.kev).map((v) => v.id));
  // Without working state the archive still knows which report belongs to
  // which incident, so ids survive a lost cache.
  const archiveDir = resolve(args.archive);
  if (!Object.keys(state.load('incident-ids', {})).length) {
    const known = idMapFromArchive(archiveDir, new Date(now - cfg.articleKeepDays * 86_400_000).toISOString());
    if (Object.keys(known).length) {
      state.save('incident-ids', known);
      log(`Incident ids restored from the archive for ${Object.keys(known).length} reports`);
    }
  }
  const { incidents, articleToIncident } = buildIncidents(articles, { feedsById, advisories, vulnHeat, exploited, state, now });
  const incidentsByCve = new Map();
  for (const i of incidents) {
    for (const cve of i.cves) {
      const list = incidentsByCve.get(cve);
      if (list) list.push(i);
      else incidentsByCve.set(cve, [i]);
    }
  }
  for (const v of vulns) {
    v.incidents = (incidentsByCve.get(v.id) || [])
      .slice(0, 8)
      .map((i) => ({ id: i.id, title: i.title, type: i.type, firstSeen: i.firstSeen, sourceCount: i.sourceCount }));
  }
  log(`Incidents: ${incidents.length} clusters from ${articles.length} articles`);

  const feedName = (id) => feedsById.get(id)?.name || id;
  const archive = updateArchive({ dir: archiveDir, incidents, nowIso, sourceName: feedName });
  log(`Archive: ${archive.index.total} records (${archive.added} new, ${archive.revised} revised, ${archive.merged} merged)`);

  // ── 5. Write datasets ───────────────────────────────────────────────────
  const outDir = resolve(args.out);
  mkdirSync(join(outDir, 'd'), { recursive: true });
  for (const f of readdirSync(join(outDir, 'd'))) rmSync(join(outDir, 'd', f));
  const write = (name, value) => {
    const body = JSON.stringify(value);
    writeFileSync(join(outDir, name), body);
    return body.length;
  };
  const sizes = {};
  const shardOf = (id) => {
    let h = 0;
    for (let i = 0; i < id.length; i++) h = (h * 31 + id.charCodeAt(i)) >>> 0;
    return h % cfg.shards;
  };
  const writeShards = (prefix, items) => {
    const shards = Array.from({ length: cfg.shards }, () => ({}));
    for (const item of items) shards[shardOf(item.id)][item.id] = item;
    let total = 0;
    shards.forEach((s, i) => (total += write(`d/${prefix}-${i}.json`, s)));
    return total;
  };

  sizes.vulnRows = write('vulns.json', vulns.map(toRow));
  sizes.vulnDetails = writeShards('v', vulns);
  sizes.incidents = write('incidents.json', incidents.map(slimIncident));
  sizes.incidentDetails = writeShards('i', incidents);

  // The archive is published next to the live data, plus one static page per record.
  const archiveOut = join(outDir, 'archive');
  rmSync(archiveOut, { recursive: true, force: true });
  mkdirSync(archiveOut, { recursive: true });
  cpSync(join(archiveDir, 'index.json'), join(archiveOut, 'index.json'));
  cpSync(join(archiveDir, 'incidents'), join(archiveOut, 'incidents'), { recursive: true });
  const pagesDir = resolve(args['pages-out']);
  rmSync(pagesDir, { recursive: true, force: true });
  mkdirSync(pagesDir, { recursive: true });
  const byMonth = new Map();
  for (const { month, record } of archivedRecords(archiveDir)) {
    if (!byMonth.has(month)) byMonth.set(month, []);
    byMonth.get(month).push(record);
    writeFileSync(join(pagesDir, `${record.id}.html`), incidentPage({ record, siteUrl: args['site-url'], generatedAt: nowIso }));
  }
  writeFileSync(join(pagesDir, 'index.html'), archiveIndexPage({ byMonth, siteUrl: args['site-url'], generatedAt: nowIso, total: archive.index.total }));
  if (args['site-url']) {
    const siteRoot = resolve(outDir, '..');
    writeFileSync(join(siteRoot, 'sitemap.xml'), sitemap({ siteUrl: args['site-url'], ids: Object.keys(archive.index.ids), generatedAt: nowIso }));
    writeFileSync(join(siteRoot, 'robots.txt'), `User-agent: *\nAllow: /\nSitemap: ${args['site-url'].replace(/\/*$/, '/')}sitemap.xml\n`);
  }

  const slimArticle = (a) => ({
    id: a.id,
    src: a.src,
    title: a.title,
    url: a.url,
    date: a.date,
    summary: a.summary,
    type: a.type,
    cves: a.cves.slice(0, 8),
    lang: a.lang,
    inc: articleToIncident[a.id] || null,
    ...(a.discussion ? { discussion: a.discussion } : {}),
  });
  const byDateDesc = (x, y) => (x.date < y.date ? 1 : -1);
  const news = articles.filter((a) => !OFFICIAL_KINDS.has(a.kind)).sort(byDateDesc).slice(0, 2500);
  sizes.news = write('news.json', news.map(slimArticle));
  sizes.advisories = write('advisories.json', advisories.sort(byDateDesc).slice(0, 2500).map(slimArticle));

  const ransomItems = ransomware.items.slice().sort((x, y) => (x.discovered < y.discovered ? 1 : -1));
  sizes.ransomware = write('ransomware.json', ransomItems);

  const osvItems = osv.items.slice().sort((x, y) => ((x.published || '') < (y.published || '') ? 1 : -1));
  sizes.supplyChain = write('supply-chain.json', {
    malware: osvItems.filter((o) => o.kind === 'malware'),
    advisories: osvItems.filter((o) => o.kind === 'advisory' && (o.sev === 'critical' || o.sev === 'high')),
  });
  sizes.breaches = write('breaches.json', { breaches: hibp.items, filings: filings.items });

  const history = state.load('collector', {});
  if (!history.since) {
    history.since = new Date(now).toISOString();
    state.save('collector', history);
  }

  const overview = buildOverview({
    historyDays: (now - Date.parse(history.since)) / 86_400_000,
    vulns,
    incidents,
    kev: kev.items,
    nvdSeen: nvd.seen || {},
    nvdCoveredFrom: nvd.coveredFrom || null,
    ransomware: ransomItems,
    osv: osv.items,
    breaches: hibp.items,
    filings: filings.items,
    articles,
    now,
  });
  sizes.overview = write('overview.json', overview);

  const okCount = sourceReports.filter((s) => s.status === 'ok').length;
  sizes.meta = write('meta.json', {
    generatedAt: nowIso,
    version: pkg.version,
    shards: cfg.shards,
    siteUrl: args['site-url'],
    repository: process.env.PWNORAMA_REPOSITORY_URL || '',
    doi: process.env.PWNORAMA_DOI || '',
    // Minutes between scheduled runs; 0 when the collector is started by hand.
    interval: Number(process.env.PWNORAMA_INTERVAL_MINUTES) || 0,
    archive: {
      schema: ARCHIVE_SCHEMA,
      total: archive.index.total,
      months: archive.index.months,
      aliases: Object.keys(archive.index.aliases).length,
      updated: archive.index.updated,
    },
    sources: sourceReports.sort((a, b) => Number(Boolean(a.feed)) - Number(Boolean(b.feed)) || a.name.localeCompare(b.name)),
    counts: {
      sources: sourceReports.length,
      sourcesOk: okCount,
      sourcesStale: sourceReports.filter((s) => s.status === 'stale').length,
      vulns: vulns.length,
      incidents: incidents.length,
      articles: articles.length,
    },
    windows: {
      articles: cfg.articleKeepDays,
      critical: cfg.criticalDays,
      high: cfg.highDays,
      ransomware: cfg.ransomwareKeepDays,
      packages: cfg.osvKeepDays,
      breaches: cfg.breachKeepDays,
    },
  });

  // ── 6. Outgoing feeds ───────────────────────────────────────────────────
  const feedsDir = resolve(args['feeds-out']);
  mkdirSync(feedsDir, { recursive: true });
  const files = buildSyndication({ incidents, vulns, feedName, state, now, siteUrl: args['site-url'] });
  for (const [name, body] of Object.entries(files)) {
    // Names may carry a language folder, e.g. "de/incidents.xml".
    mkdirSync(dirname(join(feedsDir, name)), { recursive: true });
    writeFileSync(join(feedsDir, name), body);
  }

  state.flush();

  const kb = (n) => `${(n / 1024).toFixed(0)} kB`;
  log(`Sources: ${okCount}/${sourceReports.length} ok`);
  log(`Output: ${Object.entries(sizes).map(([k, v]) => `${k} ${kb(v)}`).join(', ')}`);
  if (okCount === 0) {
    console.error('No source could be reached; refusing to report success.');
    process.exitCode = 1;
  }
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
