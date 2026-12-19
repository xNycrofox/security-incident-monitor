import { INCIDENT_TYPES } from './classify.mjs';
import { toRow } from './vulns.mjs';
import { cweName } from '../lib/cwe.mjs';

const DAY = 86_400_000;
const dayStr = (ms) => new Date(ms).toISOString().slice(0, 10);

function lastDays(now, n) {
  const out = [];
  for (let i = n - 1; i >= 0; i--) out.push(dayStr(now - i * DAY));
  return out;
}

function topCounts(values, limit) {
  const counts = new Map();
  for (const v of values) {
    if (!v) continue;
    counts.set(v, (counts.get(v) || 0) + 1);
  }
  return [...counts].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1)).slice(0, limit).map(([name, count]) => ({ name, count }));
}

const within = (iso, now, days) => iso && now - Date.parse(iso) <= days * DAY && Date.parse(iso) <= now + DAY;
const between = (iso, now, from, to) => {
  if (!iso) return false;
  const age = now - Date.parse(iso);
  return age > from * DAY && age <= to * DAY;
};

const truncateName = (s) => (s.length > 38 ? `${s.slice(0, 36).trimEnd()}…` : s);

export function slimIncident(i) {
  return {
    id: i.id,
    title: i.title,
    summary: i.summary,
    type: i.type,
    types: i.types,
    firstSeen: i.firstSeen,
    lastSeen: i.lastSeen,
    sourceCount: i.sourceCount,
    reportCount: i.reportCount,
    score: i.score,
    cves: i.cves.slice(0, 6),
    entities: i.entities,
    srcs: [...new Set(i.items.map((x) => x.src))].slice(0, 8),
    official: i.official.length,
    ...(i.breach ? { breach: i.breach } : {}),
  };
}

export function buildOverview({ vulns, incidents, kev, nvdSeen, nvdCoveredFrom, ransomware, osv, breaches, filings, articles, historyDays = 0, now }) {
  // Feeds only reach back a few days, so week-over-week figures for feed-based
  // counts mean nothing until the collector itself has two weeks of history.
  const hasHistory = historyDays >= 14;
  const days30 = lastDays(now, 30);

  // CVEs published per day, by severity.
  const cveByDay = new Map(days30.map((d) => [d, { day: d, critical: 0, high: 0, medium: 0, low: 0, unknown: 0 }]));
  for (const [d, sev] of Object.values(nvdSeen)) {
    const row = cveByDay.get(d);
    if (row) row[sev === 'none' ? 'low' : sev in row ? sev : 'unknown']++;
  }
  // Only days for which the full set of published CVEs is known are charted;
  // right after a cold start that can be less than 30 days.
  let cveDailyTrimmed = [...cveByDay.values()].filter((r) => !nvdCoveredFrom || r.day >= nvdCoveredFrom);
  const total = (r) => r.critical + r.high + r.medium + r.low + r.unknown;
  // The current day is dropped until the first records for it arrive.
  if (cveDailyTrimmed.length && total(cveDailyTrimmed[cveDailyTrimmed.length - 1]) === 0) cveDailyTrimmed = cveDailyTrimmed.slice(0, -1);

  // KEV additions per month for the last 24 months.
  const months = [];
  const base = new Date(now);
  for (let i = 23; i >= 0; i--) {
    const d = new Date(Date.UTC(base.getUTCFullYear(), base.getUTCMonth() - i, 1));
    months.push(d.toISOString().slice(0, 7));
  }
  const kevByMonth = new Map(months.map((m) => [m, { month: m, added: 0, ransomware: 0 }]));
  for (const k of kev) {
    const row = kevByMonth.get((k.added || '').slice(0, 7));
    if (row) {
      row.added++;
      if (k.ransomware) row.ransomware++;
    }
  }

  const incidentTypes = [...INCIDENT_TYPES];
  const incByDay = new Map(days30.map((d) => [d, Object.fromEntries([['day', d], ...incidentTypes.map((t) => [t, 0])])]));
  for (const i of incidents) {
    const row = incByDay.get(i.firstSeen.slice(0, 10));
    if (row && i.type in row) row[i.type]++;
  }

  const ransomByDay = new Map(days30.map((d) => [d, { day: d, claims: 0 }]));
  for (const r of ransomware) {
    const row = ransomByDay.get(r.discovered.slice(0, 10));
    if (row) row.claims++;
  }
  const ransom30 = ransomware.filter((r) => within(r.discovered, now, 30));

  const malware = osv.filter((o) => o.kind === 'malware');
  const ecosystems = topCounts(malware.filter((m) => within(m.published, now, 30)).map((m) => m.ecosystem), 5).map((x) => x.name);
  const malByDay = new Map(days30.map((d) => [d, Object.fromEntries([['day', d], ...ecosystems.map((e) => [e, 0]), ['other', 0]])]));
  for (const m of malware) {
    const row = malByDay.get((m.published || '').slice(0, 10));
    if (row) row[ecosystems.includes(m.ecosystem) ? m.ecosystem : 'other']++;
  }

  const kev90 = kev.filter((k) => within(`${k.added}T00:00:00Z`, now, 90));
  const kev365 = kev.filter((k) => within(`${k.added}T00:00:00Z`, now, 365));
  const cweCounts = topCounts(kev365.flatMap((k) => k.cwes), 10).map((c) => ({ ...c, label: cweName(c.name) }));

  const realIncidents = incidents.filter((i) => INCIDENT_TYPES.has(i.type));
  const count = (list, key, from, to) => list.filter((x) => between(x[key], now, from, to)).length;
  const rows = vulns.map(toRow);
  const kevAddedIso = (k) => `${k.added}T00:00:00Z`;
  const nvdEntries = Object.values(nvdSeen);
  const d7 = dayStr(now - 7 * DAY);
  const d14 = dayStr(now - 14 * DAY);

  const kpis = {
    kevTotal: kev.length,
    kev7: kev.filter((k) => within(kevAddedIso(k), now, 7)).length,
    kevPrev7: kev.filter((k) => between(kevAddedIso(k), now, 7, 14)).length,
    kev30: kev.filter((k) => within(kevAddedIso(k), now, 30)).length,
    cve7: nvdEntries.filter(([d]) => d > d7).length,
    cvePrev7: nvdEntries.filter(([d]) => d > d14 && d <= d7).length,
    crit7: nvdEntries.filter(([d, s]) => d > d7 && s === 'critical').length,
    critPrev7: nvdEntries.filter(([d, s]) => d > d14 && d <= d7 && s === 'critical').length,
    incidents7: count(realIncidents, 'firstSeen', -1, 7),
    incidentsPrev7: hasHistory ? count(realIncidents, 'firstSeen', 7, 14) : null,
    ransom7: count(ransomware, 'discovered', -1, 7),
    ransomPrev7: hasHistory ? count(ransomware, 'discovered', 7, 14) : null,
    malware7: count(malware, 'published', -1, 7),
    malwarePrev7: count(malware, 'published', 7, 14),
    breaches30: breaches.filter((b) => within(b.added, now, 30)).length,
    filings30: filings.filter((f) => within(`${f.filed}T00:00:00Z`, now, 30)).length,
    articles7: articles.filter((a) => within(a.date, now, 7)).length,
    tracked: vulns.length,
    // History depth actually available, so the UI never compares against an empty week.
    cveDays: cveDailyTrimmed.length,
  };

  // Daily counts for the last 14 days, oldest first, for the tile sparklines.
  const days14 = lastDays(now, 14);
  const series = (dates) => {
    const counts = new Map(days14.map((d) => [d, 0]));
    for (const d of dates) {
      const key = (d || '').slice(0, 10);
      if (counts.has(key)) counts.set(key, counts.get(key) + 1);
    }
    return [...counts.values()];
  };
  const breachIncidents = incidents.filter((i) => i.type === 'breach');
  const spark = {
    days: days14,
    incidents: series(realIncidents.map((i) => i.firstSeen)),
    breaches: series(breachIncidents.map((i) => i.firstSeen)),
    kev: series(kev.map((k) => k.added)),
    cve: series(nvdEntries.map(([d]) => d)),
    crit: series(nvdEntries.filter(([, s]) => s === 'critical').map(([d]) => d)),
    ransom: series(ransomware.map((r) => r.discovered)),
    malware: series(malware.map((m) => m.published)),
  };

  const breach30 = breachIncidents.filter((i) => within(i.firstSeen, now, 30));
  const breachByDay = new Map(days30.map((d) => [d, { day: d, reported: 0 }]));
  for (const i of breachIncidents) {
    const row = breachByDay.get(i.firstSeen.slice(0, 10));
    if (row) row.reported++;
  }
  const withCount = incidents.filter((i) => i.breach?.affected && within(i.firstSeen, now, 30));
  kpis.breach7 = count(breachIncidents, 'firstSeen', -1, 7);
  kpis.breach30 = breach30.length;
  kpis.affected30 = withCount.reduce((n, i) => n + i.breach.affected.count, 0);
  kpis.affectedIncidents30 = withCount.length;

  const typeMix = (days) => {
    const counts = topCounts(incidents.filter((i) => INCIDENT_TYPES.has(i.type) && within(i.firstSeen, now, days)).map((i) => i.type), 12);
    return counts.map((c) => ({ type: c.name, count: c.count }));
  };

  const sevDist = { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 };
  const epssDist = [0, 0, 0, 0, 0];
  const exploitAvail = { metasploit: 0, nuclei: 0, exploitdb: 0, poc: 0 };
  for (const r of rows) {
    const sev = r.s == null ? 'unknown' : r.s >= 9 ? 'critical' : r.s >= 7 ? 'high' : r.s >= 4 ? 'medium' : 'low';
    sevDist[sev]++;
    if (r.e != null) epssDist[r.e < 0.01 ? 0 : r.e < 0.1 ? 1 : r.e < 0.5 ? 2 : r.e < 0.9 ? 3 : 4]++;
    if (r.xp & 1) exploitAvail.metasploit++;
    if (r.xp & 2) exploitAvail.nuclei++;
    if (r.xp & 4) exploitAvail.exploitdb++;
    if (r.xp & 8) exploitAvail.poc++;
  }

  const wire = articles
    .filter((a) => Date.parse(a.date) <= now + DAY)
    .sort((a, b) => (a.date < b.date ? 1 : -1))
    .slice(0, 40)
    .map((a) => ({ date: a.date, src: a.src, type: a.type, title: a.title, url: a.url, official: a.kind === 'cert' || a.kind === 'vendor' }));

  const today = dayStr(now);
  const dueSoon = rows
    .filter((r) => r.kd && r.kd >= dayStr(now - 3 * DAY) && r.kd <= dayStr(now + 21 * DAY))
    .sort((a, b) => (a.kd < b.kd ? -1 : 1))
    .slice(0, 12);

  return {
    generatedAt: new Date(now).toISOString(),
    today,
    kpis,
    hot: rows.slice().sort((a, b) => b.h - a.h).slice(0, 12),
    newKev: rows.filter((r) => r.k).sort((a, b) => (a.k < b.k ? 1 : a.k > b.k ? -1 : b.h - a.h)).slice(0, 10),
    dueSoon,
    incidents: realIncidents
      .filter((i) => within(i.lastSeen, now, 10))
      .slice(0, 12)
      .map(slimIncident),
    spark,
    wire,
    breaches: breachIncidents
      .filter((i) => within(i.lastSeen, now, 14))
      .sort((a, b) => (a.lastSeen < b.lastSeen ? 1 : -1))
      .slice(0, 12)
      .map(slimIncident),
    dist: {
      severity: sevDist,
      epss: epssDist,
      exploits: exploitAvail,
      exploited: rows.filter((r) => r.k || r.x).length,
      ransomwareUse: rows.filter((r) => r.r).length,
    },
    charts: {
      typeMix7: typeMix(7),
      typeMix30: typeMix(30),
      breachDaily: [...breachByDay.values()],
      breachLargest: withCount
        .slice()
        .sort((a, b) => b.breach.affected.count - a.breach.affected.count)
        .slice(0, 10)
        .map((i) => ({ id: i.id, name: i.breach.victim || truncateName(i.title), count: i.breach.affected.count, unit: i.breach.affected.unit })),
      breachData: topCounts(breach30.flatMap((i) => i.breach?.data || []), 10),
      breachVectors: topCounts(breach30.map((i) => i.breach?.vector), 8),
      sourceActivity: topCounts(articles.filter((a) => within(a.date, now, 7)).map((a) => a.src), 12),
      cveDaily: cveDailyTrimmed,
      kevMonthly: [...kevByMonth.values()],
      incidentDaily: { types: incidentTypes, rows: [...incByDay.values()] },
      ransomDaily: [...ransomByDay.values()],
      ransomGroups: topCounts(ransom30.map((r) => r.group), 12),
      ransomCountries: topCounts(ransom30.map((r) => r.country), 12),
      ransomSectors: topCounts(ransom30.map((r) => r.sector), 10),
      malwareDaily: { ecosystems: [...ecosystems, 'other'], rows: [...malByDay.values()] },
      kevVendors: topCounts(kev90.map((k) => k.vendor), 12),
      kevWeaknesses: cweCounts,
    },
  };
}
