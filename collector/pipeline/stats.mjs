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
    charts: {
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
