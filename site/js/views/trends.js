import { load, esc, fmtDate, fmtDateShort, fmtNum, TYPE_LABEL, INCIDENT_TYPES, srcName, countryName } from '../lib.js';
import { panel } from '../common.js';
import { stackedColumns, hbars } from '../charts.js';
import { SEVERITY_SERIES, TYPE_COLORS, TYPE_ORDER } from './overview.js';

const monthTick = (m) => new Intl.DateTimeFormat('en-GB', { month: 'short', year: '2-digit', timeZone: 'UTC' }).format(Date.parse(`${m}-01T00:00:00Z`));
const monthTitle = (m) => new Intl.DateTimeFormat('en-GB', { month: 'long', year: 'numeric', timeZone: 'UTC' }).format(Date.parse(`${m}-01T00:00:00Z`));

export async function render(main) {
  const [o, vulns, incidents, news] = await Promise.all([load('overview'), load('vulns'), load('incidents'), load('news')]);
  const c = o.charts;

  // How quickly do attackers get there? Days from CVE publication to KEV listing.
  const buckets = [
    ['Before or on publication day', (d) => d <= 0],
    ['1–7 days', (d) => d <= 7],
    ['8–30 days', (d) => d <= 30],
    ['31–90 days', (d) => d <= 90],
    ['91–365 days', (d) => d <= 365],
    ['Over a year', () => true],
  ].map(([name, test]) => ({ name, test, count: 0 }));
  const yearAgo = new Date(Date.now() - 365 * 86_400_000).toISOString().slice(0, 10);
  let lagTotal = 0;
  for (const r of vulns) {
    if (!r.k || !r.d || r.k < yearAgo) continue;
    const lag = Math.round((Date.parse(r.k) - Date.parse(r.d)) / 86_400_000);
    buckets.find((b) => b.test(lag)).count++;
    lagTotal++;
  }

  const exploited = vulns.filter((r) => r.x);
  const withExploit = exploited.filter((r) => r.xp).length;
  const remote = exploited.filter((r) => r.n).length;
  const scored = exploited.filter((r) => r.s !== null);

  const mostReported = vulns.filter((r) => r.m > 0).sort((a, b) => b.m - a.m).slice(0, 10);
  const typeCounts = INCIDENT_TYPES.map((t) => ({ name: TYPE_LABEL[t], count: incidents.filter((i) => i.type === t).length })).filter((x) => x.count).sort((a, b) => b.count - a.count);
  const srcCounts = new Map();
  for (const a of news) srcCounts.set(a.src, (srcCounts.get(a.src) || 0) + 1);
  const topSources = [...srcCounts].sort((a, b) => b[1] - a[1]).slice(0, 12).map(([s, n]) => ({ name: srcName(s), count: n }));

  const share = (n, d) => (d ? `${Math.round((n / d) * 100)}%` : '–');

  main.innerHTML = `
    <div class="page-head">
      <h1>Trends</h1>
      <p>Aggregates over everything Pwnorama collects. Each chart can be switched to a table of the underlying numbers.</p>
    </div>
    <div class="kpis">
      <div class="kpi"><span class="kpi-label">Exploited flaws with public exploit code</span><span class="kpi-value">${share(withExploit, exploited.length)}</span><span class="kpi-note">${fmtNum(withExploit)} of ${fmtNum(exploited.length)}</span></div>
      <div class="kpi"><span class="kpi-label">Exploited flaws reachable remotely without login</span><span class="kpi-value">${share(remote, scored.length)}</span><span class="kpi-note">${fmtNum(remote)} of ${fmtNum(scored.length)} with a CVSS vector</span></div>
      <div class="kpi"><span class="kpi-label">Exploited within a week of publication</span><span class="kpi-value">${share(buckets[0].count + buckets[1].count, lagTotal)}</span><span class="kpi-note">of ${fmtNum(lagTotal)} KEV additions in 12 months</span></div>
      <div class="kpi"><span class="kpi-label">Linked to ransomware</span><span class="kpi-value">${share(exploited.filter((r) => r.r).length, exploited.filter((r) => r.k).length)}</span><span class="kpi-note">of all CISA KEV entries</span></div>
    </div>
    <div class="grid cols-2">
      ${panel({ title: 'CVEs published per day', sub: 'By CVSS severity.', body: '<div id="t-cve"></div>' })}
      ${panel({ title: 'Additions to the exploited catalogue per month', sub: 'CISA KEV, last 24 months.', body: '<div id="t-kev"></div>' })}
      ${panel({ title: 'Time from publication to confirmed exploitation', sub: 'KEV additions in the last 12 months, by days between CVE publication and KEV listing.', body: '<div id="t-lag"></div>' })}
      ${panel({ title: 'Weakness types behind exploited flaws', sub: 'CISA KEV additions in the last 12 months.', body: '<div id="t-cwe"></div>' })}
      ${panel({ title: 'Vendors with most newly exploited flaws', sub: 'CISA KEV additions in the last 90 days.', body: '<div id="t-vendors"></div>' })}
      ${panel({ title: 'Most reported vulnerabilities', sub: 'Number of news and research reports naming the CVE, last 30 days.', body: '<div id="t-reported"></div>' })}
      ${panel({ title: 'Incidents per day by type', sub: 'First report date, last 30 days.', body: '<div id="t-inc"></div>' })}
      ${panel({ title: 'Incidents by type', sub: 'Last 30 days.', body: '<div id="t-types"></div>' })}
      ${panel({ title: 'Ransomware claims per day', sub: 'Leak-site claims, last 30 days.', body: '<div id="t-ransom"></div>' })}
      ${panel({ title: 'Most active ransomware groups', sub: 'Leak-site claims, last 30 days.', body: '<div id="t-groups"></div>' })}
      ${panel({ title: 'Ransomware victims by country', sub: 'Leak-site claims, last 30 days.', body: '<div id="t-countries"></div>' })}
      ${panel({ title: 'Malicious packages per day', sub: 'By registry, last 30 days.', body: '<div id="t-mal"></div>' })}
      ${panel({ title: 'Most active news sources', sub: 'Items collected in the last 30 days.', body: '<div id="t-sources"></div>' })}
    </div>
    <p class="note">Generated ${esc(fmtDate(o.generatedAt))}. Counts depend on what the sources publish: a spike in CVEs is often a vendor's patch day, and a quiet day for ransomware claims may be a leak site being offline.</p>`;

  const q = (id) => main.querySelector(id);
  stackedColumns(q('#t-cve'), { rows: c.cveDaily, x: 'day', series: SEVERITY_SERIES, xTick: fmtDateShort, xTitle: fmtDate, label: 'CVEs per day by severity' });
  stackedColumns(q('#t-kev'), { rows: c.kevMonthly, x: 'month', series: [{ key: 'added', label: 'Added to KEV', color: 'var(--s1)' }], xTick: monthTick, xTitle: monthTitle, xHeader: 'Month', label: 'KEV additions per month' });
  hbars(q('#t-lag'), { items: buckets.map((b) => ({ name: b.name, count: b.count })) });
  hbars(q('#t-cwe'), { items: c.kevWeaknesses.map((w) => ({ name: w.label ? `${w.label} (${w.name})` : w.name, count: w.count })) });
  hbars(q('#t-vendors'), { items: c.kevVendors });
  hbars(q('#t-reported'), { items: mostReported.map((r) => ({ name: `${r.id} · ${r.t}`, count: r.m, href: `#${r.id.toLowerCase()}`, title: r.t })) });
  stackedColumns(q('#t-inc'), {
    rows: c.incidentDaily.rows, x: 'day',
    series: TYPE_ORDER.filter((t) => c.incidentDaily.types.includes(t)).map((t) => ({ key: t, label: TYPE_LABEL[t], color: TYPE_COLORS[t] })),
    xTick: fmtDateShort, xTitle: fmtDate, label: 'Incidents per day by type',
  });
  hbars(q('#t-types'), { items: typeCounts });
  stackedColumns(q('#t-ransom'), { rows: c.ransomDaily, x: 'day', series: [{ key: 'claims', label: 'Claims', color: 'var(--s1)' }], xTick: fmtDateShort, xTitle: fmtDate, label: 'Ransomware claims per day' });
  hbars(q('#t-groups'), { items: c.ransomGroups });
  hbars(q('#t-countries'), { items: c.ransomCountries.map((x) => ({ name: countryName(x.name), count: x.count })) });
  const mal = c.malwareDaily;
  const colors = ['var(--s1)', 'var(--s2)', 'var(--s3)', 'var(--s4)', 'var(--s5)', 'var(--s6)'];
  stackedColumns(q('#t-mal'), { rows: mal.rows, x: 'day', series: mal.ecosystems.map((e, i) => ({ key: e, label: e === 'other' ? 'Other' : e, color: colors[i % colors.length] })), xTick: fmtDateShort, xTitle: fmtDate, label: 'Malicious packages per day' });
  hbars(q('#t-sources'), { items: topSources });
}
