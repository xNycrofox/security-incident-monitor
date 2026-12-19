import { load, esc, fmtDate, fmtDateShort, fmtMonth, fmtNum, TYPE_LABEL, INCIDENT_TYPES, srcName, countryName } from '../lib.js';
import { panel } from '../common.js';
import { stackedColumns, hbars } from '../charts.js';
import { t } from '../i18n.js';
import { SEVERITY_SERIES, TYPE_COLORS, TYPE_ORDER } from './overview.js';

const monthTick = (m) => fmtMonth(m);
const monthTitle = (m) => fmtMonth(m, true);

export async function render(main) {
  const [o, vulns, incidents, news] = await Promise.all([load('overview'), load('vulns'), load('incidents'), load('news')]);
  const c = o.charts;

  // How quickly do attackers get there? Days from CVE publication to KEV listing.
  const buckets = [
    [t('Before or on publication day'), (d) => d <= 0],
    [t('1–7 days'), (d) => d <= 7],
    [t('8–30 days'), (d) => d <= 30],
    [t('31–90 days'), (d) => d <= 90],
    [t('91–365 days'), (d) => d <= 365],
    [t('Over a year'), () => true],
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
  const typeCounts = INCIDENT_TYPES.map((type) => ({ name: TYPE_LABEL[type], count: incidents.filter((i) => i.type === type).length })).filter((x) => x.count).sort((a, b) => b.count - a.count);
  const srcCounts = new Map();
  for (const a of news) srcCounts.set(a.src, (srcCounts.get(a.src) || 0) + 1);
  const topSources = [...srcCounts].sort((a, b) => b[1] - a[1]).slice(0, 12).map(([s, n]) => ({ name: srcName(s), count: n }));

  const share = (n, d) => (d ? `${Math.round((n / d) * 100)}%` : '–');

  main.innerHTML = `
    <div class="page-head">
      <h1>${t('Trends')}</h1>
      <p>${t('Aggregates over everything Pwnorama collects. Each chart can be switched to a table of the underlying numbers.')}</p>
    </div>
    <div class="kpis">
      <div class="kpi"><span class="kpi-label">${t('Exploited flaws with public exploit code')}</span><span class="kpi-value">${share(withExploit, exploited.length)}</span><span class="kpi-note">${t('{n} of {total}', { n: fmtNum(withExploit), total: fmtNum(exploited.length) })}</span></div>
      <div class="kpi"><span class="kpi-label">${t('Exploited flaws reachable remotely without login')}</span><span class="kpi-value">${share(remote, scored.length)}</span><span class="kpi-note">${t('{n} of {total} with a CVSS vector', { n: fmtNum(remote), total: fmtNum(scored.length) })}</span></div>
      <div class="kpi"><span class="kpi-label">${t('Exploited within a week of publication')}</span><span class="kpi-value">${share(buckets[0].count + buckets[1].count, lagTotal)}</span><span class="kpi-note">${t('of {n} KEV additions in 12 months', { n: fmtNum(lagTotal) })}</span></div>
      <div class="kpi"><span class="kpi-label">${t('Linked to ransomware')}</span><span class="kpi-value">${share(exploited.filter((r) => r.r).length, exploited.filter((r) => r.k).length)}</span><span class="kpi-note">${t('of all CISA KEV entries')}</span></div>
    </div>
    <div class="grid cols-2">
      ${panel({ title: t('CVEs published per day'), sub: t('By CVSS severity.'), body: '<div id="t-cve"></div>' })}
      ${panel({ title: t('Additions to the exploited catalogue per month'), sub: t('CISA KEV, last 24 months.'), body: '<div id="t-kev"></div>' })}
      ${panel({ title: t('Time from publication to confirmed exploitation'), sub: t('KEV additions in the last 12 months, by days between CVE publication and KEV listing.'), body: '<div id="t-lag"></div>' })}
      ${panel({ title: t('Weakness types behind exploited flaws'), sub: t('CISA KEV additions in the last 12 months.'), body: '<div id="t-cwe"></div>' })}
      ${panel({ title: t('Vendors with most newly exploited flaws'), sub: t('CISA KEV additions in the last 90 days.'), body: '<div id="t-vendors"></div>' })}
      ${panel({ title: t('Most reported vulnerabilities'), sub: t('Number of news and research reports naming the CVE, last 30 days.'), body: '<div id="t-reported"></div>' })}
      ${panel({ title: t('Incidents per day by type'), sub: t('First report date, last 30 days.'), body: '<div id="t-inc"></div>' })}
      ${panel({ title: t('Incidents by type'), sub: t('Last 30 days.'), body: '<div id="t-types"></div>' })}
      ${panel({ title: t('Ransomware claims per day'), sub: t('Leak-site claims, last 30 days.'), body: '<div id="t-ransom"></div>' })}
      ${panel({ title: t('Most active ransomware groups'), sub: t('Leak-site claims, last 30 days.'), body: '<div id="t-groups"></div>' })}
      ${panel({ title: t('Ransomware victims by country'), sub: t('Leak-site claims, last 30 days.'), body: '<div id="t-countries"></div>' })}
      ${panel({ title: t('Malicious packages per day'), sub: t('By registry, last 30 days.'), body: '<div id="t-mal"></div>' })}
      ${panel({ title: t('Most active news sources'), sub: t('Items collected in the last 30 days.'), body: '<div id="t-sources"></div>' })}
    </div>
    <p class="note">${t("Generated {date}. Counts depend on what the sources publish: a spike in CVEs is often a vendor's patch day, and a quiet day for ransomware claims may be a leak site being offline.", { date: esc(fmtDate(o.generatedAt)) })}</p>`;

  const q = (id) => main.querySelector(id);
  stackedColumns(q('#t-cve'), { rows: c.cveDaily, x: 'day', series: SEVERITY_SERIES.map((s) => ({ ...s, label: t(s.label) })), xTick: fmtDateShort, xTitle: fmtDate, label: t('CVEs per day by severity') });
  stackedColumns(q('#t-kev'), { rows: c.kevMonthly, x: 'month', series: [{ key: 'added', label: t('Added to KEV'), color: 'var(--s1)' }], xTick: monthTick, xTitle: monthTitle, xHeader: t('Month'), label: t('KEV additions per month') });
  hbars(q('#t-lag'), { items: buckets.map((b) => ({ name: b.name, count: b.count })) });
  hbars(q('#t-cwe'), { items: c.kevWeaknesses.map((w) => ({ name: w.label ? `${w.label} (${w.name})` : w.name, count: w.count })) });
  hbars(q('#t-vendors'), { items: c.kevVendors });
  hbars(q('#t-reported'), { items: mostReported.map((r) => ({ name: `${r.id} · ${r.t}`, count: r.m, href: `#${r.id.toLowerCase()}`, title: r.t })) });
  stackedColumns(q('#t-inc'), {
    rows: c.incidentDaily.rows, x: 'day',
    series: TYPE_ORDER.filter((type) => c.incidentDaily.types.includes(type)).map((type) => ({ key: type, label: TYPE_LABEL[type], color: TYPE_COLORS[type] })),
    xTick: fmtDateShort, xTitle: fmtDate, label: t('Incidents per day by type'),
  });
  hbars(q('#t-types'), { items: typeCounts });
  stackedColumns(q('#t-ransom'), { rows: c.ransomDaily, x: 'day', series: [{ key: 'claims', label: t('Claims'), color: 'var(--s1)' }], xTick: fmtDateShort, xTitle: fmtDate, label: t('Ransomware claims per day') });
  hbars(q('#t-groups'), { items: c.ransomGroups });
  hbars(q('#t-countries'), { items: c.ransomCountries.map((x) => ({ name: countryName(x.name), count: x.count })) });
  const mal = c.malwareDaily;
  const colors = ['var(--s1)', 'var(--s2)', 'var(--s3)', 'var(--s4)', 'var(--s5)', 'var(--s6)'];
  stackedColumns(q('#t-mal'), { rows: mal.rows, x: 'day', series: mal.ecosystems.map((e, i) => ({ key: e, label: e === 'other' ? t('Other') : e, color: colors[i % colors.length] })), xTick: fmtDateShort, xTitle: fmtDate, label: t('Malicious packages per day') });
  hbars(q('#t-sources'), { items: topSources });
}
