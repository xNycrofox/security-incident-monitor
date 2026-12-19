import {
  load, esc, safeUrl, fmtNum, fmtCompact, fmtDateShort, fmtDate, fmtDateTime, fmtMonth, fmtTime, dueLabel, srcName,
  TYPE_LABEL, SEV_LABEL, INCIDENT_TYPES,
} from '../lib.js';
import { vulnRow, incidentRow, breachRow, panel } from '../common.js';
import { stackedColumns, hbars, segmentBar, sparkBars } from '../charts.js';
import { t } from '../i18n.js';

function delta(current, previous, comparable = true) {
  if (!comparable || !previous) return '';
  const diff = current - previous;
  if (diff === 0) return esc(t('same as the week before'));
  const p = Math.round((Math.abs(diff) / previous) * 100);
  // More incidents or exploited flaws is bad news, so "up" is styled as a warning.
  return `<span class="delta ${diff > 0 ? 'up' : 'down'}">${diff > 0 ? '▲' : '▼'} ${p}%</span> ${esc(t('vs. previous 7 days'))}`;
}

// Labels are English keys; views translate them when they build a chart.
export const SEVERITY_SERIES = [
  { key: 'critical', label: 'Critical', color: 'var(--crit)' },
  { key: 'high', label: 'High', color: 'var(--high)' },
  { key: 'medium', label: 'Medium', color: 'var(--med)' },
  { key: 'low', label: 'Low', color: 'var(--low)' },
  { key: 'unknown', label: 'Not scored yet', color: 'var(--line-2)' },
];
export const TYPE_COLORS = {
  breach: 'var(--s1)', exploitation: 'var(--s2)', fraud: 'var(--s3)', malware: 'var(--s4)',
  espionage: 'var(--s5)', disruption: 'var(--s6)', 'supply-chain': 'var(--s7)', ransomware: 'var(--s8)',
};
// Stacking order follows the fixed palette order so adjacent segments stay distinguishable.
export const TYPE_ORDER = ['breach', 'exploitation', 'fraud', 'malware', 'espionage', 'disruption', 'supply-chain', 'ransomware'];

function wireList(items) {
  const out = [];
  let day = '';
  for (const a of items) {
    const d = a.date.slice(0, 10);
    if (d !== day) {
      day = d;
      out.push(`<li><span class="w-day">${esc(fmtDate(d))}</span></li>`);
    }
    out.push(`<li>
      <time datetime="${esc(a.date)}">${esc(fmtTime(a.date))}</time>
      <span class="w-src" title="${esc(srcName(a.src))}">${esc(srcName(a.src))}</span>
      <a href="${safeUrl(a.url)}" target="_blank" rel="noopener noreferrer"><span class="w-tag t-${esc(a.type)}" title="${esc(TYPE_LABEL[a.type] || '')}"></span>${esc(a.title)}</a>
    </li>`);
  }
  return `<ul class="wire">${out.join('')}</ul>`;
}

export async function render(main) {
  const [o, meta] = await Promise.all([load('overview'), load('meta')]);
  const k = o.kpis;
  const twoWeeks = k.cveDays >= 14;
  const sp = o.spark;

  const tiles = [
    {
      href: '#breaches', lead: true, label: t('Breaches reported, 7 days'), value: fmtNum(k.breach7),
      note: esc(t('{n} in 30 days', { n: fmtNum(k.breach30) })), spark: sp.breaches, color: 'var(--s1)',
    },
    {
      href: '#breaches', label: t('People affected, 30 days'), value: esc(fmtCompact(k.affected30)),
      note: esc(t('as stated in {n} incident reports', { n: fmtNum(k.affectedIncidents30) })),
    },
    {
      href: '#incidents', label: t('Incidents reported, 7 days'), value: fmtNum(k.incidents7),
      note: delta(k.incidents7, k.incidentsPrev7) || esc(t('all types, merged across sources')), spark: sp.incidents, color: 'var(--ink-3)',
    },
    {
      href: '#exploited', label: t('Newly confirmed exploited, 7 days'), value: fmtNum(k.kev7),
      note: esc(t('{a} in 30 days · {b} in catalogue', { a: fmtNum(k.kev30), b: fmtNum(k.kevTotal) })), spark: sp.kev, color: 'var(--s2)',
    },
    {
      href: '#vulnerabilities', label: t('Critical CVEs published, 7 days'), value: fmtNum(k.crit7),
      note: delta(k.crit7, k.critPrev7, twoWeeks) || esc(t('{n} CVEs in total', { n: fmtNum(k.cve7) })), spark: sp.crit, color: 'var(--crit)',
    },
    {
      href: '#trends', label: t('All CVEs published, 7 days'), value: fmtNum(k.cve7),
      note: delta(k.cve7, k.cvePrev7, twoWeeks), spark: sp.cve, color: 'var(--ink-3)',
    },
    {
      href: '#ransomware', label: t('Ransomware victim claims, 7 days'), value: fmtNum(k.ransom7),
      note: delta(k.ransom7, k.ransomPrev7) || esc(t('posted on leak sites')), spark: sp.ransom, color: 'var(--s8)',
    },
    {
      href: '#supply-chain', label: t('Malicious packages reported, 7 days'), value: fmtNum(k.malware7),
      note: delta(k.malware7, k.malwarePrev7), spark: sp.malware, color: 'var(--s7)',
    },
  ];
  const kpis = tiles
    .map(
      (x, i) => `<a class="kpi${x.lead ? ' lead' : ''}" href="${x.href}">
        <span class="kpi-label">${esc(x.label)}</span>
        <span class="kpi-value">${x.value}</span>
        <span class="kpi-note">${x.note || '&nbsp;'}</span>
        ${x.spark ? `<span class="kpi-spark" data-spark="${i}"></span>` : ''}
      </a>`,
    )
    .join('');

  const due = o.dueSoon.length
    ? `<div class="table-wrap"><table><thead><tr><th>${esc(t('Deadline'))}</th><th>${esc(t('Vulnerability'))}</th></tr></thead><tbody>${o.dueSoon
        .slice(0, 8)
        .map(
          (r) => `<tr><td class="nowrap"><strong>${esc(fmtDateShort(r.kd))}</strong><br><span class="muted">${esc(dueLabel(r.kd))}</span></td>
          <td><a href="#${esc(r.id.toLowerCase())}">${esc(r.t)}</a><br><span class="mono muted">${esc(r.id)}</span></td></tr>`,
        )
        .join('')}</tbody></table></div>`
    : `<p class="empty">${esc(t('No CISA remediation deadlines in the next three weeks.'))}</p>`;

  const c = meta.counts;
  main.innerHTML = `
    <div class="page-head">
      <span class="kicker">${esc(t('Security incident monitor'))}</span>
      <h1>${esc(t('Who got breached and what is being attacked'))}</h1>
      <p>${esc(t('Breaches, data exposures, exploited vulnerabilities, ransomware claims and malicious packages from {n} public sources, cross-referenced and ranked. Every entry opens a detail page with impact, affected data or products and links to the original reports.', { n: fmtNum(c.sources) }))}</p>
    </div>
    <div class="sysbar" aria-label="${esc(t('Snapshot status'))}">
      <span class="live"><span class="dot"></span>${esc(t('Snapshot'))}<b>${esc(fmtDateTime(meta.generatedAt))}</b></span>
      <span>${esc(t('Sources reached'))}<b>${fmtNum(c.sourcesOk)}/${fmtNum(c.sources)}</b></span>
      <span>${esc(t('Reports read'))}<b>${fmtNum(c.articles)}</b></span>
      <span>${esc(t('Incidents'))}<b>${fmtNum(c.incidents)}</b></span>
      <span>${esc(t('Vulnerabilities tracked'))}<b>${fmtNum(c.vulns)}</b></span>
    </div>
    <div class="kpis k8">${kpis}</div>
    <div class="grid split">
      ${panel({
        title: t('Breach board'),
        sub: esc(t('Latest reported breaches and data exposures: who was hit, how many people are affected and what leaked, as far as the reports say.')),
        more: `<a class="more" href="#breaches">${esc(t('All breaches'))}</a>`,
        body: o.breaches.length
          ? `<div class="rows">${o.breaches.slice(0, 10).map(breachRow).join('')}</div>`
          : `<p class="empty" style="padding:8px 14px 12px">${esc(t('No breach reports in this snapshot.'))}</p>`,
        flush: true,
      })}
      <div class="stack">
        ${panel({ title: t('Incident mix, 7 days'), sub: esc(t('Incidents by type, each counted once however many outlets reported it.')), body: '<div id="c-mix"></div>' })}
        ${panel({ title: t('Largest reported exposures, 30 days'), sub: esc(t('People, customers or accounts affected, as stated in the reports.')), body: '<div id="c-largest"></div>' })}
        ${panel({ title: t('What was exposed, 30 days'), sub: esc(t('Kinds of data named in breach reports.')), body: '<div id="c-data"></div>' })}
      </div>
    </div>
    <div class="grid split">
      <div class="stack">
        ${panel({
          title: t('Hottest vulnerabilities'),
          sub: esc(t('Ranked by heat: confirmed exploitation, exploit availability, predicted exploitation, current reporting and severity.')),
          more: `<a class="more" href="#vulnerabilities">${esc(t('All vulnerabilities'))}</a>`,
          body: `<div class="rows">${o.hot.slice(0, 8).map(vulnRow).join('')}</div>`,
          flush: true,
        })}
        ${panel({
          title: t('Latest incidents'),
          sub: esc(t('Reports about the same event are merged; more sources means wider coverage.')),
          more: `<a class="more" href="#incidents">${esc(t('All incidents'))}</a>`,
          body: o.incidents.length
            ? `<div class="rows">${o.incidents.slice(0, 7).map(incidentRow).join('')}</div>`
            : `<p class="empty" style="padding:8px 14px 12px">${esc(t('No incident reports in this snapshot.'))}</p>`,
          flush: true,
        })}
      </div>
      <div class="stack">
        ${panel({
          title: t('Wire'),
          sub: esc(t('Newest reports from all sources, times in UTC.')),
          more: `<a class="more" href="#news">${esc(t('All news'))}</a>`,
          body: o.wire.length ? wireList(o.wire) : `<p class="empty" style="padding:8px 14px 12px">${esc(t('No data for this period yet.'))}</p>`,
          flush: true,
        })}
        ${panel({
          title: t('Newly confirmed as exploited'),
          sub: esc(t('Latest additions to the CISA Known Exploited Vulnerabilities catalogue.')),
          more: `<a class="more" href="#exploited">${esc(t('All exploited'))}</a>`,
          body: `<div class="rows">${o.newKev.slice(0, 5).map(vulnRow).join('')}</div>`,
          flush: true,
        })}
      </div>
    </div>
    <div class="grid cols-3">
      ${panel({ title: t('Incidents per day by type'), sub: esc(t('First report date of each incident, last 30 days.')), body: '<div id="c-inc"></div>' })}
      ${panel({ title: t('Breach reports per day'), sub: esc(t('First report date of each breach, last 30 days.')), body: '<div id="c-breach"></div>' })}
      ${panel({ title: t('How attackers got in, 30 days'), sub: esc(t('Entry route named in breach reports, where one is given.')), body: '<div id="c-vectors"></div>' })}
      ${panel({ title: t('CVEs published per day'), sub: esc(t('By CVSS severity. Days without a complete record set are left out.')), body: '<div id="c-cve"></div>' })}
      ${panel({ title: t('Tracked vulnerabilities by severity'), sub: esc(t('The {n} vulnerabilities followed here: exploited, critical or in the news.', { n: fmtNum(c.vulns) })), body: '<div id="c-sev"></div>' })}
      ${panel({ title: t('Predicted exploitation'), sub: esc(t('Tracked vulnerabilities by EPSS: probability of exploitation in the next 30 days.')), body: '<div id="c-epss"></div>' })}
      ${panel({ title: t('Exploit availability'), sub: esc(t('Tracked vulnerabilities with confirmed exploitation or public exploit code.')), body: '<div id="c-exploits"></div>' })}
      ${panel({ title: t('Vendors with most newly exploited flaws'), sub: esc(t('CISA KEV additions in the last 90 days.')), body: '<div id="c-vendors"></div>' })}
      ${panel({ title: t('Additions to the exploited catalogue per month'), sub: esc(t('CISA KEV, last 24 months.')), body: '<div id="c-kev"></div>' })}
      ${panel({ title: t('Most active sources, 7 days'), sub: esc(t('Reports and advisories read per source.')), body: '<div id="c-sources"></div>' })}
      ${panel({ cls: 'span-2', title: t('Remediation deadlines'), sub: esc(t('Dates by which US federal agencies must fix these exploited flaws. A useful priority signal for everyone else.')), body: due })}
    </div>
    <p class="note">${esc(t('Data generated {date}.', { date: fmtDate(o.generatedAt) }))} <a href="#trends">${esc(t('More charts in Trends'))}</a> · <a href="#sources">${esc(t('How this is collected'))}</a></p>`;

  const q = (sel) => main.querySelector(sel);
  for (const el of main.querySelectorAll('[data-spark]')) {
    const x = tiles[Number(el.dataset.spark)];
    sparkBars(el, { values: x.spark, days: sp.days, color: x.color, dayLabel: fmtDateShort, label: t('{label}: last 14 days', { label: x.label }) });
  }

  hbars(q('#c-mix'), {
    items: o.charts.typeMix7.map((x) => ({ name: TYPE_LABEL[x.type] || x.type, count: x.count, color: TYPE_COLORS[x.type], href: '#incidents' })),
    valueLabel: t('Incidents'),
  });
  hbars(q('#c-largest'), {
    items: o.charts.breachLargest.map((x) => ({ name: x.name, count: x.count, href: `#inc-${x.id}` })),
    format: fmtCompact,
    emptyText: t('No report in this period states a number.'),
  });
  hbars(q('#c-data'), { items: o.charts.breachData.map((x) => ({ name: t(x.name), count: x.count })), valueLabel: t('Incidents') });
  hbars(q('#c-vectors'), {
    items: o.charts.breachVectors.map((x) => ({ name: t(x.name), count: x.count })),
    valueLabel: t('Incidents'),
    emptyText: t('No report in this period names an entry route.'),
  });

  const inc = o.charts.incidentDaily;
  stackedColumns(q('#c-inc'), {
    rows: inc.rows,
    x: 'day',
    series: TYPE_ORDER.filter((type) => inc.types.includes(type) && INCIDENT_TYPES.includes(type)).map((type) => ({ key: type, label: TYPE_LABEL[type], color: TYPE_COLORS[type] })),
    xTick: fmtDateShort,
    xTitle: fmtDate,
    label: t('Incidents per day by type'),
  });
  stackedColumns(q('#c-breach'), {
    rows: o.charts.breachDaily,
    x: 'day',
    series: [{ key: 'reported', label: t('Breaches reported'), color: 'var(--s1)' }],
    xTick: fmtDateShort,
    xTitle: fmtDate,
    label: t('Breach reports per day'),
  });
  stackedColumns(q('#c-cve'), {
    rows: o.charts.cveDaily,
    x: 'day',
    series: SEVERITY_SERIES.map((s) => ({ ...s, label: t(s.label) })),
    xTick: fmtDateShort,
    xTitle: fmtDate,
    label: t('CVEs published per day by severity'),
  });

  const d = o.dist;
  segmentBar(q('#c-sev'), {
    segments: SEVERITY_SERIES.map((s) => ({ label: s.key === 'unknown' ? t(s.label) : SEV_LABEL[s.key], value: d.severity[s.key] || 0, color: s.color })),
    label: t('Tracked vulnerabilities by severity'),
  });
  // One hue, light to dark: the buckets are ordered by probability.
  const epssLabels = [t('below 1%'), '1–10%', '10–50%', '50–90%', t('90% and above')];
  const epssSteps = [30, 45, 60, 80, 100];
  hbars(q('#c-epss'), {
    items: d.epss.map((count, i) => ({ name: epssLabels[i], count, color: `color-mix(in srgb, var(--s1) ${epssSteps[i]}%, var(--surface))` })),
    valueLabel: t('Vulnerabilities'),
  });
  hbars(q('#c-exploits'), {
    items: [
      { name: t('Confirmed exploited'), count: d.exploited },
      { name: t('Public PoC'), count: d.exploits.poc },
      { name: t('Nuclei template'), count: d.exploits.nuclei },
      { name: t('Metasploit module'), count: d.exploits.metasploit },
      { name: t('Exploit-DB entry'), count: d.exploits.exploitdb },
      { name: t('Used by ransomware'), count: d.ransomwareUse },
    ],
    valueLabel: t('Vulnerabilities'),
  });
  hbars(q('#c-vendors'), { items: o.charts.kevVendors.slice(0, 10), valueLabel: t('Added to KEV') });
  stackedColumns(q('#c-kev'), {
    rows: o.charts.kevMonthly,
    x: 'month',
    series: [{ key: 'added', label: t('Added to KEV'), color: 'var(--s1)' }],
    xTick: (m) => fmtMonth(m),
    xTitle: (m) => fmtMonth(m, true),
    xHeader: t('Month'),
    label: t('KEV additions per month'),
  });
  hbars(q('#c-sources'), {
    items: o.charts.sourceActivity.slice(0, 10).map((x) => ({ name: srcName(x.name), count: x.count })),
    valueLabel: t('Reports'),
  });
}
