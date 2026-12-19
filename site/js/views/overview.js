import { load, esc, fmtNum, fmtDateShort, fmtDate, dueLabel, TYPE_LABEL, INCIDENT_TYPES } from '../lib.js';
import { vulnRow, incidentRow, panel } from '../common.js';
import { stackedColumns, hbars } from '../charts.js';

function delta(current, previous, comparable = true) {
  if (!comparable || previous === 0) return '';
  const diff = current - previous;
  if (diff === 0) return 'same as the week before';
  const p = Math.round((Math.abs(diff) / previous) * 100);
  // More incidents or exploited flaws is bad news, so "up" is styled as a warning.
  return `<span class="delta ${diff > 0 ? 'up' : 'down'}">${diff > 0 ? '▲' : '▼'} ${p}%</span> vs. previous 7 days`;
}

const kpi = (href, label, value, note) => `
  <a class="kpi" href="${href}">
    <span class="kpi-label">${esc(label)}</span>
    <span class="kpi-value">${value}</span>
    <span class="kpi-note">${note || '&nbsp;'}</span>
  </a>`;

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

export async function render(main) {
  const [o, meta] = await Promise.all([load('overview'), load('meta')]);
  const k = o.kpis;
  const twoWeeks = k.cveDays >= 14;

  const kpis = [
    kpi('#incidents', 'Incidents reported, 7 days', fmtNum(k.incidents7), delta(k.incidents7, k.incidentsPrev7, k.incidentsPrev7 > 0)),
    kpi('#exploited', 'Newly confirmed exploited, 7 days', fmtNum(k.kev7), `${fmtNum(k.kev30)} in 30 days · ${fmtNum(k.kevTotal)} in catalogue`),
    kpi('#vulnerabilities', 'Critical CVEs published, 7 days', fmtNum(k.crit7), delta(k.crit7, k.critPrev7, twoWeeks) || `${fmtNum(k.cve7)} CVEs in total`),
    kpi('#trends', 'All CVEs published, 7 days', fmtNum(k.cve7), delta(k.cve7, k.cvePrev7, twoWeeks)),
    kpi('#ransomware', 'Ransomware victim claims, 7 days', fmtNum(k.ransom7), delta(k.ransom7, k.ransomPrev7, k.ransomPrev7 > 0)),
    kpi('#supply-chain', 'Malicious packages reported, 7 days', fmtNum(k.malware7), delta(k.malware7, k.malwarePrev7, k.malwarePrev7 > 0)),
  ].join('');

  const due = o.dueSoon.length
    ? `<div class="table-wrap"><table><thead><tr><th>Deadline</th><th>Vulnerability</th></tr></thead><tbody>${o.dueSoon
        .slice(0, 9)
        .map(
          (r) => `<tr><td style="white-space:nowrap"><strong>${esc(fmtDateShort(r.kd))}</strong><br><span class="muted">${esc(dueLabel(r.kd))}</span></td>
          <td><a href="#${esc(r.id.toLowerCase())}">${esc(r.t)}</a><br><span class="mono muted">${esc(r.id)}</span></td></tr>`,
        )
        .join('')}</tbody></table></div>`
    : '<p class="empty">No CISA remediation deadlines in the next three weeks.</p>';

  main.innerHTML = `
    <div class="page-head">
      <h1>What is being attacked right now</h1>
      <p>Exploited vulnerabilities, incidents, ransomware claims and malicious packages from ${fmtNum(meta.counts.sources)} public sources, cross-referenced and ranked. Every entry opens a detail page with impact, affected products and what to do.</p>
    </div>
    <div class="kpis">${kpis}</div>
    <div class="grid split">
      <div class="stack">
        ${panel({
          title: 'Hottest vulnerabilities',
          sub: 'Ranked by heat: confirmed exploitation, exploit availability, predicted exploitation, current reporting and severity.',
          more: '<a class="more" href="#vulnerabilities">All vulnerabilities</a>',
          body: `<div class="rows">${o.hot.slice(0, 10).map(vulnRow).join('')}</div>`,
          flush: true,
        })}
        ${panel({
          title: 'CVEs published per day',
          sub: 'By CVSS severity. Days without a complete record set are left out.',
          body: '<div id="c-cve"></div>',
        })}
      </div>
      <div class="stack">
        ${panel({
          title: 'Latest incidents',
          sub: 'Reports about the same event are merged; more sources means wider coverage.',
          more: '<a class="more" href="#incidents">All incidents</a>',
          body: o.incidents.length
            ? `<div class="rows">${o.incidents.slice(0, 8).map(incidentRow).join('')}</div>`
            : '<p class="empty" style="padding:8px 16px 12px">No incident reports in this snapshot. News feeds could not be reached on the last run; see <a href="#sources">Sources</a>.</p>',
          flush: true,
        })}
        ${panel({
          title: 'Newly confirmed as exploited',
          sub: 'Latest additions to the CISA Known Exploited Vulnerabilities catalogue.',
          more: '<a class="more" href="#exploited">All exploited</a>',
          body: `<div class="rows">${o.newKev.slice(0, 6).map(vulnRow).join('')}</div>`,
          flush: true,
        })}
      </div>
    </div>
    <div class="grid cols-2">
      ${panel({ title: 'Remediation deadlines', sub: 'Dates by which US federal agencies must fix these exploited flaws. A useful priority signal for everyone else.', body: due })}
      ${panel({ title: 'Incidents per day by type', sub: 'First report date of each incident, last 30 days.', body: '<div id="c-inc"></div>' })}
      ${panel({ title: 'Vendors with most newly exploited flaws', sub: 'CISA KEV additions in the last 90 days.', body: '<div id="c-vendors"></div>' })}
      ${panel({ title: 'Additions to the exploited catalogue per month', sub: 'CISA KEV, last 24 months.', body: '<div id="c-kev"></div>' })}
    </div>
    <p class="note">Data generated ${esc(fmtDate(o.generatedAt))}. <a href="#trends">More charts in Trends</a> · <a href="#sources">How this is collected</a></p>`;

  stackedColumns(main.querySelector('#c-cve'), {
    rows: o.charts.cveDaily,
    x: 'day',
    series: SEVERITY_SERIES,
    xTick: fmtDateShort,
    xTitle: fmtDate,
    label: 'CVEs published per day by severity',
  });
  const inc = o.charts.incidentDaily;
  stackedColumns(main.querySelector('#c-inc'), {
    rows: inc.rows,
    x: 'day',
    series: TYPE_ORDER.filter((t) => inc.types.includes(t) && INCIDENT_TYPES.includes(t)).map((t) => ({ key: t, label: TYPE_LABEL[t], color: TYPE_COLORS[t] })),
    xTick: fmtDateShort,
    xTitle: fmtDate,
    label: 'Incidents per day by type',
  });
  hbars(main.querySelector('#c-vendors'), { items: o.charts.kevVendors.slice(0, 10) });
  stackedColumns(main.querySelector('#c-kev'), {
    rows: o.charts.kevMonthly,
    x: 'month',
    series: [{ key: 'added', label: 'Added to KEV', color: 'var(--s1)' }],
    xTick: (m) => new Intl.DateTimeFormat('en-GB', { month: 'short', year: '2-digit', timeZone: 'UTC' }).format(Date.parse(`${m}-01T00:00:00Z`)),
    xTitle: (m) => new Intl.DateTimeFormat('en-GB', { month: 'long', year: 'numeric', timeZone: 'UTC' }).format(Date.parse(`${m}-01T00:00:00Z`)),
    xHeader: 'Month',
    label: 'KEV additions per month',
  });
}
