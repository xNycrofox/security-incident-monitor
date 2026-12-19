// Breaches and data exposures: reported incidents with who was hit and what
// leaked, then catalogued breaches and regulatory disclosures.
import { load, esc, extLink, fmtDate, fmtDateShort, fmtNum, fmtCompact, matcher, debounce, prefs, plural, download, siteRoot } from '../lib.js';
import { breachRow, pagedList, segmented, segHtml, panel, sourceUnavailable, exportButton } from '../common.js';
import { toCsv } from '../cite.js';
import { INCIDENT_COLUMNS, incidentCsvRow } from './archive.js';
import { stackedColumns, hbars, sparkBars } from '../charts.js';
import { t } from '../i18n.js';

const hasFacts = (i) => Boolean(i.breach && (i.breach.affected || i.breach.data.length));

export async function render(main) {
  const [data, incidents, o] = await Promise.all([load('breaches'), load('incidents'), load('overview')]);
  const hibp = data.breaches;
  const filings = data.filings;
  const k = o.kpis;
  const c = o.charts;
  const reported = incidents.filter((i) => i.type === 'breach');
  const related = incidents.filter((i) => i.type !== 'breach' && hasFacts(i));
  const accounts = hibp.reduce((n, b) => n + b.accounts, 0);
  const st = { q: '', scope: prefs.get('breach-scope', 'breach'), sort: prefs.get('breach-sort', 'new') };

  const hibpRow = (b) => `<div class="row plain">
      <div>
        <div class="row-title">${esc(b.title)}${b.domain ? ` <span class="mono muted" style="font-weight:400">${esc(b.domain)}</span>` : ''}</div>
        <div class="row-summary">${esc(b.summary)}</div>
        <div class="chips">${b.data.slice(0, 7).map((d) => `<span class="chip data">${esc(d)}</span>`).join('')}${b.data.length > 7 ? `<span class="chip">+${b.data.length - 7}</span>` : ''}${b.sensitive ? `<span class="chip flag kev">${esc(t('Sensitive'))}</span>` : ''}${b.stealerLog ? `<span class="chip flag high">${esc(t('Stealer logs'))}</span>` : ''}${b.verified ? '' : `<span class="chip">${esc(t('Unverified'))}</span>`}</div>
      </div>
      <div class="row-side"><span><strong>${esc(fmtCompact(b.accounts))}</strong> ${esc(t('accounts'))}</span><span>${esc(t('breached {date}', { date: fmtDate(b.breachDate) }))}</span><span>${esc(t('listed {date}', { date: fmtDate(b.added) }))}</span></div>
    </div>`;

  main.innerHTML = `
    <div class="page-head">
      <span class="kicker">${esc(t('Breaches'))}</span>
      <h1>${esc(t('Breaches and data exposures'))}</h1>
      <p>${esc(t('Organisations that were broken into or left data exposed, as reported by news outlets, researchers and authorities. Where the reports say so, each entry shows who was hit, how many people are affected, what kind of data leaked and how the attackers got in. Figures come from the reports and can change as an investigation goes on.'))}</p>
    </div>
    <div class="kpis">
      <div class="kpi lead"><span class="kpi-label">${esc(t('Breaches reported, 7 days'))}</span><span class="kpi-value">${fmtNum(k.breach7)}</span><span class="kpi-note">${esc(t('{n} in 30 days', { n: fmtNum(k.breach30) }))}</span><span class="kpi-spark" id="b-spark"></span></div>
      <div class="kpi"><span class="kpi-label">${esc(t('People affected, 30 days'))}</span><span class="kpi-value">${esc(fmtCompact(k.affected30))}</span><span class="kpi-note">${esc(t('as stated in {n} incident reports', { n: fmtNum(k.affectedIncidents30) }))}</span></div>
      <div class="kpi"><span class="kpi-label">${esc(t('Other incidents with exposed data'))}</span><span class="kpi-value">${fmtNum(related.length)}</span><span class="kpi-note">${esc(t('ransomware, supply chain and outages'))}</span></div>
      <div class="kpi"><span class="kpi-label">${esc(t('Breaches catalogued, 120 days'))}</span><span class="kpi-value">${fmtNum(hibp.length)}</span><span class="kpi-note">${esc(t('{n} accounts · Have I Been Pwned', { n: fmtCompact(accounts) }))}</span></div>
      <div class="kpi"><span class="kpi-label">${esc(t('SEC incident disclosures'))}</span><span class="kpi-value">${fmtNum(filings.length)}</span><span class="kpi-note">${esc(t('Form 8-K Item 1.05, 120 days'))}</span></div>
    </div>
    <div class="grid cols-2">
      ${panel({ title: t('Breach reports per day'), sub: esc(t('First report date of each breach, last 30 days.')), body: '<div id="b-daily"></div>' })}
      ${panel({ title: t('Largest reported exposures, 30 days'), sub: esc(t('People, customers or accounts affected, as stated in the reports.')), body: '<div id="b-largest"></div>' })}
      ${panel({ title: t('What was exposed, 30 days'), sub: esc(t('Kinds of data named in breach reports.')), body: '<div id="b-data"></div>' })}
      ${panel({ title: t('How attackers got in, 30 days'), sub: esc(t('Entry route named in breach reports, where one is given.')), body: '<div id="b-vectors"></div>' })}
    </div>
    <div class="page-head"><h2>${esc(t('Reported breaches'))}</h2></div>
    <div class="filters" role="group" aria-label="${esc(t('Filter'))}">
      <label class="sr" for="bq">${esc(t('Filter'))}</label>
      <input type="search" id="bq" placeholder="${esc(t('Filter by organisation, data type or keyword'))}" autocomplete="off" spellcheck="false">
      ${segHtml('bscope', [['breach', t('Breaches')], ['all', t('All incidents with exposed data')]], st.scope, t('Scope'))}
      ${segHtml('bsort', [['new', t('Newest')], ['affected', t('Most people affected')], ['coverage', t('Most coverage')]], st.sort, t('Sort'))}
      ${exportButton('bcsv')}
    </div>
    <p class="count-line" id="bcount" aria-live="polite"></p>
    <section class="panel"><div id="blist"></div></section>
    ${panel({
      title: t('Verified breaches'),
      sub: esc(t('Newest additions to Have I Been Pwned, where the leaked data itself was checked. “Listed” is when the data was loaded, which can be long after the breach.')),
      body: hibp.length ? '<div id="hlist"></div>' : sourceUnavailable('Have I Been Pwned'),
      flush: Boolean(hibp.length),
    })}
    ${panel({
      title: t('Material incidents disclosed to the SEC'),
      sub: esc(t('US-listed companies must file Form 8-K Item 1.05 within four business days of deciding a cybersecurity incident is material.')),
      body: filings.length
        ? `<div class="table-wrap"><table><thead><tr><th>${esc(t('Filed'))}</th><th>${esc(t('Company'))}</th><th>${esc(t('Filing'))}</th></tr></thead><tbody>${filings.map((f) => `<tr><td class="nowrap">${esc(fmtDate(f.filed))}</td><td>${esc(f.company)}</td><td>${extLink(f.url, f.form)}</td></tr>`).join('')}</tbody></table></div>`
        : sourceUnavailable('SEC EDGAR'),
    })}`;

  const q = (sel) => main.querySelector(sel);
  sparkBars(q('#b-spark'), { values: o.spark.breaches, days: o.spark.days, color: 'var(--s1)', dayLabel: fmtDateShort, label: t('Breach reports per day') });
  stackedColumns(q('#b-daily'), {
    rows: c.breachDaily, x: 'day', series: [{ key: 'reported', label: t('Breaches reported'), color: 'var(--s1)' }],
    xTick: fmtDateShort, xTitle: fmtDate, label: t('Breach reports per day'),
  });
  hbars(q('#b-largest'), {
    items: c.breachLargest.map((x) => ({ name: x.name, count: x.count, href: `#inc-${x.id}` })),
    format: fmtCompact,
    emptyText: t('No report in this period states a number.'),
  });
  hbars(q('#b-data'), { items: c.breachData.map((x) => ({ name: t(x.name), count: x.count })), valueLabel: t('Incidents') });
  hbars(q('#b-vectors'), {
    items: c.breachVectors.map((x) => ({ name: t(x.name), count: x.count })),
    valueLabel: t('Incidents'),
    emptyText: t('No report in this period names an entry route.'),
  });

  const setItems = pagedList(q('#blist'), breachRow, { pageSize: 40, emptyText: t('No breach reports match.') });
  const sorters = {
    new: (a, b) => (a.lastSeen < b.lastSeen ? 1 : -1),
    affected: (a, b) => (b.breach?.affected?.count || 0) - (a.breach?.affected?.count || 0) || (a.lastSeen < b.lastSeen ? 1 : -1),
    coverage: (a, b) => b.sourceCount - a.sourceCount || (a.lastSeen < b.lastSeen ? 1 : -1),
  };
  let shown = [];
  const apply = () => {
    const match = matcher(st.q);
    const pool = st.scope === 'all' ? [...reported, ...related] : reported;
    const list = pool
      .filter((i) => match(`${i.title} ${i.summary} ${i.breach?.victim || ''} ${(i.breach?.data || []).join(' ')} ${i.entities.join(' ')}`))
      .sort(sorters[st.sort] || sorters.new);
    q('#bcount').textContent = `${plural(list.length, 'incident')} · ${t('reporting window: 30 days')}`;
    shown = list;
    setItems(list);
  };
  q('#bcsv').addEventListener('click', async () => {
    const root = siteRoot(await load('meta'));
    download('pwnorama-breaches.csv', toCsv(INCIDENT_COLUMNS, shown.map((i) => incidentCsvRow(i, root))), 'text/csv');
  });
  q('#bq').addEventListener('input', debounce((e) => {
    st.q = e.target.value;
    apply();
  }));
  segmented(q('#bscope'), (v) => {
    st.scope = v;
    prefs.set('breach-scope', v);
    apply();
  });
  segmented(q('#bsort'), (v) => {
    st.sort = v;
    prefs.set('breach-sort', v);
    apply();
  });
  apply();
  if (hibp.length) pagedList(q('#hlist'), hibpRow, { pageSize: 20 })(hibp);
}
