import { load, esc, fmtDate, fmtNum, fmtCompact, fmtMonth, matcher, debounce, download, siteRoot, typeChip, plural, TYPE_LABEL } from '../lib.js';
import { pagedList, exportButton, affectedLabel } from '../common.js';
import { incidentUrl, toCsv } from '../cite.js';
import { t } from '../i18n.js';

function row(r) {
  const chips = [typeChip(r.type)];
  if (r.breach?.affected) chips.push(`<span class="chip accent">${esc(fmtCompact(r.breach.affected.count))} ${esc(affectedLabel(r.breach.affected.unit))}</span>`);
  for (const c of r.cves.slice(0, 3)) chips.push(`<span class="chip mono">${esc(c)}</span>`);
  if (r.cves.length > 3) chips.push(`<span class="chip">+${r.cves.length - 3}</span>`);
  return `<a class="row plain" href="#inc-${esc(r.id)}">
    <div>
      <div class="row-title">${esc(r.title)}</div>
      ${r.summary ? `<div class="row-summary">${esc(r.summary)}</div>` : ''}
      <div class="chips">${chips.join('')}</div>
    </div>
    <div class="row-side"><span><strong>${plural(r.sourceCount, 'source')}</strong></span><span>${esc(fmtDate(r.firstSeen))}</span><span class="mono">${esc(r.id)}</span></div>
  </a>`;
}

/** Columns shared by every incident export. */
export const INCIDENT_COLUMNS = ['id', 'title', 'type', 'first_report', 'latest_report', 'sources', 'reports', 'cves', 'organisation', 'affected_count', 'affected_unit', 'data_exposed', 'record_url'];
export const incidentCsvRow = (i, root) => [
  i.id, i.title, i.type, i.firstSeen, i.lastSeen, i.sourceCount, i.reportCount, i.cves.join(' '),
  i.breach?.victim || '', i.breach?.affected?.count ?? '', i.breach?.affected?.unit || '', (i.breach?.data || []).join('; '), incidentUrl(root, i.id),
];

export async function render(main, { month = null } = {}) {
  const [meta, index] = await Promise.all([load('meta'), load('archive/index').catch(() => null)]);
  if (!index || !index.months.length) {
    main.innerHTML = `<div class="page-head"><h1>${esc(t('Archive'))}</h1><p>${esc(t('The archive is empty. It fills with the first collector run.'))}</p></div>`;
    return;
  }
  const months = index.months.map((m) => m.month).sort().reverse();
  const current = months.includes(month) ? month : months[0];
  const records = Object.values(await load(`archive/incidents/${current}`))
    .filter((r) => !r.mergedInto)
    .sort((a, b) => (a.firstSeen < b.firstSeen ? 1 : -1));

  main.innerHTML = `
    <div class="page-head">
      <h1>${esc(t('Archive'))}</h1>
      <p>${esc(t('Every incident recorded so far: {n} in total. Records stay here after they leave the 30-day dashboard, keep their address and can be cited.', { n: fmtNum(index.total) }))} <a href="#about">${esc(t('How to cite'))}</a></p>
    </div>
    <div class="filters" role="group" aria-label="${esc(t('Filter'))}">
      <label class="sr" for="amonth">${esc(t('Month'))}</label>
      <select id="amonth">${months.map((m) => `<option value="${m}"${m === current ? ' selected' : ''}>${esc(fmtMonth(m, true))} (${index.months.find((x) => x.month === m).count})</option>`).join('')}</select>
      <label class="sr" for="aq">${esc(t('Filter'))}</label>
      <input type="search" id="aq" placeholder="${esc(t('Filter by organisation, product, CVE or keyword'))}" autocomplete="off" spellcheck="false">
      ${exportButton('acsv')}
    </div>
    <p class="count-line" id="acount" aria-live="polite"></p>
    <section class="panel"><div id="alist"></div></section>
    <p class="note">${esc(t('Months are filed by the day a record was first written. The same data is available as plain pages and as JSON.'))} <a href="incident/">${esc(t('Archive as plain pages'))}</a> · <a href="data/archive/incidents/${current}.json">${current}.json</a></p>`;

  const setItems = pagedList(main.querySelector('#alist'), row, { pageSize: 50 });
  let shown = records;
  const apply = (q = '') => {
    const match = matcher(q);
    shown = records.filter((r) => match(`${r.id} ${r.title} ${r.summary} ${r.entities.join(' ')} ${r.cves.join(' ')} ${r.breach?.victim || ''} ${TYPE_LABEL[r.type] || ''}`));
    setItems(shown);
    main.querySelector('#acount').textContent = t('{n} of {total} shown', { n: fmtNum(shown.length), total: fmtNum(records.length) });
  };
  main.querySelector('#aq').addEventListener('input', debounce((e) => apply(e.target.value)));
  main.querySelector('#amonth').addEventListener('change', (e) => {
    location.hash = `#archive-${e.target.value}`;
  });
  main.querySelector('#acsv').addEventListener('click', () => {
    const root = siteRoot(meta);
    download(`pwnorama-incidents-${current}.csv`, toCsv(INCIDENT_COLUMNS, shown.map((r) => incidentCsvRow(r, root))), 'text/csv');
  });
  apply();
}
