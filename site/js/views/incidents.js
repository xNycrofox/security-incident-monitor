import {
  load, shardOf, esc, extLink, fmtDate, fmtDateTime, fmtNum, fmtCompact, ago, daysSince, matcher, debounce, prefs, srcName, typeChip,
  plural, TYPE_LABEL, INCIDENT_TYPES, loadArchived, siteRoot, download,
} from '../lib.js';
import { incidentRow, vulnRow, pagedList, segmented, segHtml, panel, affectedLabel, citeBlock, exportButton } from '../common.js';
import { citeIncident, reportsBibtex, reportsRis, toCsv } from '../cite.js';
import { INCIDENT_COLUMNS, incidentCsvRow } from './archive.js';
import { t } from '../i18n.js';

// Labels stay in English here and are translated where the options are rendered.
const SORTS = {
  score: ['Most significant', (a, b) => b.score - a.score],
  recent: ['Latest update', (a, b) => (a.lastSeen < b.lastSeen ? 1 : -1)],
  first: ['Newest first report', (a, b) => (a.firstSeen < b.firstSeen ? 1 : -1)],
  sources: ['Most sources', (a, b) => b.sourceCount - a.sourceCount || b.score - a.score],
};
// The capture closest to the day of publication, if the Wayback Machine has one.
const wayback = (it) => `https://web.archive.org/web/${it.date.slice(0, 10).replace(/-/g, '')}/${it.url}`;

const DEFAULTS = { q: '', type: 'incidents', range: '14', sort: 'score', multi: false, cve: false };

export async function render(main, { query = null } = {}) {
  const all = await load('incidents');
  const st = { ...DEFAULTS, ...prefs.get('incidents', {}) };
  if (query !== null) {
    st.q = query;
    st.type = 'all';
    st.range = 'all';
  }

  const typeCounts = new Map();
  for (const i of all) typeCounts.set(i.type, (typeCounts.get(i.type) || 0) + 1);
  const typeOptions = [
    ['incidents', t('All incident types')],
    ...INCIDENT_TYPES.filter((type) => typeCounts.has(type)).map((type) => [type, `${TYPE_LABEL[type]} (${typeCounts.get(type)})`]),
    ...['vulnerability', 'law-enforcement', 'policy', 'other'].filter((type) => typeCounts.has(type)).map((type) => [type, `${TYPE_LABEL[type]} (${typeCounts.get(type)})`]),
    ['all', t('Everything')],
  ];
  const toggle = (id, label, on) => `<button type="button" class="toggle" id="${id}" aria-pressed="${on}">${esc(label)}</button>`;

  main.innerHTML = `
    <div class="page-head">
      <h1>${t('Incidents')}</h1>
      <p>${t('Breaches, ransomware attacks, supply-chain compromises, exploitation campaigns and other events. Reports from different outlets about the same event are merged into one entry, so the number of sources shows how widely it is covered.')}</p>
    </div>
    <div class="filters" role="group" aria-label="${esc(t('Filter'))}">
      <label class="sr" for="iq">${t('Filter')}</label>
      <input type="search" id="iq" placeholder="${esc(t('Filter by organisation, product, CVE or keyword'))}" value="${esc(st.q)}" autocomplete="off" spellcheck="false">
      <label class="sr" for="itype">${t('Type')}</label>
      <select id="itype">${typeOptions.map(([v, label]) => `<option value="${esc(v)}"${v === st.type ? ' selected' : ''}>${esc(label)}</option>`).join('')}</select>
      <label class="sr" for="isort">${t('Sort by')}</label>
      <select id="isort">${Object.entries(SORTS).map(([k, [label]]) => `<option value="${k}"${k === st.sort ? ' selected' : ''}>${esc(t('Sort: {by}', { by: t(label) }))}</option>`).join('')}</select>
    </div>
    <div class="filters">
      ${segHtml('irange', [['2', t('{n} hours', { n: 48 })], ['7', t('{n} days', { n: 7 })], ['14', t('{n} days', { n: 14 })], ['all', t('{n} days', { n: 30 })]], st.range, t('Updated within'))}
      ${toggle('i-multi', t('Reported by 2+ sources'), st.multi)}
      ${toggle('i-cve', t('Linked to a CVE'), st.cve)}
      ${exportButton('icsv')}
    </div>
    <p class="count-line" id="icount" aria-live="polite"></p>
    <section class="panel"><div id="ilist"></div></section>
    <p class="note">${t('Types are assigned by keyword rules and clustering is automatic, so an entry can be misfiled or two events can be merged. The linked reports are the ground truth.')} ${t('Incidents older than 30 days are in the archive.')} <a href="#archive">${t('Archive')}</a></p>`;

  const setItems = pagedList(main.querySelector('#ilist'), incidentRow, {
    pageSize: 40,
    emptyText: all.length ? t('Nothing matches these filters.') : t('No incident reports in this snapshot. News feeds could not be reached on the last run.'),
  });
  const countEl = main.querySelector('#icount');
  let shown = [];
  main.querySelector('#icsv').addEventListener('click', async () => {
    const root = siteRoot(await load('meta'));
    download('pwnorama-incidents.csv', toCsv(INCIDENT_COLUMNS, shown.map((i) => incidentCsvRow(i, root))), 'text/csv');
  });

  const apply = () => {
    const match = matcher(st.q);
    const days = st.range === 'all' ? Infinity : Number(st.range);
    const out = all.filter((i) => {
      if (st.type === 'incidents' ? !INCIDENT_TYPES.includes(i.type) : st.type !== 'all' && i.type !== st.type) return false;
      if (st.multi && i.sourceCount < 2) return false;
      if (st.cve && !i.cves.length) return false;
      if (days !== Infinity && daysSince(i.lastSeen) > days) return false;
      return match(`${i.title} ${i.summary} ${i.entities.join(' ')} ${i.cves.join(' ')} ${i.srcs.map(srcName).join(' ')}`);
    });
    out.sort(SORTS[st.sort][1]);
    shown = out;
    setItems(out);
    countEl.textContent = t('{n} of {total} shown', { n: fmtNum(out.length), total: fmtNum(all.length) });
    const { q, ...persist } = st;
    prefs.set('incidents', persist);
  };

  main.querySelector('#iq').addEventListener('input', debounce((e) => {
    st.q = e.target.value;
    apply();
  }));
  main.querySelector('#itype').addEventListener('change', (e) => {
    st.type = e.target.value;
    apply();
  });
  main.querySelector('#isort').addEventListener('change', (e) => {
    st.sort = e.target.value;
    apply();
  });
  segmented(main.querySelector('#irange'), (v) => {
    st.range = v;
    apply();
  });
  for (const [id, field] of [['i-multi', 'multi'], ['i-cve', 'cve']]) {
    const btn = main.querySelector(`#${id}`);
    btn.addEventListener('click', () => {
      st[field] = !st[field];
      btn.setAttribute('aria-pressed', String(st[field]));
      apply();
    });
  }
  apply();
}

export async function renderDetail(main, { id }) {
  const meta = await load('meta');
  let inc;
  try {
    inc = (await load(`d/i-${shardOf(id, meta.shards)}`))[id];
  } catch {
    inc = null;
  }
  // The archive knows the record's revision, and still has it after it left the live window.
  const kept = await loadArchived(id).catch(() => null);
  if (!inc && kept?.alias) {
    location.replace(`#inc-${kept.alias}`);
    return;
  }
  const fromArchive = !inc && Boolean(kept);
  if (fromArchive) inc = kept.record;
  if (!inc) {
    main.innerHTML = `
      <div class="page-head">
        <p class="crumbs"><a href="#incidents">${t('Incidents')}</a></p>
        <h1>${t('No incident with this id')}</h1>
        <p>${t('The address may be mistyped. Every incident ever recorded is listed in the archive.')}</p>
      </div>
      <p><a href="#incidents">${t('Back to all incidents')}</a> · <a href="#archive">${t('Archive')}</a></p>`;
    return;
  }
  const record = kept?.record || null;
  const nameOf = (it) => it.source || srcName(it.src);

  const [vulnRows, allIncidents] = await Promise.all([load('vulns'), load('incidents')]);
  const byId = new Map(vulnRows.map((r) => [r.id, r]));
  const linked = inc.cves.map((c) => byId.get(c)).filter(Boolean);
  const unlinked = inc.cves.filter((c) => !byId.has(c));

  // Other incidents that share a CVE or a named organisation or product.
  const ents = new Set(inc.entities.map((e) => e.toLowerCase()));
  const cves = new Set(inc.cves);
  const related = allIncidents
    .filter((o) => o.id !== inc.id)
    .map((o) => ({ o, overlap: o.cves.filter((c) => cves.has(c)).length * 3 + o.entities.filter((e) => ents.has(e.toLowerCase())).length }))
    .filter((x) => x.overlap >= 2)
    .sort((a, b) => b.overlap - a.overlap || (a.o.lastSeen < b.o.lastSeen ? 1 : -1))
    .slice(0, 6)
    .map((x) => x.o);

  const spanDays = Math.max(0, Math.round((Date.parse(inc.lastSeen) - Date.parse(inc.firstSeen)) / 86_400_000));
  const reports = plural(inc.reportCount, 'report');
  const facts = [
    [t('First reported'), esc(fmtDate(inc.firstSeen)), esc(ago(inc.firstSeen))],
    [t('Latest report'), esc(fmtDate(inc.lastSeen)), esc(ago(inc.lastSeen))],
    // {span} carries the day count with its unit for languages that inflect it.
    [t('Coverage'), plural(inc.sourceCount, 'source'), spanDays ? t('{reports} over {n} days', { reports, n: spanDays, span: plural(spanDays, 'day') }) : reports],
    [t('Linked vulnerabilities'), fmtNum(inc.cves.length), linked.some((r) => r.x) ? t('includes exploited flaws') : inc.cves.length ? t('named in the reports') : t('none named')],
  ];

  // What the reports say about the damage. Only shown for fields the reports actually state.
  const b = inc.breach;
  const breachPanel = b
    ? panel({
        title: t('What was hit and what leaked'),
        sub: esc(t('Read from the headlines and summaries of the reports below. Figures can change as the investigation goes on; the linked reports are the reference.')),
        body: `<dl class="kv">
          ${b.victim ? `<dt>${esc(t('Organisation'))}</dt><dd><strong>${esc(b.victim)}</strong></dd>` : ''}
          <dt>${esc(t('Scale'))}</dt><dd>${b.affected ? `<strong>${esc(fmtNum(b.affected.count))}</strong> ${esc(affectedLabel(b.affected.unit))}` : esc(t('no figure reported'))}</dd>
          <dt>${esc(t('Data exposed'))}</dt><dd>${b.data.length ? `<div class="chips">${b.data.map((d) => `<span class="chip data">${esc(t(d))}</span>`).join('')}</div>` : esc(t('not specified in the reports'))}</dd>
          <dt>${esc(t('Entry route'))}</dt><dd>${b.vector ? esc(t(b.vector)) : esc(t('not specified in the reports'))}</dd>
        </dl>`,
      })
    : '';
  if (b?.affected) facts.splice(2, 0, [affectedLabel(b.affected.unit).replace(/^./, (ch) => ch.toUpperCase()), esc(fmtCompact(b.affected.count)), esc(t('as stated in the reports'))]);

  const byDay = new Map();
  for (const it of inc.items) {
    const day = it.date.slice(0, 10);
    if (!byDay.has(day)) byDay.set(day, []);
    byDay.get(day).push(it);
  }
  const timeline = `<ol class="timeline">${[...byDay]
    .map(
      ([day, items], idx) => `<li${idx === 0 ? ' class="key"' : ''}><time>${idx === 0 ? t('{date} · first report', { date: esc(fmtDate(day)) }) : esc(fmtDate(day))}</time>
        <ul class="linklist" style="margin-top:4px">${items
          .map((it) => `<li>${extLink(it.url, it.title)}<div class="src">${esc(nameOf(it))}${it.lang && it.lang !== 'en' ? ` · ${esc(it.lang.toUpperCase())}` : ''}${it.discussion ? ` · ${extLink(it.discussion, t('discussion'))}` : ''} · ${extLink(wayback(it), t('archived copy'))}</div></li>`)
          .join('')}</ul></li>`,
    )
    .join('')}</ol>${inc.reportCount > inc.items.length ? `<p class="note">${t('{n} further reports are not shown.', { n: inc.reportCount - inc.items.length })}</p>` : ''}`;

  const sourceCounts = new Map();
  for (const it of inc.items) sourceCounts.set(nameOf(it), (sourceCounts.get(nameOf(it)) || 0) + 1);
  const sourcesList = [...sourceCounts].sort((a, b) => b[1] - a[1]).map(([s, n]) => `<span class="chip">${esc(s)}${n > 1 ? ` ×${n}` : ''}</span>`).join('');

  const types = [typeChip(inc.type), ...inc.types.map((type) => `<span class="chip">${esc(TYPE_LABEL[type] || type)}</span>`)];

  // Reference to this record, plus the reports behind it for a reference manager.
  const today = new Date().toISOString();
  const root = siteRoot(meta);
  const citable = { ...inc, ...(record ? { revision: record.revision, updated: record.updated } : {}) };
  const cite = citeIncident({ record: citable, siteUrl: root, retrieved: today });
  const citePanel = panel({
    title: t('Cite this record'),
    id: 'cite',
    body: citeBlock({
      cite,
      slug: `pwnorama-${inc.id}`,
      files: [
        [t('Source reports (BibTeX)'), `pwnorama-${inc.id}-reports.bib`, reportsBibtex(inc, { retrieved: today, sourceName: nameOf }), 'application/x-bibtex'],
        [t('Source reports (RIS)'), `pwnorama-${inc.id}-reports.ris`, reportsRis(inc, { retrieved: today, sourceName: nameOf }), 'application/x-research-info-systems'],
      ],
      extra: `<dl class="kv cite-kv">
        <dt>${esc(t('Record'))}</dt><dd><span class="mono">${esc(inc.id)}</span>${record ? ` · ${esc(t('revision {n}', { n: record.revision }))}` : ''}</dd>
        ${record ? `<dt>${esc(t('Record updated'))}</dt><dd>${esc(fmtDateTime(record.updated))}</dd>` : ''}
        <dt>${esc(t('Permanent page'))}</dt><dd><a href="incident/${esc(inc.id)}.html">incident/${esc(inc.id)}.html</a></dd>
      </dl>
      <p class="note">${esc(t('For statements of fact, cite the original reports. This record only groups them.'))} <a href="#about">${esc(t('How to cite'))}</a></p>`,
    }),
  });
  const archivedNote = fromArchive
    ? `<p class="banner">${esc(t('This incident has left the 30-day dashboard. It is shown from the archive as it stood on {date}.', { date: fmtDate(inc.updated) }))}</p>`
    : '';

  main.innerHTML = `
    <div class="detail-head">
      <p class="crumbs"><a href="#incidents">${t('Incidents')}</a> / ${esc(TYPE_LABEL[inc.type] || inc.type)}</p>
      <h1>${esc(inc.title)}</h1>
      <div class="chips">${types.join('')}</div>
      ${inc.summary ? `<p class="lede">${esc(inc.summary)}</p>` : ''}
      ${archivedNote}
    </div>
    <div class="facts">${facts.map(([label, value, note]) => `<div class="fact"><span class="fact-label">${esc(label)}</span><span class="fact-value">${value}</span><span class="fact-note">${note}</span></div>`).join('')}</div>
    <div class="grid split">
      <div class="stack">
        ${breachPanel}
        ${
          inc.cves.length
            ? panel({
                title: t('Vulnerabilities involved'),
                sub: t('CVEs named in the reports, with their current exploitation status.'),
                body: `${linked.length ? `<div class="rows">${linked.map(vulnRow).join('')}</div>` : ''}${unlinked.length ? `<p class="note" style="padding:10px 16px 4px">${t('Also named: {list}', { list: unlinked.map((c) => extLink(`https://www.cve.org/CVERecord?id=${c}`, c, 'mono')).join(', ') })}</p>` : ''}`,
                flush: true,
              })
            : ''
        }
        ${panel({ title: t('Reports, oldest first'), sub: t('How the story developed. Open the original reports for the full picture.'), body: timeline })}
        ${
          inc.official.length
            ? panel({
                title: t('Official advisories'),
                sub: t('CERT and vendor advisories that reference the same CVEs.'),
                body: `<ul class="linklist">${inc.official.map((a) => `<li>${extLink(a.url, a.title)}<div class="src">${esc(nameOf(a))} · ${esc(fmtDate(a.date))}</div></li>`).join('')}</ul>`,
              })
            : ''
        }
      </div>
      <div class="stack">
        ${
          inc.entities.length
            ? panel({
                title: t('Named in the coverage'),
                sub: t('Organisations, products and actors that appear in the headlines. Being named does not mean being at fault.'),
                body: `<div class="chips">${inc.entities.map((e) => `<span class="chip">${esc(e)}</span>`).join('')}</div>`,
              })
            : ''
        }
        ${panel({ title: t('Sources'), body: `<div class="chips">${sourcesList}</div><p class="note" style="margin-top:10px">${t('Last updated {date}.', { date: esc(fmtDateTime(inc.lastSeen)) })}</p>` })}
        ${related.length ? panel({ title: t('Related incidents'), sub: t('Share a CVE or a named organisation or product.'), body: `<div class="rows">${related.map(incidentRow).join('')}</div>`, flush: true }) : ''}
        ${citePanel}
      </div>
    </div>`;
}
