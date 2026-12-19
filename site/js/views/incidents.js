import {
  load, shardOf, esc, extLink, fmtDate, fmtDateTime, fmtNum, ago, daysSince, matcher, debounce, prefs, srcName, typeChip,
  plural, TYPE_LABEL, INCIDENT_TYPES,
} from '../lib.js';
import { incidentRow, vulnRow, pagedList, segmented, segHtml, panel } from '../common.js';

const SORTS = {
  score: ['Most significant', (a, b) => b.score - a.score],
  recent: ['Latest update', (a, b) => (a.lastSeen < b.lastSeen ? 1 : -1)],
  first: ['Newest first report', (a, b) => (a.firstSeen < b.firstSeen ? 1 : -1)],
  sources: ['Most sources', (a, b) => b.sourceCount - a.sourceCount || b.score - a.score],
};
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
    ['incidents', 'All incident types'],
    ...INCIDENT_TYPES.filter((t) => typeCounts.has(t)).map((t) => [t, `${TYPE_LABEL[t]} (${typeCounts.get(t)})`]),
    ...['vulnerability', 'law-enforcement', 'policy', 'other'].filter((t) => typeCounts.has(t)).map((t) => [t, `${TYPE_LABEL[t]} (${typeCounts.get(t)})`]),
    ['all', 'Everything'],
  ];
  const toggle = (id, label, on) => `<button type="button" class="toggle" id="${id}" aria-pressed="${on}">${esc(label)}</button>`;

  main.innerHTML = `
    <div class="page-head">
      <h1>Incidents</h1>
      <p>Breaches, ransomware attacks, supply-chain compromises, exploitation campaigns and other events. Reports from different outlets about the same event are merged into one entry, so the number of sources shows how widely it is covered.</p>
    </div>
    <div class="filters" role="search">
      <label class="sr" for="iq">Filter</label>
      <input type="search" id="iq" placeholder="Filter by organisation, product, CVE or keyword" value="${esc(st.q)}" autocomplete="off" spellcheck="false">
      <label class="sr" for="itype">Type</label>
      <select id="itype">${typeOptions.map(([v, label]) => `<option value="${esc(v)}"${v === st.type ? ' selected' : ''}>${esc(label)}</option>`).join('')}</select>
      <label class="sr" for="isort">Sort by</label>
      <select id="isort">${Object.entries(SORTS).map(([k, [label]]) => `<option value="${k}"${k === st.sort ? ' selected' : ''}>Sort: ${esc(label)}</option>`).join('')}</select>
    </div>
    <div class="filters">
      ${segHtml('irange', [['2', '48 hours'], ['7', '7 days'], ['14', '14 days'], ['all', '30 days']], st.range, 'Updated within')}
      ${toggle('i-multi', 'Reported by 2+ sources', st.multi)}
      ${toggle('i-cve', 'Linked to a CVE', st.cve)}
    </div>
    <p class="count-line" id="icount" aria-live="polite"></p>
    <section class="panel"><div id="ilist"></div></section>
    <p class="note">Types are assigned by keyword rules and clustering is automatic, so an entry can be misfiled or two events can be merged. The linked reports are the ground truth.</p>`;

  const setItems = pagedList(main.querySelector('#ilist'), incidentRow, {
    pageSize: 40,
    emptyText: all.length ? 'Nothing matches these filters.' : 'No incident reports in this snapshot. News feeds could not be reached on the last run.',
  });
  const countEl = main.querySelector('#icount');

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
    setItems(out);
    countEl.textContent = `${fmtNum(out.length)} of ${fmtNum(all.length)} shown`;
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
  if (!inc) {
    main.innerHTML = `
      <div class="page-head">
        <p class="crumbs"><a href="#incidents">Incidents</a></p>
        <h1>This incident is no longer listed</h1>
        <p>Incidents drop out 30 days after their last report, and ids can change when new reports cause two entries to be merged.</p>
      </div>
      <p><a href="#incidents">Back to all incidents</a></p>`;
    return;
  }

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
  const facts = [
    ['First reported', esc(fmtDate(inc.firstSeen)), esc(ago(inc.firstSeen))],
    ['Latest report', esc(fmtDate(inc.lastSeen)), esc(ago(inc.lastSeen))],
    ['Coverage', plural(inc.sourceCount, 'source'), `${plural(inc.reportCount, 'report')}${spanDays ? ` over ${spanDays} days` : ''}`],
    ['Linked vulnerabilities', fmtNum(inc.cves.length), linked.some((r) => r.x) ? 'includes exploited flaws' : inc.cves.length ? 'named in the reports' : 'none named'],
  ];

  const byDay = new Map();
  for (const it of inc.items) {
    const day = it.date.slice(0, 10);
    if (!byDay.has(day)) byDay.set(day, []);
    byDay.get(day).push(it);
  }
  const timeline = `<ol class="timeline">${[...byDay]
    .map(
      ([day, items], idx) => `<li${idx === 0 ? ' class="key"' : ''}><time>${esc(fmtDate(day))}${idx === 0 ? ' · first report' : ''}</time>
        <ul class="linklist" style="margin-top:4px">${items
          .map((it) => `<li>${extLink(it.url, it.title)}<div class="src">${esc(srcName(it.src))}${it.lang && it.lang !== 'en' ? ` · ${esc(it.lang.toUpperCase())}` : ''}${it.discussion ? ` · ${extLink(it.discussion, 'discussion')}` : ''}</div></li>`)
          .join('')}</ul></li>`,
    )
    .join('')}</ol>${inc.reportCount > inc.items.length ? `<p class="note">${inc.reportCount - inc.items.length} further reports are not shown.</p>` : ''}`;

  const sourceCounts = new Map();
  for (const it of inc.items) sourceCounts.set(it.src, (sourceCounts.get(it.src) || 0) + 1);
  const sourcesList = [...sourceCounts].sort((a, b) => b[1] - a[1]).map(([s, n]) => `<span class="chip">${esc(srcName(s))}${n > 1 ? ` ×${n}` : ''}</span>`).join('');

  const types = [typeChip(inc.type), ...inc.types.map((t) => `<span class="chip">${esc(TYPE_LABEL[t] || t)}</span>`)];

  main.innerHTML = `
    <div class="detail-head">
      <p class="crumbs"><a href="#incidents">Incidents</a> / ${esc(TYPE_LABEL[inc.type] || inc.type)}</p>
      <h1>${esc(inc.title)}</h1>
      <div class="chips">${types.join('')}</div>
      ${inc.summary ? `<p class="lede">${esc(inc.summary)}</p>` : ''}
    </div>
    <div class="facts">${facts.map(([label, value, note]) => `<div class="fact"><span class="fact-label">${esc(label)}</span><span class="fact-value">${value}</span><span class="fact-note">${note}</span></div>`).join('')}</div>
    <div class="grid split">
      <div class="stack">
        ${
          inc.cves.length
            ? panel({
                title: 'Vulnerabilities involved',
                sub: 'CVEs named in the reports, with their current exploitation status.',
                body: `${linked.length ? `<div class="rows">${linked.map(vulnRow).join('')}</div>` : ''}${unlinked.length ? `<p class="note" style="padding:10px 16px 4px">Also named: ${unlinked.map((c) => extLink(`https://www.cve.org/CVERecord?id=${c}`, c, 'mono')).join(', ')}</p>` : ''}`,
                flush: true,
              })
            : ''
        }
        ${panel({ title: 'Reports, oldest first', sub: 'How the story developed. Open the original reports for the full picture.', body: timeline })}
        ${
          inc.official.length
            ? panel({
                title: 'Official advisories',
                sub: 'CERT and vendor advisories that reference the same CVEs.',
                body: `<ul class="linklist">${inc.official.map((a) => `<li>${extLink(a.url, a.title)}<div class="src">${esc(srcName(a.src))} · ${esc(fmtDate(a.date))}</div></li>`).join('')}</ul>`,
              })
            : ''
        }
      </div>
      <div class="stack">
        ${
          inc.entities.length
            ? panel({
                title: 'Named in the coverage',
                sub: 'Organisations, products and actors that appear in the headlines. Being named does not mean being at fault.',
                body: `<div class="chips">${inc.entities.map((e) => `<span class="chip">${esc(e)}</span>`).join('')}</div>`,
              })
            : ''
        }
        ${panel({ title: 'Sources', body: `<div class="chips">${sourcesList}</div><p class="note" style="margin-top:10px">Last updated ${esc(fmtDateTime(inc.lastSeen))}.</p>` })}
        ${related.length ? panel({ title: 'Related incidents', sub: 'Share a CVE or a named organisation or product.', body: `<div class="rows">${related.map(incidentRow).join('')}</div>`, flush: true }) : ''}
      </div>
    </div>`;
}
