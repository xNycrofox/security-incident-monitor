// Row renderers and list plumbing shared by several views.
import {
  esc, safeUrl, extLink, ago, fmtDate, fmtDateShort, fmtCompact, dueLabel, daysSince, sevOf, sevChip, heatBox, typeChip,
  srcName, pct, plural, EXPLOIT_BITS,
} from './lib.js';
import { t } from './i18n.js';

export function vulnRow(r) {
  const chips = [sevChip(r.s)];
  if (r.k) chips.push(`<span class="chip flag kev">${esc(t('Exploited · KEV {date}', { date: fmtDateShort(r.k) }))}</span>`);
  else if (r.x) chips.push(`<span class="chip flag kev">${esc(t('Exploited in the wild'))}</span>`);
  if (r.r) chips.push(`<span class="chip flag kev">${esc(t('Ransomware use'))}</span>`);
  const exploits = EXPLOIT_BITS.filter(([bit]) => r.xp & bit).map(([, label]) => t(label));
  if (exploits.length) chips.push(`<span class="chip flag high" title="${esc(exploits.join(', '))}">${esc(exploits.length > 1 ? `${exploits[0]} +${exploits.length - 1}` : exploits[0])}</span>`);
  if (r.e !== null && r.e >= 0.1) chips.push(`<span class="chip" title="${esc(t('Probability of exploitation in the next 30 days'))}">EPSS ${pct(r.e)}</span>`);
  if (r.m) chips.push(`<span class="chip accent">${plural(r.m, 'report')}</span>`);
  const subject = [r.v, r.p].filter(Boolean).join(' · ');
  const side = [];
  if (r.kd && daysSince(r.kd) < 30) side.push(`<span>${esc(dueLabel(r.kd))}</span>`);
  side.push(`<span>${r.d ? esc(t('published {date}', { date: fmtDate(r.d) })) : esc(t('publication date unknown'))}</span>`);
  return `<a class="row ${sevOf(r.s)}" href="#${esc(r.id.toLowerCase())}">
    ${heatBox(r.h)}
    <div>
      <div class="row-title">${esc(r.t)}</div>
      <div class="row-meta"><span class="mono">${esc(r.id)}</span>${subject ? `<span class="sep">${esc(subject)}</span>` : ''}</div>
      <div class="chips">${chips.join('')}</div>
    </div>
    <div class="row-side">${side.join('')}</div>
  </a>`;
}

const sourceLine = (i) => {
  const names = i.srcs.map(srcName);
  return names.length > 3 ? `${names.slice(0, 3).join(', ')} ${t('+{n} more', { n: i.sourceCount - 3 })}` : names.join(', ');
};

// Unit words come from the collector; each maps to a full phrase so languages
// with different word order can translate it as a whole.
const AFFECTED_LABEL = {
  people: 'people affected',
  customers: 'customers affected',
  users: 'users affected',
  accounts: 'accounts affected',
  patients: 'patients affected',
  employees: 'employees affected',
  records: 'records exposed',
};
export const affectedLabel = (unit) => t(AFFECTED_LABEL[unit] || AFFECTED_LABEL.people);

/** Chips for what a breach exposed and how the attackers got in. */
export function breachChips(breach, { max = 5 } = {}) {
  if (!breach) return [];
  const chips = breach.data.slice(0, max).map((d) => `<span class="chip data">${esc(t(d))}</span>`);
  if (breach.data.length > max) chips.push(`<span class="chip">+${breach.data.length - max}</span>`);
  if (breach.vector) chips.push(`<span class="chip" title="${esc(t('How the attackers got in, as reported'))}">${esc(t('via'))} ${esc(t(breach.vector))}</span>`);
  return chips;
}

export function incidentRow(i) {
  const chips = [typeChip(i.type), ...i.cves.slice(0, 3).map((c) => `<span class="chip mono">${esc(c)}</span>`)];
  if (i.cves.length > 3) chips.push(`<span class="chip">+${i.cves.length - 3}</span>`);
  if (i.breach?.affected) chips.push(`<span class="chip accent">${esc(fmtCompact(i.breach.affected.count))} ${esc(affectedLabel(i.breach.affected.unit))}</span>`);
  chips.push(...breachChips(i.breach, { max: 3 }));
  if (i.official) chips.push(`<span class="chip flag ok">${esc(t('Official advisory'))}</span>`);
  return `<a class="row plain" href="#inc-${esc(i.id)}">
    <div>
      <div class="row-title">${esc(i.title)}</div>
      ${i.summary ? `<div class="row-summary">${esc(i.summary)}</div>` : ''}
      <div class="chips">${chips.join('')}</div>
      <div class="row-meta">${esc(sourceLine(i))}</div>
    </div>
    <div class="row-side"><span><strong>${plural(i.sourceCount, 'source')}</strong></span><span>${esc(ago(i.lastSeen))}</span></div>
  </a>`;
}

/**
 * Incident as a breach-board line: the organisation hit, the number of people
 * affected and the kinds of data exposed, when the reports state them.
 */
export function breachRow(i) {
  const b = i.breach || { victim: null, affected: null, data: [], vector: null };
  const chips = [];
  if (i.type !== 'breach') chips.push(typeChip(i.type));
  chips.push(...breachChips(b, { max: 6 }));
  const count = b.affected
    ? `<span class="b-num">${esc(fmtCompact(b.affected.count))}</span><span class="b-unit">${esc(affectedLabel(b.affected.unit))}</span>`
    : `<span class="b-num na">–</span><span class="b-unit">${esc(t('no figure reported'))}</span>`;
  return `<a class="row breach" href="#inc-${esc(i.id)}">
    <div>
      ${b.victim ? `<div class="b-victim">${esc(b.victim)}</div><div class="b-title">${esc(i.title)}</div>` : `<div class="row-title">${esc(i.title)}</div>`}
      ${chips.length ? `<div class="chips">${chips.join('')}</div>` : ''}
      <div class="row-meta">${esc(sourceLine(i))}</div>
    </div>
    <div class="b-count">${count}</div>
    <div class="row-side"><span><strong>${plural(i.sourceCount, 'source')}</strong></span><span>${esc(fmtDateShort(i.firstSeen))}</span><span>${esc(ago(i.lastSeen))}</span></div>
  </a>`;
}

export function articleRow(a, { showType = true } = {}) {
  const chips = [];
  if (showType && a.type && a.type !== 'other') chips.push(typeChip(a.type));
  for (const c of (a.cves || []).slice(0, 3)) chips.push(`<a class="chip mono" href="#${esc(c.toLowerCase())}">${esc(c)}</a>`);
  if ((a.cves || []).length > 3) chips.push(`<span class="chip">${esc(t('+{n} CVEs', { n: a.cves.length - 3 }))}</span>`);
  if (a.inc) chips.push(`<a class="chip accent" href="#inc-${esc(a.inc)}">${esc(t('Incident page'))}</a>`);
  if (a.discussion) chips.push(extLink(a.discussion, t('Discussion'), 'chip'));
  return `<div class="row plain">
    <div>
      <div class="row-title"><a href="${safeUrl(a.url)}" target="_blank" rel="noopener noreferrer">${esc(a.title)}</a></div>
      ${a.summary ? `<div class="row-summary">${esc(a.summary)}</div>` : ''}
      ${chips.length ? `<div class="chips">${chips.join('')}</div>` : ''}
    </div>
    <div class="row-side"><span>${esc(srcName(a.src))}</span><span>${esc(ago(a.date))}</span></div>
  </div>`;
}

export const panel = ({ title, sub = '', more = '', body = '', flush = false, id = '', cls = '' }) => `
  <section class="panel${cls ? ` ${esc(cls)}` : ''}"${id ? ` id="${esc(id)}"` : ''}>
    <div class="panel-head"><h2>${esc(title)}</h2>${more}</div>
    ${sub ? `<p class="panel-sub">${sub}</p>` : ''}
    <div class="panel-body${flush ? ' flush' : ''}">${body}</div>
  </section>`;

/**
 * Render a long list in pages with a "Show more" button.
 * Returns a function that swaps in a new item set.
 */
export function pagedList(container, rowFn, { pageSize = 60, emptyText = t('Nothing matches these filters.') } = {}) {
  let items = [];
  let shown = 0;
  const rows = document.createElement('div');
  rows.className = 'rows';
  const moreWrap = document.createElement('div');
  moreWrap.className = 'more-wrap';
  const btn = document.createElement('button');
  btn.type = 'button';
  btn.className = 'btn';
  moreWrap.append(btn);
  container.replaceChildren(rows, moreWrap);

  const append = () => {
    const next = items.slice(shown, shown + pageSize);
    rows.insertAdjacentHTML('beforeend', next.map(rowFn).join(''));
    shown += next.length;
    moreWrap.hidden = shown >= items.length;
    btn.textContent = t('Show {n} more ({rest} remaining)', { n: Math.min(pageSize, items.length - shown), rest: items.length - shown });
  };
  btn.addEventListener('click', append);

  return (nextItems) => {
    items = nextItems;
    shown = 0;
    rows.replaceChildren();
    if (!items.length) {
      rows.innerHTML = `<p class="empty" style="padding:20px 16px">${esc(emptyText)}</p>`;
      moreWrap.hidden = true;
      return;
    }
    append();
  };
}

/** Wire a group of single-choice buttons; returns the current value getter. */
export function segmented(root, onChange) {
  root.addEventListener('click', (e) => {
    const btn = e.target.closest('button[data-value]');
    if (!btn) return;
    for (const b of root.querySelectorAll('button[data-value]')) b.setAttribute('aria-pressed', String(b === btn));
    onChange(btn.dataset.value);
  });
}

export const segHtml = (id, options, current, label) =>
  `<div class="seg" id="${esc(id)}" role="group" aria-label="${esc(label)}">${options
    .map(([value, text]) => `<button type="button" data-value="${esc(value)}" aria-pressed="${value === current}">${esc(text)}</button>`)
    .join('')}</div>`;

export const sourceUnavailable = (name) =>
  `<p class="empty">${esc(t('No data from {name} in this snapshot. The source could not be reached on the last run.', { name }))} <a href="#sources">${esc(t('Source status'))}</a></p>`;

/**
 * Reference block with copy and download actions.
 * @param {object} o
 * @param {{text: string, bibtex: string, ris: string, url: string}} o.cite
 * @param {string} o.slug  base name for downloaded files
 * @param {string} [o.intro]  HTML shown above the reference
 * @param {string} [o.extra]  HTML shown below the buttons
 * @param {Array<[string, string, string, string]>} [o.files]  extra downloads: label, file name, content, media type
 */
export function citeBlock({ cite, slug, intro = '', extra = '', files = [] }) {
  const id = `cite-${slug.replace(/[^a-z0-9]/gi, '')}`;
  const all = [[t('Download RIS'), `${slug}.ris`, cite.ris, 'application/x-research-info-systems'], ...files];
  return `<div class="cite" data-cite id="${esc(id)}">
    ${intro}
    <p class="cite-text" tabindex="0">${esc(cite.text)}</p>
    <div class="cite-actions">
      <button type="button" class="btn" data-copy="text">${esc(t('Copy reference'))}</button>
      <button type="button" class="btn" data-copy="bibtex">${esc(t('Copy BibTeX'))}</button>
      ${all.map(([label], i) => `<button type="button" class="btn" data-file="${i}">${esc(label)}</button>`).join('')}
    </div>
    <p class="cite-status" role="status" aria-live="polite"></p>
    ${extra}
    <script type="application/json">${JSON.stringify({ text: cite.text, bibtex: cite.bibtex, files: all.map(([, name, body, type]) => [name, body, type]) }).replace(/</g, '\\u003c')}</script>
  </div>`;
}

/** Button that exports the rows a list currently shows. */
export const exportButton = (id) => `<button type="button" class="btn" id="${esc(id)}">${esc(t('Download CSV'))}</button>`;
