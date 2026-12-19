// Row renderers and list plumbing shared by several views.
import {
  esc, safeUrl, extLink, ago, fmtDate, fmtDateShort, dueLabel, daysSince, sevOf, sevChip, heatBox, typeChip,
  srcName, pct, plural, EXPLOIT_BITS,
} from './lib.js';

export function vulnRow(r) {
  const chips = [sevChip(r.s)];
  if (r.k) chips.push(`<span class="chip flag kev">Exploited · KEV ${esc(fmtDateShort(r.k))}</span>`);
  else if (r.x) chips.push('<span class="chip flag kev">Exploited in the wild</span>');
  if (r.r) chips.push('<span class="chip flag kev">Ransomware use</span>');
  const exploits = EXPLOIT_BITS.filter(([bit]) => r.xp & bit).map(([, label]) => label);
  if (exploits.length) chips.push(`<span class="chip flag high" title="${esc(exploits.join(', '))}">${esc(exploits.length > 1 ? `${exploits[0]} +${exploits.length - 1}` : exploits[0])}</span>`);
  if (r.e !== null && r.e >= 0.1) chips.push(`<span class="chip" title="Probability of exploitation in the next 30 days">EPSS ${pct(r.e)}</span>`);
  if (r.m) chips.push(`<span class="chip accent">${plural(r.m, 'report')}</span>`);
  const subject = [r.v, r.p].filter(Boolean).join(' · ');
  const side = [];
  if (r.kd && daysSince(r.kd) < 30) side.push(`<span>${esc(dueLabel(r.kd))}</span>`);
  side.push(`<span>${r.d ? `published ${esc(fmtDate(r.d))}` : 'publication date unknown'}</span>`);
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

export function incidentRow(i) {
  const names = i.srcs.map(srcName);
  const srcText = names.length > 3 ? `${names.slice(0, 3).join(', ')} +${i.sourceCount - 3} more` : names.join(', ');
  const chips = [typeChip(i.type), ...i.cves.slice(0, 3).map((c) => `<span class="chip mono">${esc(c)}</span>`)];
  if (i.cves.length > 3) chips.push(`<span class="chip">+${i.cves.length - 3}</span>`);
  if (i.official) chips.push('<span class="chip flag ok">Official advisory</span>');
  return `<a class="row plain" href="#inc-${esc(i.id)}">
    <div>
      <div class="row-title">${esc(i.title)}</div>
      ${i.summary ? `<div class="row-summary">${esc(i.summary)}</div>` : ''}
      <div class="chips">${chips.join('')}</div>
      <div class="row-meta">${esc(srcText)}</div>
    </div>
    <div class="row-side"><span><strong>${plural(i.sourceCount, 'source')}</strong></span><span>${esc(ago(i.lastSeen))}</span></div>
  </a>`;
}

export function articleRow(a, { showType = true } = {}) {
  const chips = [];
  if (showType && a.type && a.type !== 'other') chips.push(typeChip(a.type));
  for (const c of (a.cves || []).slice(0, 3)) chips.push(`<a class="chip mono" href="#${esc(c.toLowerCase())}">${esc(c)}</a>`);
  if ((a.cves || []).length > 3) chips.push(`<span class="chip">+${a.cves.length - 3} CVEs</span>`);
  if (a.inc) chips.push(`<a class="chip accent" href="#inc-${esc(a.inc)}">Incident page</a>`);
  if (a.discussion) chips.push(extLink(a.discussion, 'Discussion', 'chip'));
  return `<div class="row plain">
    <div>
      <div class="row-title"><a href="${safeUrl(a.url)}" target="_blank" rel="noopener noreferrer">${esc(a.title)}</a></div>
      ${a.summary ? `<div class="row-summary">${esc(a.summary)}</div>` : ''}
      ${chips.length ? `<div class="chips">${chips.join('')}</div>` : ''}
    </div>
    <div class="row-side"><span>${esc(srcName(a.src))}</span><span>${esc(ago(a.date))}</span></div>
  </div>`;
}

export const panel = ({ title, sub = '', more = '', body = '', flush = false, id = '' }) => `
  <section class="panel"${id ? ` id="${esc(id)}"` : ''}>
    <div class="panel-head"><h2>${esc(title)}</h2>${more}</div>
    ${sub ? `<p class="panel-sub">${sub}</p>` : ''}
    <div class="panel-body${flush ? ' flush' : ''}">${body}</div>
  </section>`;

/**
 * Render a long list in pages with a "Show more" button.
 * Returns a function that swaps in a new item set.
 */
export function pagedList(container, rowFn, { pageSize = 60, emptyText = 'Nothing matches these filters.' } = {}) {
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
    btn.textContent = `Show ${Math.min(pageSize, items.length - shown)} more (${items.length - shown} remaining)`;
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
  `<p class="empty">No data from ${esc(name)} in this snapshot. The source could not be reached on the last run; see <a href="#sources">Sources</a> for its status.</p>`;
