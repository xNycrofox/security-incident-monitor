import { load, esc, fmtNum, daysSince, matcher, debounce, prefs, download, EXPLOIT_BITS } from '../lib.js';
import { vulnRow, pagedList, segmented, segHtml, exportButton } from '../common.js';
import { toCsv } from '../cite.js';
import { t } from '../i18n.js';

// Labels stay in English here and are translated where the options are rendered.
const SORTS = {
  heat: ['Heat', (a, b) => b.h - a.h || cmpDate(b.d, a.d)],
  published: ['Newest', (a, b) => cmpDate(b.d, a.d) || b.h - a.h],
  cvss: ['CVSS score', (a, b) => (b.s ?? -1) - (a.s ?? -1) || b.h - a.h],
  epss: ['EPSS probability', (a, b) => (b.e ?? -1) - (a.e ?? -1) || b.h - a.h],
  kev: ['Added to KEV', (a, b) => cmpDate(b.k, a.k) || b.h - a.h],
  due: ['KEV deadline', (a, b) => cmpDate(b.kd, a.kd) || b.h - a.h],
  coverage: ['Most reported', (a, b) => b.m - a.m || b.h - a.h],
};
function cmpDate(a, b) {
  return (a || '') < (b || '') ? -1 : (a || '') > (b || '') ? 1 : 0;
}

const DEFAULTS = { q: '', sev: 'all', range: 'all', sort: 'heat', exploited: false, exploit: false, ransomware: false, news: false, remote: false, vendor: '' };

/**
 * One list view serves both "Vulnerabilities" and "Exploited"; the latter
 * starts with the exploited filter locked on and sorts by catalogue date.
 */
export async function render(main, { mode = 'all', query = null } = {}) {
  const rows = await load('vulns');
  const key = `vulns:${mode}`;
  const st = { ...DEFAULTS, ...(mode === 'exploited' ? { sort: 'kev' } : {}), ...prefs.get(key, {}) };
  if (query !== null) st.q = query;
  if (mode === 'exploited') st.exploited = true;

  const base = mode === 'exploited' ? rows.filter((r) => r.x) : rows;
  const vendorCounts = new Map();
  for (const r of base) if (r.v) vendorCounts.set(r.v, (vendorCounts.get(r.v) || 0) + 1);
  const vendors = [...vendorCounts].sort((a, b) => b[1] - a[1]).slice(0, 60);

  const toggle = (id, label, on) => `<button type="button" class="toggle" id="${id}" aria-pressed="${on}">${esc(label)}</button>`;
  main.innerHTML = `
    <div class="page-head">
      <h1>${mode === 'exploited' ? t('Exploited in the wild') : t('Vulnerabilities')}</h1>
      <p>${
        mode === 'exploited'
          ? t("Vulnerabilities with confirmed exploitation: the full CISA Known Exploited Vulnerabilities catalogue plus flaws marked as actively exploited by CISA's SSVC assessments or ENISA. {n} entries.", { n: fmtNum(base.length) })
          : t('{n} tracked vulnerabilities: everything confirmed as exploited, critical CVEs from the last 30 days, remotely exploitable high-severity CVEs from the last 10 days, and anything named in current reporting.', { n: fmtNum(rows.length) })
      }</p>
    </div>
    <div class="filters" role="group" aria-label="${esc(t('Filter'))}">
      <label class="sr" for="vq">${t('Filter')}</label>
      <input type="search" id="vq" placeholder="${esc(t('Filter by CVE id, vendor, product or keyword'))}" value="${esc(st.q)}" autocomplete="off" spellcheck="false">
      <label class="sr" for="vvendor">${t('Vendor')}</label>
      <select id="vvendor"><option value="">${esc(t('All vendors'))}</option>${vendors.map(([v, n]) => `<option value="${esc(v)}"${v === st.vendor ? ' selected' : ''}>${esc(v)} (${n})</option>`).join('')}</select>
      <label class="sr" for="vsort">${t('Sort by')}</label>
      <select id="vsort">${Object.entries(SORTS).map(([k, [label]]) => `<option value="${k}"${k === st.sort ? ' selected' : ''}>${esc(t('Sort: {by}', { by: t(label) }))}</option>`).join('')}</select>
    </div>
    <div class="filters">
      ${segHtml('vrange', [['all', t('Any date')], ['7', t('{n} days', { n: 7 })], ['30', t('{n} days', { n: 30 })], ['90', t('{n} days', { n: 90 })], ['365', t('1 year')]], st.range, mode === 'exploited' ? t('Added to catalogue within') : t('Published within'))}
      ${segHtml('vsev', [['all', t('All severities')], ['critical', t('Critical')], ['high', t('High')], ['medium', t('Medium and lower')]], st.sev, t('Severity'))}
    </div>
    <div class="filters">
      ${mode === 'exploited' ? '' : toggle('f-exploited', t('Exploited in the wild'), st.exploited)}
      ${toggle('f-ransomware', t('Used by ransomware'), st.ransomware)}
      ${toggle('f-exploit', t('Public exploit code'), st.exploit)}
      ${toggle('f-remote', t('Remote, no login needed'), st.remote)}
      ${toggle('f-news', t('In the news'), st.news)}
      <button type="button" class="linkbtn" id="f-reset">${t('Reset filters')}</button>
      ${exportButton('vcsv')}
    </div>
    <p class="count-line" id="vcount" aria-live="polite"></p>
    <section class="panel"><div id="vlist"></div></section>`;

  const setItems = pagedList(main.querySelector('#vlist'), vulnRow, { pageSize: 60 });
  const countEl = main.querySelector('#vcount');
  let shown = [];
  main.querySelector('#vcsv').addEventListener('click', () => {
    const columns = ['cve', 'title', 'vendor', 'product', 'published', 'cvss', 'epss', 'exploited', 'kev_added', 'kev_due', 'ransomware_use', 'public_exploits', 'mentions_30d', 'heat', 'cwe'];
    const rowsOut = shown.map((r) => [
      r.id, r.t, r.v, r.p, r.d, r.s, r.e, r.x ? 'yes' : 'no', r.k, r.kd, r.r ? 'yes' : 'no',
      EXPLOIT_BITS.filter(([bit]) => r.xp & bit).map(([, name]) => name).join('; '), r.m, r.h, r.c,
    ]);
    download(`pwnorama-${mode === 'exploited' ? 'exploited' : 'vulnerabilities'}.csv`, toCsv(columns, rowsOut), 'text/csv');
  });

  const apply = () => {
    const match = matcher(st.q);
    const days = st.range === 'all' ? Infinity : Number(st.range);
    const dateKey = mode === 'exploited' ? 'k' : 'd';
    const out = base.filter((r) => {
      if (st.exploited && !r.x) return false;
      if (st.ransomware && !r.r) return false;
      if (st.exploit && !r.xp) return false;
      if (st.remote && !r.n) return false;
      if (st.news && !r.m) return false;
      if (st.vendor && r.v !== st.vendor) return false;
      if (st.sev !== 'all') {
        const s = r.s;
        if (st.sev === 'critical' && !(s >= 9)) return false;
        if (st.sev === 'high' && !(s >= 7 && s < 9)) return false;
        if (st.sev === 'medium' && !(s !== null && s < 7)) return false;
      }
      if (days !== Infinity) {
        const d = r[dateKey] || r.d;
        if (!d || daysSince(d) > days) return false;
      }
      return match(`${r.id} ${r.t} ${r.v} ${r.p} ${r.c || ''}`);
    });
    out.sort(SORTS[st.sort][1]);
    shown = out;
    setItems(out);
    countEl.textContent = t('{n} of {total} shown', { n: fmtNum(out.length), total: fmtNum(base.length) });
    const { q, ...persist } = st;
    prefs.set(key, persist);
  };

  main.querySelector('#vq').addEventListener('input', debounce((e) => {
    st.q = e.target.value;
    apply();
  }));
  main.querySelector('#vsort').addEventListener('change', (e) => {
    st.sort = e.target.value;
    apply();
  });
  main.querySelector('#vvendor').addEventListener('change', (e) => {
    st.vendor = e.target.value;
    apply();
  });
  segmented(main.querySelector('#vrange'), (v) => {
    st.range = v;
    apply();
  });
  segmented(main.querySelector('#vsev'), (v) => {
    st.sev = v;
    apply();
  });
  for (const [id, field] of [['f-exploited', 'exploited'], ['f-ransomware', 'ransomware'], ['f-exploit', 'exploit'], ['f-remote', 'remote'], ['f-news', 'news']]) {
    const btn = main.querySelector(`#${id}`);
    if (!btn) continue;
    btn.addEventListener('click', () => {
      st[field] = !st[field];
      btn.setAttribute('aria-pressed', String(st[field]));
      apply();
    });
  }
  main.querySelector('#f-reset').addEventListener('click', () => {
    prefs.set(key, {});
    render(main, { mode, query: '' });
  });
  apply();
}
