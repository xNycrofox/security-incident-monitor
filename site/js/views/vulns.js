import { load, esc, fmtNum, daysSince, matcher, debounce, prefs } from '../lib.js';
import { vulnRow, pagedList, segmented, segHtml } from '../common.js';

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
      <h1>${mode === 'exploited' ? 'Exploited in the wild' : 'Vulnerabilities'}</h1>
      <p>${
        mode === 'exploited'
          ? `Vulnerabilities with confirmed exploitation: the full CISA Known Exploited Vulnerabilities catalogue plus flaws marked as actively exploited by CISA's SSVC assessments or ENISA. ${fmtNum(base.length)} entries.`
          : `${fmtNum(rows.length)} tracked vulnerabilities: everything confirmed as exploited, critical CVEs from the last 30 days, remotely exploitable high-severity CVEs from the last 10 days, and anything named in current reporting.`
      }</p>
    </div>
    <div class="filters" role="search">
      <label class="sr" for="vq">Filter</label>
      <input type="search" id="vq" placeholder="Filter by CVE id, vendor, product or keyword" value="${esc(st.q)}" autocomplete="off" spellcheck="false">
      <label class="sr" for="vvendor">Vendor</label>
      <select id="vvendor"><option value="">All vendors</option>${vendors.map(([v, n]) => `<option value="${esc(v)}"${v === st.vendor ? ' selected' : ''}>${esc(v)} (${n})</option>`).join('')}</select>
      <label class="sr" for="vsort">Sort by</label>
      <select id="vsort">${Object.entries(SORTS).map(([k, [label]]) => `<option value="${k}"${k === st.sort ? ' selected' : ''}>Sort: ${esc(label)}</option>`).join('')}</select>
    </div>
    <div class="filters">
      ${segHtml('vrange', [['all', 'Any date'], ['7', '7 days'], ['30', '30 days'], ['90', '90 days'], ['365', '1 year']], st.range, mode === 'exploited' ? 'Added to catalogue within' : 'Published within')}
      ${segHtml('vsev', [['all', 'All severities'], ['critical', 'Critical'], ['high', 'High'], ['medium', 'Medium and lower']], st.sev, 'Severity')}
    </div>
    <div class="filters">
      ${mode === 'exploited' ? '' : toggle('f-exploited', 'Exploited in the wild', st.exploited)}
      ${toggle('f-ransomware', 'Used by ransomware', st.ransomware)}
      ${toggle('f-exploit', 'Public exploit code', st.exploit)}
      ${toggle('f-remote', 'Remote, no login needed', st.remote)}
      ${toggle('f-news', 'In the news', st.news)}
      <button type="button" class="linkbtn" id="f-reset">Reset filters</button>
    </div>
    <p class="count-line" id="vcount" aria-live="polite"></p>
    <section class="panel"><div id="vlist"></div></section>`;

  const setItems = pagedList(main.querySelector('#vlist'), vulnRow, { pageSize: 60 });
  const countEl = main.querySelector('#vcount');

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
    setItems(out);
    countEl.textContent = `${fmtNum(out.length)} of ${fmtNum(base.length)} shown`;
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
