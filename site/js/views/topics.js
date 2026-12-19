// Topic pages: ransomware claims, software supply chain, breaches, advisories, news.
import {
  load, esc, extLink, fmtDate, fmtDateShort, fmtNum, fmtCompact, ago, daysSince, matcher, debounce, srcName, countryName,
  SEV_LABEL, TYPE_LABEL, plural,
} from '../lib.js';
import { articleRow, incidentRow, pagedList, segmented, segHtml, panel, sourceUnavailable } from '../common.js';
import { stackedColumns, hbars } from '../charts.js';

const SERIES_COLORS = ['var(--s1)', 'var(--s2)', 'var(--s3)', 'var(--s4)', 'var(--s5)', 'var(--s6)'];

async function incidentsOfType(type, limit = 8) {
  const all = await load('incidents');
  return all.filter((i) => i.type === type).sort((a, b) => b.score - a.score).slice(0, limit);
}

// ── Ransomware ────────────────────────────────────────────────────────────
export async function ransomware(main) {
  const [claims, o, incidents] = await Promise.all([load('ransomware'), load('overview'), incidentsOfType('ransomware')]);
  const c = o.charts;
  const st = { q: '', group: '', country: '' };
  const groups = [...new Set(claims.map((x) => x.group))].sort();
  const countries = [...new Set(claims.map((x) => x.country).filter(Boolean))].sort((a, b) => countryName(a).localeCompare(countryName(b)));

  main.innerHTML = `
    <div class="page-head">
      <h1>Ransomware</h1>
      <p>Victim claims posted on ransomware and extortion leak sites, plus reported ransomware incidents. A claim is a statement by a criminal group: it can be exaggerated, recycled or false, and a listed organisation may never have been breached.</p>
    </div>
    ${
      claims.length
        ? `<div class="kpis">
            <div class="kpi"><span class="kpi-label">Claims, last 7 days</span><span class="kpi-value">${fmtNum(o.kpis.ransom7)}</span><span class="kpi-note">${o.kpis.ransomPrev7 == null ? 'no earlier week collected yet' : `${fmtNum(o.kpis.ransomPrev7)} the week before`}</span></div>
            <div class="kpi"><span class="kpi-label">Claims in this window</span><span class="kpi-value">${fmtNum(claims.length)}</span><span class="kpi-note">since ${esc(fmtDate(claims[claims.length - 1].discovered))}</span></div>
            <div class="kpi"><span class="kpi-label">Active groups</span><span class="kpi-value">${fmtNum(groups.length)}</span><span class="kpi-note">posted at least one claim</span></div>
            <div class="kpi"><span class="kpi-label">Countries affected</span><span class="kpi-value">${fmtNum(countries.length)}</span><span class="kpi-note">by victim location</span></div>
          </div>
          <div class="grid cols-2">
            ${panel({ title: 'Claims per day', sub: 'Date a claim was first seen on a leak site, last 30 days.', body: '<div id="r-daily"></div>' })}
            ${panel({ title: 'Most active groups', sub: 'Claims in the last 30 days.', body: '<div id="r-groups"></div>' })}
            ${panel({ title: 'Victim countries', sub: 'Claims in the last 30 days.', body: '<div id="r-countries"></div>' })}
            ${panel({ title: 'Victim sectors', sub: 'Claims in the last 30 days, where the tracker assigned a sector.', body: '<div id="r-sectors"></div>' })}
          </div>`
        : `<section class="panel"><div class="panel-body">${sourceUnavailable('Ransomware.live')}</div></section>`
    }
    ${incidents.length ? panel({ title: 'Reported ransomware incidents', sub: 'From news coverage, independent of leak-site claims.', more: '<a class="more" href="#incidents">All incidents</a>', body: `<div class="rows">${incidents.map(incidentRow).join('')}</div>`, flush: true }) : ''}
    ${
      claims.length
        ? `<div class="page-head"><h2 style="font-size:18px">Leak-site claims</h2></div>
           <div class="filters" role="search">
             <label class="sr" for="rq">Filter</label>
             <input type="search" id="rq" placeholder="Filter by organisation, domain or sector" autocomplete="off" spellcheck="false">
             <label class="sr" for="rgroup">Group</label>
             <select id="rgroup"><option value="">All groups</option>${groups.map((g) => `<option>${esc(g)}</option>`).join('')}</select>
             <label class="sr" for="rcountry">Country</label>
             <select id="rcountry"><option value="">All countries</option>${countries.map((cc) => `<option value="${esc(cc)}">${esc(countryName(cc))}</option>`).join('')}</select>
           </div>
           <p class="count-line" id="rcount" aria-live="polite"></p>
           <section class="panel"><div id="rlist"></div></section>`
        : ''
    }`;
  if (!claims.length) return;

  stackedColumns(main.querySelector('#r-daily'), {
    rows: c.ransomDaily, x: 'day', series: [{ key: 'claims', label: 'Claims', color: 'var(--s1)' }],
    xTick: fmtDateShort, xTitle: fmtDate, label: 'Ransomware claims per day',
  });
  hbars(main.querySelector('#r-groups'), { items: c.ransomGroups });
  hbars(main.querySelector('#r-countries'), { items: c.ransomCountries.map((x) => ({ name: countryName(x.name), count: x.count })) });
  hbars(main.querySelector('#r-sectors'), { items: c.ransomSectors });

  const row = (x) => `<div class="row plain">
      <div>
        <div class="row-title">${x.url ? extLink(x.url, x.victim) : esc(x.victim)}</div>
        ${x.summary ? `<div class="row-summary">${esc(x.summary)}</div>` : ''}
        <div class="chips"><span class="chip t-ransomware">${esc(x.group)}</span>${x.country ? `<span class="chip">${esc(countryName(x.country))}</span>` : ''}${x.sector ? `<span class="chip">${esc(x.sector)}</span>` : ''}${x.domain ? `<span class="chip mono">${esc(x.domain)}</span>` : ''}</div>
      </div>
      <div class="row-side"><span>claimed ${esc(fmtDate(x.discovered))}</span><span>${esc(ago(x.discovered))}</span></div>
    </div>`;
  const setItems = pagedList(main.querySelector('#rlist'), row, { pageSize: 60 });
  const apply = () => {
    const match = matcher(st.q);
    const out = claims.filter((x) => (!st.group || x.group === st.group) && (!st.country || x.country === st.country) && match(`${x.victim} ${x.domain} ${x.sector} ${x.group}`));
    setItems(out);
    main.querySelector('#rcount').textContent = `${fmtNum(out.length)} of ${fmtNum(claims.length)} claims shown`;
  };
  main.querySelector('#rq').addEventListener('input', debounce((e) => {
    st.q = e.target.value;
    apply();
  }));
  main.querySelector('#rgroup').addEventListener('change', (e) => {
    st.group = e.target.value;
    apply();
  });
  main.querySelector('#rcountry').addEventListener('change', (e) => {
    st.country = e.target.value;
    apply();
  });
  apply();
}

// ── Supply chain ──────────────────────────────────────────────────────────
const REGISTRY_URL = {
  npm: (n) => `https://www.npmjs.com/package/${n}`,
  PyPI: (n) => `https://pypi.org/project/${encodeURIComponent(n)}/`,
  RubyGems: (n) => `https://rubygems.org/gems/${encodeURIComponent(n)}`,
  'crates.io': (n) => `https://crates.io/crates/${encodeURIComponent(n)}`,
  NuGet: (n) => `https://www.nuget.org/packages/${encodeURIComponent(n)}`,
  Packagist: (n) => `https://packagist.org/packages/${n}`,
  Go: (n) => `https://pkg.go.dev/${n}`,
};

export async function supplyChain(main) {
  const [data, o, incidents] = await Promise.all([load('supply-chain'), load('overview'), incidentsOfType('supply-chain')]);
  const st = { tab: 'malware', q: '', eco: '' };
  const ecosystems = [...new Set([...data.malware, ...data.advisories].map((x) => x.ecosystem))].sort();
  const mal = o.charts.malwareDaily;

  main.innerHTML = `
    <div class="page-head">
      <h1>Software supply chain</h1>
      <p>Malicious packages published to npm, PyPI and other registries, and serious vulnerabilities in open-source dependencies. Malicious-package reports come from the OpenSSF Malicious Packages project and GitHub; advisories are reviewed GitHub Security Advisories. Both are read through OSV.dev.</p>
    </div>
    <div class="kpis">
      <div class="kpi"><span class="kpi-label">Malicious packages, last 7 days</span><span class="kpi-value">${fmtNum(o.kpis.malware7)}</span><span class="kpi-note">${fmtNum(o.kpis.malwarePrev7)} the week before</span></div>
      <div class="kpi"><span class="kpi-label">Malicious packages, 30 days</span><span class="kpi-value">${fmtNum(data.malware.length)}</span><span class="kpi-note">across ${fmtNum(new Set(data.malware.map((m) => m.ecosystem)).size)} registries</span></div>
      <div class="kpi"><span class="kpi-label">Critical or high advisories, 30 days</span><span class="kpi-value">${fmtNum(data.advisories.length)}</span><span class="kpi-note">${fmtNum(data.advisories.filter((a) => a.sev === 'critical').length)} critical</span></div>
    </div>
    <div class="grid split">
      ${panel({ title: 'Malicious packages reported per day', sub: 'By registry, last 30 days.', body: '<div id="s-daily"></div>' })}
      ${panel({
        title: 'Supply-chain incidents in the news',
        more: '<a class="more" href="#incidents">All incidents</a>',
        body: incidents.length ? `<div class="rows">${incidents.slice(0, 5).map(incidentRow).join('')}</div>` : '<p class="empty" style="padding:8px 16px 12px">No supply-chain incidents in the current reporting window.</p>',
        flush: true,
      })}
    </div>
    <div class="filters" role="search">
      ${segHtml('stab', [['malware', `Malicious packages (${fmtNum(data.malware.length)})`], ['advisories', `Vulnerable dependencies (${fmtNum(data.advisories.length)})`]], st.tab, 'Dataset')}
      <label class="sr" for="sq">Filter</label>
      <input type="search" id="sq" placeholder="Filter by package name or keyword" autocomplete="off" spellcheck="false">
      <label class="sr" for="seco">Registry</label>
      <select id="seco"><option value="">All registries</option>${ecosystems.map((e) => `<option>${esc(e)}</option>`).join('')}</select>
    </div>
    <p class="count-line" id="scount" aria-live="polite"></p>
    <section class="panel"><div id="slist"></div></section>
    <p class="note">If you installed a package listed as malicious, treat the machine as compromised: rotate every secret it could reach from a clean device, then rebuild it.</p>`;

  stackedColumns(main.querySelector('#s-daily'), {
    rows: mal.rows, x: 'day',
    series: mal.ecosystems.map((e, i) => ({ key: e, label: e === 'other' ? 'Other' : e, color: SERIES_COLORS[i % SERIES_COLORS.length] })),
    xTick: fmtDateShort, xTitle: fmtDate, label: 'Malicious packages per day by registry',
  });

  const pkgLink = (p) => {
    const url = REGISTRY_URL[p.ecosystem]?.(p.name);
    return `<span class="mono">${esc(p.name)}</span>${url ? ` ${extLink(url, 'registry', 'faint')}` : ''}`;
  };
  const row = (x) => {
    const sev = x.kind === 'malware' ? 'critical' : x.sev;
    const chips = [`<span class="chip">${esc(x.ecosystem)}</span>`];
    if (x.kind === 'malware') chips.push('<span class="chip flag kev">Malicious code</span>');
    else chips.push(`<span class="chip sev ${esc(sev)}">${esc(x.cvss ? `${SEV_LABEL[x.sev]} ${x.cvss.score.toFixed(1)}` : SEV_LABEL[x.sev] || x.sev)}</span>`);
    if (x.cve) chips.push(`<a class="chip mono" href="#${esc(x.cve.toLowerCase())}">${esc(x.cve)}</a>`);
    const fixed = x.packages.find((p) => p.fixed);
    if (fixed) chips.push(`<span class="chip flag ok">Fixed in ${esc(fixed.fixed)}</span>`);
    if (x.versionCount && x.kind === 'malware') chips.push(`<span class="chip">${plural(x.versionCount, 'version')}</span>`);
    const osvUrl = `https://osv.dev/vulnerability/${encodeURIComponent(x.id)}`;
    return `<div class="row plain ${esc(sev)}">
      <div>
        <div class="row-title">${x.packages.slice(0, 3).map(pkgLink).join(', ')}${x.packageCount > 3 ? ` <span class="muted">+${x.packageCount - 3} more</span>` : ''}</div>
        <div class="row-meta">${esc(x.summary)}</div>
        ${x.details && x.kind !== 'malware' ? `<div class="row-summary">${esc(x.details)}</div>` : ''}
        <div class="chips">${chips.join('')}${extLink(osvUrl, x.id, 'chip mono')}</div>
      </div>
      <div class="row-side"><span>${esc(fmtDate(x.published))}</span><span>${esc(ago(x.published))}</span></div>
    </div>`;
  };
  const setItems = pagedList(main.querySelector('#slist'), row, { pageSize: 60 });
  const apply = () => {
    const match = matcher(st.q);
    const src = data[st.tab];
    const out = src.filter((x) => (!st.eco || x.ecosystem === st.eco) && match(`${x.packages.map((p) => p.name).join(' ')} ${x.summary} ${x.id} ${x.cve || ''}`));
    setItems(out);
    main.querySelector('#scount').textContent = `${fmtNum(out.length)} of ${fmtNum(src.length)} shown`;
  };
  segmented(main.querySelector('#stab'), (v) => {
    st.tab = v;
    apply();
  });
  main.querySelector('#sq').addEventListener('input', debounce((e) => {
    st.q = e.target.value;
    apply();
  }));
  main.querySelector('#seco').addEventListener('change', (e) => {
    st.eco = e.target.value;
    apply();
  });
  apply();
}

// ── Breaches ──────────────────────────────────────────────────────────────
export async function breaches(main) {
  const [data, incidents] = await Promise.all([load('breaches'), incidentsOfType('breach', 12)]);
  const hibp = data.breaches;
  const filings = data.filings;
  const total = hibp.reduce((n, b) => n + b.accounts, 0);

  const breachRow = (b) => `<div class="row plain">
      <div>
        <div class="row-title">${esc(b.title)}${b.domain ? ` <span class="mono muted" style="font-weight:400">${esc(b.domain)}</span>` : ''}</div>
        <div class="row-summary">${esc(b.summary)}</div>
        <div class="chips">${b.data.slice(0, 7).map((d) => `<span class="chip">${esc(d)}</span>`).join('')}${b.data.length > 7 ? `<span class="chip">+${b.data.length - 7}</span>` : ''}${b.sensitive ? '<span class="chip flag kev">Sensitive</span>' : ''}${b.stealerLog ? '<span class="chip flag high">Stealer logs</span>' : ''}${b.verified ? '' : '<span class="chip">Unverified</span>'}</div>
      </div>
      <div class="row-side"><span><strong>${esc(fmtCompact(b.accounts))}</strong> accounts</span><span>breached ${esc(fmtDate(b.breachDate))}</span><span>listed ${esc(fmtDate(b.added))}</span></div>
    </div>`;

  main.innerHTML = `
    <div class="page-head">
      <h1>Breaches</h1>
      <p>Three views of the same problem: breaches whose leaked data has been verified by Have I Been Pwned, material incidents that US-listed companies had to disclose to the SEC, and breach reports from the news.</p>
    </div>
    <div class="kpis">
      <div class="kpi"><span class="kpi-label">Breaches catalogued, ${hibp.length ? '120 days' : 'no data'}</span><span class="kpi-value">${fmtNum(hibp.length)}</span><span class="kpi-note">Have I Been Pwned</span></div>
      <div class="kpi"><span class="kpi-label">Accounts in those breaches</span><span class="kpi-value">${esc(fmtCompact(total))}</span><span class="kpi-note">not deduplicated across breaches</span></div>
      <div class="kpi"><span class="kpi-label">SEC incident disclosures</span><span class="kpi-value">${fmtNum(filings.length)}</span><span class="kpi-note">Form 8-K Item 1.05, 120 days</span></div>
      <div class="kpi"><span class="kpi-label">Breach incidents in the news</span><span class="kpi-value">${fmtNum(incidents.length)}${incidents.length === 12 ? '+' : ''}</span><span class="kpi-note">last 30 days</span></div>
    </div>
    ${panel({ title: 'Breach incidents in the news', more: '<a class="more" href="#incidents">All incidents</a>', body: incidents.length ? `<div class="rows">${incidents.map(incidentRow).join('')}</div>` : '<p class="empty" style="padding:8px 16px 12px">No breach reports in the current reporting window.</p>', flush: true })}
    ${panel({
      title: 'Verified breaches',
      sub: 'Newest additions to Have I Been Pwned. “Listed” is when the data was loaded, which can be long after the breach itself.',
      body: hibp.length ? '<div id="blist"></div>' : sourceUnavailable('Have I Been Pwned'),
      flush: Boolean(hibp.length),
    })}
    ${panel({
      title: 'Material incidents disclosed to the SEC',
      sub: 'Companies must file Form 8-K Item 1.05 within four business days of deciding a cybersecurity incident is material.',
      body: filings.length
        ? `<div class="table-wrap"><table><thead><tr><th>Filed</th><th>Company</th><th>Filing</th></tr></thead><tbody>${filings.map((f) => `<tr><td style="white-space:nowrap">${esc(fmtDate(f.filed))}</td><td>${esc(f.company)}</td><td>${extLink(f.url, f.form)}</td></tr>`).join('')}</tbody></table></div>`
        : sourceUnavailable('SEC EDGAR'),
    })}`;
  if (hibp.length) pagedList(main.querySelector('#blist'), breachRow, { pageSize: 30 })(hibp);
}

// ── Advisories and news streams ───────────────────────────────────────────
async function stream(main, { dataset, title, intro, kinds, emptyName }) {
  const [items, meta] = await Promise.all([load(dataset), load('meta')]);
  const st = { q: '', src: '', range: 'all', type: '' };
  const counts = new Map();
  for (const a of items) counts.set(a.src, (counts.get(a.src) || 0) + 1);
  const srcs = [...counts].sort((a, b) => srcName(a[0]).localeCompare(srcName(b[0])));
  const types = [...new Set(items.map((a) => a.type))].filter((t) => t && t !== 'other').sort();
  const feedCount = meta.sources.filter((s) => s.feed && kinds.includes(s.kind)).length;

  main.innerHTML = `
    <div class="page-head">
      <h1>${esc(title)}</h1>
      <p>${intro(feedCount)}</p>
    </div>
    <div class="filters" role="search">
      <label class="sr" for="aq">Filter</label>
      <input type="search" id="aq" placeholder="Filter by keyword, product or CVE" autocomplete="off" spellcheck="false">
      <label class="sr" for="asrc">Source</label>
      <select id="asrc"><option value="">All sources</option>${srcs.map(([s, n]) => `<option value="${esc(s)}">${esc(srcName(s))} (${n})</option>`).join('')}</select>
      ${dataset === 'news' ? `<label class="sr" for="atype">Type</label><select id="atype"><option value="">All types</option>${types.map((t) => `<option value="${esc(t)}">${esc(TYPE_LABEL[t] || t)}</option>`).join('')}</select>` : ''}
      ${segHtml('arange', [['1', '24 hours'], ['3', '3 days'], ['7', '7 days'], ['all', '30 days']], st.range, 'Published within')}
    </div>
    <p class="count-line" id="acount" aria-live="polite"></p>
    <section class="panel"><div id="alist"></div></section>`;

  const setItems = pagedList(main.querySelector('#alist'), (a) => articleRow(a, { showType: dataset === 'news' }), {
    pageSize: 60,
    emptyText: items.length ? 'Nothing matches these filters.' : `No ${emptyName} in this snapshot. The feeds could not be reached on the last run.`,
  });
  const apply = () => {
    const match = matcher(st.q);
    const days = st.range === 'all' ? Infinity : Number(st.range);
    const out = items.filter((a) => (!st.src || a.src === st.src) && (!st.type || a.type === st.type) && (days === Infinity || daysSince(a.date) <= days) && match(`${a.title} ${a.summary} ${a.cves.join(' ')}`));
    setItems(out);
    main.querySelector('#acount').textContent = `${fmtNum(out.length)} of ${fmtNum(items.length)} shown`;
  };
  main.querySelector('#aq').addEventListener('input', debounce((e) => {
    st.q = e.target.value;
    apply();
  }));
  main.querySelector('#asrc').addEventListener('change', (e) => {
    st.src = e.target.value;
    apply();
  });
  main.querySelector('#atype')?.addEventListener('change', (e) => {
    st.type = e.target.value;
    apply();
  });
  segmented(main.querySelector('#arange'), (v) => {
    st.range = v;
    apply();
  });
  apply();
}

export const advisories = (main) =>
  stream(main, {
    dataset: 'advisories',
    title: 'Official advisories',
    kinds: ['cert', 'vendor'],
    emptyName: 'advisories',
    intro: (n) => `Advisories straight from national CERTs, government agencies and vendor security teams: ${n} official feeds. CVE ids link to the matching vulnerability page.`,
  });

export const news = (main) =>
  stream(main, {
    dataset: 'news',
    title: 'News and research',
    kinds: ['news', 'research', 'community'],
    emptyName: 'news items',
    intro: (n) => `The raw stream behind the incident pages: security journalism, vendor research blogs and community discussion from ${n} feeds, newest first.`,
  });
