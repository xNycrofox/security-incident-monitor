import { load, esc, extLink, fmtDateTime, fmtNum, ago } from '../lib.js';
import { panel } from '../common.js';
import { t } from '../i18n.js';

// Labels and descriptions in these tables stay in English and are translated where they are rendered.
const KIND_LABEL = {
  catalogue: 'Vulnerability catalogues',
  score: 'Scoring',
  exploit: 'Exploit indexes',
  incident: 'Incident trackers',
  cert: 'CERTs and government',
  vendor: 'Vendor and project advisories',
  news: 'Security news',
  research: 'Research blogs',
  community: 'Community',
};
const KIND_ORDER = ['catalogue', 'score', 'exploit', 'incident', 'cert', 'vendor', 'news', 'research', 'community'];

const FEEDS = [
  ['incidents.xml', 'Incidents', 'Every new incident: breaches, ransomware, supply chain, exploitation and more.'],
  ['incidents-supply-chain.xml', 'Supply-chain incidents', 'Compromised packages, build systems and vendors.'],
  ['incidents-ransomware.xml', 'Ransomware incidents', 'Reported ransomware and extortion attacks.'],
  ['incidents-breach.xml', 'Breaches', 'Data breaches and intrusions.'],
  ['incidents-exploitation.xml', 'Exploitation campaigns', 'Reports of flaws being attacked in the wild.'],
  ['exploited.xml', 'Newly exploited vulnerabilities', 'Additions to CISA KEV with EPSS, exploit availability and required action.'],
  ['hot.xml', 'Hot vulnerabilities', 'A vulnerability appears once, when its heat first reaches 60.'],
  ['all.json', 'Everything (JSON Feed)', 'Incidents and newly exploited vulnerabilities as JSON Feed 1.1.'],
];

export async function render(main, { focus = null } = {}) {
  const meta = await load('meta');
  const base = meta.siteUrl ? meta.siteUrl.replace(/\/+$/, '/') : new URL('.', location.href).href;
  // Feeds only work from a public address; inside a private viewer they cannot be subscribed to.
  const publicSite = Boolean(meta.siteUrl) || !/claude\.ai|claudeusercontent|localhost|127\.0\.0\.1/.test(location.host);

  const groups = new Map(KIND_ORDER.map((k) => [k, []]));
  for (const s of meta.sources) (groups.get(s.kind) || groups.set(s.kind, []).get(s.kind)).push(s);
  const ok = meta.counts.sourcesOk;
  const stale = meta.counts.sourcesStale;
  const failed = meta.counts.sources - ok - stale;

  const statusCell = (s) => {
    const label = s.status === 'ok' ? t('OK') : s.status === 'stale' ? t('Using last good copy') : t('Unreachable');
    return `<span class="status ${esc(s.status)}">${label}</span>`;
  };
  const table = (list) => `<div class="table-wrap"><table>
      <thead><tr><th>${t('Source')}</th><th>${t('Status')}</th><th class="num">${t('Items')}</th><th>${t('Last fetched')}</th><th class="num">${t('Refresh interval')}</th></tr></thead>
      <tbody>${list
        .map(
          (s) => `<tr>
            <td>${extLink(s.home, s.name)}${s.official ? ` <span class="chip">${t('official')}</span>` : ''}${s.lang && s.lang !== 'en' ? ` <span class="chip">${esc(s.lang.toUpperCase())}</span>` : ''}
              ${s.description ? `<div class="muted" style="font-size:13px;margin-top:2px;max-width:70ch">${esc(s.description)}</div>` : ''}
              ${s.error ? `<div class="faint" style="font-size:12.5px;margin-top:2px">${esc(s.error)}</div>` : ''}</td>
            <td>${statusCell(s)}</td>
            <td class="num">${fmtNum(s.count)}</td>
            <td style="white-space:nowrap">${s.fetchedAt ? esc(ago(s.fetchedAt)) : '–'}</td>
            <td class="num" style="white-space:nowrap">${s.interval ? esc(s.interval >= 60 ? t('{n} h', { n: fmtNum(s.interval / 60) }) : t('{n} min', { n: s.interval })) : '–'}</td>
          </tr>`,
        )
        .join('')}</tbody></table></div>`;

  const feedLink = (file) =>
    publicSite ? `<a href="feeds/${esc(file)}" class="mono">${esc(`${base}feeds/${file}`)}</a>` : `<span class="mono">feeds/${esc(file)}</span>`;
  const feedRows = FEEDS.map(
    ([file, name, text]) => `<tr><td><strong>${esc(t(name))}</strong><div class="muted" style="font-size:13px">${esc(t(text))}</div></td>
      <td>${feedLink(file)}</td><td>${feedLink(`de/${file}`)}</td></tr>`,
  ).join('');

  main.innerHTML = `
    <div class="page-head">
      <h1>${t('Sources and method')}</h1>
      <p>${t('Pwnorama reads only public, machine-readable sources and links every item back to where it came from. Last run: {date}.', { date: esc(fmtDateTime(meta.generatedAt)) })}</p>
    </div>
    <div class="kpis">
      <div class="kpi"><span class="kpi-label">${t('Sources reached')}</span><span class="kpi-value">${fmtNum(ok)} <span class="muted" style="font-size:16px;font-weight:400">${t('of {n}', { n: fmtNum(meta.counts.sources) })}</span></span><span class="kpi-note">${stale ? t('{n} served from the last good copy', { n: stale }) : t('on the last run')}</span></div>
      <div class="kpi"><span class="kpi-label">${t('Unreachable')}</span><span class="kpi-value">${fmtNum(failed)}</span><span class="kpi-note">${failed ? t('listed below with the error') : t('none')}</span></div>
      <div class="kpi"><span class="kpi-label">${t('Vulnerabilities tracked')}</span><span class="kpi-value">${fmtNum(meta.counts.vulns)}</span><span class="kpi-note">${t('with a detail page each')}</span></div>
      <div class="kpi"><span class="kpi-label">${t('Reports clustered')}</span><span class="kpi-value">${fmtNum(meta.counts.articles)}</span><span class="kpi-note">${t('into {n} incidents and stories', { n: fmtNum(meta.counts.incidents) })}</span></div>
    </div>

    ${panel({
      id: 'feeds',
      title: t('Feeds'),
      sub: publicSite
        ? t('Atom and JSON feeds, regenerated on every run. Add them to any feed reader or pipe them into chat alerts.')
        : t('Atom and JSON feeds are generated on every run. They can be subscribed to once the site is hosted at a public address; this private preview cannot serve them to a feed reader.'),
      body: `<div class="table-wrap"><table><thead><tr><th>${t('Feed')}</th><th>${t('Address')}</th><th>${t('German edition')}</th></tr></thead><tbody>${feedRows}</tbody></table></div>`,
    })}

    ${panel({
      title: t('How the numbers are made'),
      body: `<dl class="kv">
        <dt>${t('Tracked vulnerabilities')}</dt><dd>${t('Every entry in CISA KEV; anything ENISA or CISA marks as exploited; critical CVEs published in the last {critical} days; high-severity CVEs from the last {high} days that are reachable over the network without privileges; and any CVE named in a monitored report.', { critical: meta.windows.critical, high: meta.windows.high })}</dd>
        <dt>${t('Heat (0–100)')}</dt><dd>${t('A triage score, not a severity score. Confirmed exploitation counts most (up to 37, fading with a 30-day half-life), then current reporting (up to 22), EPSS probability (up to 16), public exploit code (up to 12), CVSS severity (up to 10) and recency (up to 8). Each vulnerability page shows its own breakdown.')}</dd>
        <dt>${t('Incidents')}</dt><dd>${t('News, research and community items from the last {days} days are grouped when their headlines are similar enough (TF-IDF cosine similarity) and close in time, or when they name the same CVE. Each group becomes one incident; its type comes from keyword rules. Single reports are kept only when they describe an actual event.', { days: meta.windows.articles })}</dd>
        <dt>${t('Impact text')}</dt><dd>${t('“What an attacker can do” is derived mechanically from the published CVSS vector. It is as good as that vector.')}</dd>
        <dt>${t('Ransomware claims')}</dt><dd>${t('Taken from a tracker of leak sites. They are unverified statements by criminals. Leak-site addresses are never shown.')}</dd>
        <dt>${t('What is not here')}</dt><dd>${t('Nothing is written or summarised by a language model, and no item exists without a public source behind it. Private or paid intelligence is not included.')}</dd>
      </dl>`,
    })}

    ${[...groups]
      .filter(([, list]) => list.length)
      .map(([kind, list]) =>
        panel({
          title: t('{kind} ({ok}/{total} reached)', { kind: KIND_LABEL[kind] ? t(KIND_LABEL[kind]) : kind, ok: list.filter((s) => s.status === 'ok').length, total: list.length }),
          body: table(list),
        }),
      )
      .join('')}`;

  if (focus) main.querySelector(`#${focus}`)?.scrollIntoView();
}
