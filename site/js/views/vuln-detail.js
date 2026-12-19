import {
  load, shardOf, esc, extLink, safeUrl, fmtDate, fmtDateTime, ago, dueLabel, sevChip, heatClass, pct, plural, srcName,
  typeChip, SEV_LABEL, sevOf, siteRoot,
} from '../lib.js';
import { panel, citeBlock } from '../common.js';
import { citeVuln } from '../cite.js';
import { explain } from '../cvss.js';
import { t } from '../i18n.js';

// Labels in these maps stay in English and are translated where they are rendered.
const HEAT_PARTS = {
  exploited: ['Confirmed exploitation', 37],
  epss: ['Predicted exploitation (EPSS)', 16],
  exploits: ['Exploit code available', 12],
  coverage: ['Current reporting', 22],
  severity: ['Severity (CVSS)', 10],
  recency: ['Recently published', 8],
};

const REF_ORDER = ['vendor-advisory', 'patch', 'mitigation', 'government-resource', 'exploit', 'technical-description', 'third-party-advisory'];
const REF_LABEL = {
  'vendor-advisory': 'Vendor advisory', patch: 'Patch', mitigation: 'Mitigation', 'government-resource': 'Government',
  exploit: 'Exploit', 'technical-description': 'Technical write-up', 'third-party-advisory': 'Third-party advisory',
  'release-notes': 'Release notes', 'issue-tracking': 'Issue tracker', 'x_refsource_MISC': '', 'x_refsource_CONFIRM': 'Vendor',
};

const host = (u) => {
  try {
    return new URL(u).hostname.replace(/^www\./, '');
  } catch {
    return u;
  }
};

function notFound(main, id) {
  main.innerHTML = `
    <div class="page-head">
      <p class="crumbs"><a href="#vulnerabilities">${t('Vulnerabilities')}</a></p>
      <h1>${esc(t('{id} is not tracked here', { id }))}</h1>
      <p>${t('Pwnorama tracks exploited vulnerabilities, recent critical and high-severity CVEs and anything named in current reporting. This id is outside that set, or has not been published yet.')}</p>
    </div>
    <p>${extLink(`https://www.cve.org/CVERecord?id=${encodeURIComponent(id)}`, t('Look it up on CVE.org'))} · ${extLink(`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(id)}`, 'NVD')}</p>`;
}

export async function render(main, { id }) {
  const meta = await load('meta');
  let v;
  try {
    v = (await load(`d/v-${shardOf(id, meta.shards)}`))[id];
  } catch {
    v = null;
  }
  if (!v) return notFound(main, id);

  const ex = v.cvss ? explain(v.cvss.vector) : null;
  const chips = [sevChip(v.cvss ? v.cvss.score : null)];
  if (v.exploited) chips.push(`<span class="chip flag kev">${t('Exploited in the wild')}</span>`);
  if (v.kev?.ransomware) chips.push(`<span class="chip flag kev">${t('Used in ransomware campaigns')}</span>`);
  if (v.exploits) chips.push(`<span class="chip flag high">${t('Public exploit code')}</span>`);
  if (v.ssvc?.automatable === 'yes') chips.push(`<span class="chip flag high">${t('Automatable')}</span>`);
  for (const c of v.cwes.slice(0, 2)) chips.push(`<span class="chip">${esc(c.name || c.id)}</span>`);

  const facts = [
    [t('Heat'), `<span class="heat ${heatClass(v.heat)}" style="width:auto;height:auto;padding:2px 9px;display:inline-block">${v.heat}</span> <span class="muted" style="font-weight:400">/ 100</span>`, t('Triage priority right now')],
    [t('Severity'), v.cvss ? `${v.cvss.score.toFixed(1)} ${SEV_LABEL[sevOf(v.cvss.score)]}` : t('Not scored'), v.cvss ? `CVSS ${esc(v.cvss.version)}` : t('No CVSS assessment published yet')],
    [
      t('Exploitation probability'),
      v.epss ? pct(v.epss.score) : '–',
      v.epss ? (v.epss.pct !== null ? t('EPSS, higher than {pct} of all CVEs', { pct: pct(v.epss.pct, 0) }) : t('EPSS, next 30 days')) : t('No EPSS score available'),
    ],
    [t('Published'), v.published ? esc(fmtDate(v.published)) : '–', v.published ? esc(ago(v.published)) : ''],
  ];
  if (v.kev) facts.push([t('CISA deadline'), v.kev.due ? esc(fmtDate(v.kev.due)) : '–', v.kev.due ? esc(dueLabel(v.kev.due)) : '']);
  facts.push([t('Reporting'), plural(v.m30, 'report'), v.m7 ? t('{n} in the last 7 days', { n: v.m7 }) : t('in the last 30 days')]);

  // ── Exploitation status ────────────────────────────────────────────────
  let status = '';
  if (v.exploited) {
    const lines = [];
    if (v.kev) lines.push(t('Listed in the CISA Known Exploited Vulnerabilities catalogue since {date}.', { date: esc(fmtDate(v.kev.added)) }));
    if (v.kev?.ransomware) lines.push(t('CISA reports that this flaw is used in ransomware campaigns.'));
    if (!v.kev && v.exploitedBy.length) lines.push(t('Marked as actively exploited by {sources}.', { sources: esc(v.exploitedBy.join(` ${t('and')} `)) }));
    if (v.ssvc?.automatable === 'yes') lines.push(t('CISA rates exploitation as automatable, so expect indiscriminate scanning rather than targeted attacks only.'));
    status = `<div class="callout"><strong>${t('Attackers are using this vulnerability.')}</strong>${lines.map((l) => `<span>${l}</span>`).join('')}</div>`;
  } else if (v.exploits) {
    status = `<div class="callout info"><strong>${t('No confirmed exploitation yet, but exploit code is public.')}</strong><span>${t('The barrier for attackers is low. Treat this as likely to be attacked.')}</span></div>`;
  }

  // ── Impact ─────────────────────────────────────────────────────────────
  const impactBody = `
    ${ex?.headline ? `<p class="lede">${esc(ex.headline)}</p>` : ''}
    ${ex?.impact.length ? `<p class="muted" style="margin-top:10px">${t('A successful attacker can:')}</p><ul class="bullets" style="margin-top:6px">${ex.impact.map((x) => `<li>${esc(x)}</li>`).join('')}</ul>` : ''}
    ${ex?.rows.length ? `<dl class="kv" style="margin-top:14px">${ex.rows.map(([k2, val, text]) => `<dt>${esc(k2)}</dt><dd><strong>${esc(val)}.</strong> ${esc(text)}</dd>`).join('')}</dl>` : ''}
    ${!ex ? `<p class="muted">${t('No CVSS vector has been published yet, so reach and impact cannot be derived automatically. See the description and references.')}</p>` : ''}
    <h3 style="font-size:14px;margin:16px 0 6px">${t('Description')}</h3>
    <p style="max-width:78ch">${v.desc ? esc(v.desc) : `<span class="muted">${t('No description has been published yet.')}</span>`}</p>`;

  // ── Remediation ────────────────────────────────────────────────────────
  const fixes = v.products.filter((p) => /before /.test(p.versions)).slice(0, 6);
  const pkgFixes = v.packages.filter((p) => p.fixed).slice(0, 6);
  const patchRefs = v.refs.filter((r) => r.tags.some((tag) => ['vendor-advisory', 'patch', 'mitigation'].includes(tag))).slice(0, 6);
  const todo = [];
  if (v.kev?.action) todo.push(`<li><strong>${t('CISA required action:')}</strong> ${esc(v.kev.action)}</li>`);
  if (v.solution) todo.push(`<li><strong>${t('Vendor fix:')}</strong> ${esc(v.solution)}</li>`);
  if (v.workaround) todo.push(`<li><strong>${t('Workaround:')}</strong> ${esc(v.workaround)}</li>`);
  for (const p of pkgFixes) {
    todo.push(`<li>${t('Update {package} ({ecosystem}) to {version} or later.', {
      package: `<span class="mono">${esc(p.name)}</span>`,
      ecosystem: esc(p.ecosystem),
      version: `<strong>${esc(p.fixed)}</strong>`,
    })}</li>`);
  }
  if (!pkgFixes.length) for (const p of fixes) todo.push(`<li>${t('{product}: affected {versions}.', { product: esc(p.product), versions: esc(p.versions) })}</li>`);
  for (const r of [...(v.kev?.notes || []).filter((u) => !/nvd\.nist\.gov|cisa\.gov/.test(u)).map((u) => ({ url: u })), ...patchRefs]) {
    if (todo.some((item) => item.includes(esc(r.url)))) continue;
    todo.push(`<li>${extLink(r.url, r.name || host(r.url))} <span class="muted">${t('vendor guidance')}</span></li>`);
  }
  const todoBody = todo.length
    ? `<ul class="bullets">${todo.slice(0, 10).join('')}</ul>`
    : `<p class="muted">${t('No fix information has been published in the sources Pwnorama reads. Check the references below and the vendor’s advisory page.')}</p>`;

  // ── Affected ───────────────────────────────────────────────────────────
  const affected = v.products.length
    ? `<div class="table-wrap"><table><thead><tr><th>${t('Vendor')}</th><th>${t('Product')}</th><th>${t('Affected versions')}</th></tr></thead><tbody>${v.products
        .map((p) => `<tr><td class="nowrap">${esc(p.vendor || '–')}</td><td>${esc(p.product)}</td><td>${esc(p.versions || t('not specified'))}</td></tr>`)
        .join('')}</tbody></table></div>${v.productCount > v.products.length ? `<p class="note" style="margin-top:8px">${t('{n} more products are listed in the CVE record.', { n: v.productCount - v.products.length })}</p>` : ''}`
    : `<p class="muted">${t('The CVE record does not list affected products yet.')}</p>`;

  // ── Coverage ───────────────────────────────────────────────────────────
  const linkItem = (m) => `<li>${extLink(m.url, m.title)}<div class="src">${esc(srcName(m.src))} · ${esc(fmtDate(m.date))}</div></li>`;
  const incidents = v.incidents.length
    ? `<ul class="linklist">${v.incidents
        .map((i) => `<li><a href="#inc-${esc(i.id)}">${esc(i.title)}</a><div class="src">${typeChip(i.type)} ${t('{sources} · first reported {date}', { sources: plural(i.sourceCount, 'source'), date: esc(fmtDate(i.firstSeen)) })}</div></li>`)
        .join('')}</ul>`
    : '';
  const coverage =
    v.mentions.length || v.advisories.length || incidents
      ? `${incidents ? `<h3 style="font-size:14px;margin:0 0 8px">${t('Incidents')}</h3>${incidents}` : ''}
         ${v.mentions.length ? `<h3 style="font-size:14px;margin:${incidents ? 16 : 0}px 0 8px">${t('News and research')}</h3><ul class="linklist">${v.mentions.map(linkItem).join('')}</ul>` : ''}
         ${v.advisories.length ? `<h3 style="font-size:14px;margin:16px 0 8px">${t('Official advisories')}</h3><ul class="linklist">${v.advisories.map(linkItem).join('')}</ul>` : ''}`
      : `<p class="muted">${t('None of the monitored news, research or advisory feeds has named this CVE in the last 30 days.')}</p>`;

  // ── Exploit availability ───────────────────────────────────────────────
  let exploitBody = `<p class="muted">${t('No public exploit code is indexed in Metasploit, Nuclei templates, Exploit-DB or the GitHub PoC index.')}</p>`;
  if (v.exploits) {
    const e = v.exploits;
    const parts = [];
    if (e.msf.length) parts.push(`<li><strong>Metasploit:</strong> ${e.msf.map((m) => `${esc(m.name)} <span class="mono muted">${esc(m.path)}</span>`).join('; ')}</li>`);
    if (e.nuclei) parts.push(`<li><strong>${t('Nuclei template:')}</strong> ${extLink(`https://github.com/projectdiscovery/nuclei-templates/blob/main/${e.nuclei.file}`, e.nuclei.name || e.nuclei.file)}</li>`);
    for (const x of e.edb) parts.push(`<li><strong>Exploit-DB ${esc(x.id)}:</strong> ${extLink(`https://www.exploit-db.com/exploits/${encodeURIComponent(x.id)}`, x.title)} <span class="muted">${x.verified ? t('{date}, verified', { date: esc(x.date) }) : esc(x.date)}</span></li>`);
    if (e.pocCount) {
      const repos = `<strong>${plural(e.pocCount, 'GitHub repository', 'GitHub repositories')}</strong>`;
      const links = e.poc.map((p) => extLink(p.url, p.repo)).join(', ');
      let line;
      if (!e.poc.length) line = t('{repos} claim proof-of-concept code', { repos });
      else if (e.pocCount > e.poc.length) line = t('{repos} claim proof-of-concept code: {links} and more', { repos, links });
      else line = t('{repos} claim proof-of-concept code: {links}', { repos, links });
      parts.push(`<li>${line}</li>`);
    }
    exploitBody = `<ul class="bullets">${parts.join('')}</ul><p class="note" style="margin-top:10px">${t('Repositories on GitHub are not vetted. Some PoC repositories are fake or carry malware.')}</p>`;
  }

  // ── Scores ─────────────────────────────────────────────────────────────
  const heatRows = Object.entries(HEAT_PARTS)
    .filter(([k2]) => v.heatParts[k2])
    .map(([k2, [label, max]]) => `<div style="margin-top:8px"><div style="display:flex;justify-content:space-between;font-size:13px"><span>${esc(t(label))}</span><span class="num muted">${v.heatParts[k2]} / ${max}</span></div><div class="meter"><span style="width:${Math.min(100, (v.heatParts[k2] / max) * 100)}%"></span></div></div>`)
    .join('');
  const scores = `
    ${v.cvss ? `<dl class="kv"><dt>CVSS ${esc(v.cvss.version)}</dt><dd><strong>${v.cvss.score.toFixed(1)}</strong> ${SEV_LABEL[sevOf(v.cvss.score)]}</dd>${ex ? ex.cia.map(([k2, val]) => `<dt>${k2}</dt><dd>${esc(val)}</dd>`).join('') : ''}</dl><p class="vector" style="margin-top:8px">${esc(v.cvss.vector)}</p>` : `<p class="muted">${t('No CVSS score published.')}</p>`}
    ${v.cvssAll.length > 1 ? `<p class="note" style="margin-top:8px">${t('Other assessments: {list}', { list: v.cvssAll.map((c) => `${esc(c.src)} ${c.score.toFixed(1)} (v${esc(c.version)})`).join(', ') })}</p>` : ''}
    ${v.epss ? `<dl class="kv" style="margin-top:14px"><dt>EPSS</dt><dd>${t('{pct} chance of exploitation within 30 days', { pct: `<strong>${pct(v.epss.score, 2)}</strong>` })}</dd></dl><div class="meter" style="margin-top:6px"><span style="width:${Math.max(1, v.epss.score * 100)}%"></span></div>` : ''}
    ${v.ssvc ? `<dl class="kv" style="margin-top:14px"><dt>${t('SSVC exploitation')}</dt><dd>${esc(v.ssvc.exploitation || '–')}</dd><dt>${t('Automatable')}</dt><dd>${esc(v.ssvc.automatable || '–')}</dd><dt>${t('Technical impact')}</dt><dd>${esc(v.ssvc.impact || '–')}</dd></dl><p class="note" style="margin-top:6px">${t('CISA Vulnrichment assessment.')}</p>` : ''}
    <h3 style="font-size:14px;margin:16px 0 0">${t('Why heat is {n}', { n: v.heat })}</h3>${heatRows || `<p class="muted">${t('No contributing signals.')}</p>`}`;

  // ── Timeline ───────────────────────────────────────────────────────────
  const events = [];
  if (v.published) events.push([v.published, t('CVE published'), false]);
  if (v.kev) events.push([v.kev.added, t('Added to CISA KEV as exploited'), true]);
  if (v.kev?.due) events.push([v.kev.due, t('CISA remediation deadline'), false]);
  for (const m of v.exploits?.msf || []) if (m.added) events.push([m.added, t('Metasploit module: {name}', { name: m.name }), false]);
  for (const x of v.exploits?.edb || []) if (x.date) events.push([x.date, t('Exploit-DB entry {id}', { id: x.id }), false]);
  if (v.mentions.length) events.push([v.mentions[v.mentions.length - 1].date, t('First report seen ({source})', { source: srcName(v.mentions[v.mentions.length - 1].src) }), false]);
  if (v.updated) events.push([v.updated, t('CVE record last updated'), false]);
  const norm = (d) => (d.length === 10 ? `${d}T00:00:00Z` : d);
  events.sort((a, b) => (norm(a[0]) < norm(b[0]) ? -1 : 1));
  const timeline = `<ol class="timeline">${events.map(([d, label, key]) => `<li${key ? ' class="key"' : ''}><time>${esc(fmtDate(d))}</time>${esc(label)}</li>`).join('')}</ol>`;

  // ── References ─────────────────────────────────────────────────────────
  const rank = (r) => {
    const i = REF_ORDER.findIndex((tag) => r.tags.includes(tag));
    return i === -1 ? 99 : i;
  };
  const refs = v.refs.length
    ? `<ul class="linklist">${v.refs
        .slice()
        .sort((a, b) => rank(a) - rank(b))
        .map((r) => {
          const tags = r.tags.map((tag) => (REF_LABEL[tag] ? t(REF_LABEL[tag]) : '')).filter(Boolean);
          return `<li><a href="${safeUrl(r.url)}" target="_blank" rel="noopener noreferrer">${esc(r.name || r.url)}</a><div class="src">${esc(host(r.url))}${tags.length ? ` · ${esc([...new Set(tags)].join(', '))}` : ''}</div></li>`;
        })
        .join('')}</ul>`
    : `<p class="muted">${t('No references listed.')}</p>`;

  const ids = [
    extLink(`https://www.cve.org/CVERecord?id=${v.id}`, 'CVE.org'),
    extLink(`https://nvd.nist.gov/vuln/detail/${v.id}`, 'NVD'),
    v.euvd ? extLink(`https://euvd.enisa.europa.eu/vulnerability/${encodeURIComponent(v.euvd)}`, v.euvd) : '',
    ...v.ghsa.map((g) => extLink(`https://github.com/advisories/${encodeURIComponent(g)}`, g)),
    v.kev ? extLink(`https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=${v.id}`, t('CISA KEV entry')) : '',
    ...v.cwes.map((c) => extLink(`https://cwe.mitre.org/data/definitions/${c.id.replace('CWE-', '')}.html`, c.id)),
  ].filter(Boolean);
  const record = v.assigner
    ? `<p class="note" style="margin-top:10px">${t('Assigned by {name}.', { name: esc(v.assigner) })}${v.updated ? ` ${t('Record updated {date}.', { date: esc(fmtDateTime(v.updated)) })}` : ''}</p>`
    : '';

  const subject = [v.vendor, v.product].filter(Boolean).join(' ');
  main.innerHTML = `
    <div class="detail-head">
      <p class="crumbs"><a href="#${v.exploited ? 'exploited' : 'vulnerabilities'}">${v.exploited ? t('Exploited') : t('Vulnerabilities')}</a> / <span class="mono">${esc(v.id)}</span></p>
      <span class="detail-id">${esc(v.id)}${subject ? ` · ${esc(subject)}` : ''}</span>
      <h1>${esc(v.title)}</h1>
      <div class="chips">${chips.join('')}</div>
    </div>
    <div class="facts">${facts.map(([label, value, note]) => `<div class="fact"><span class="fact-label">${esc(label)}</span><span class="fact-value">${value}</span><span class="fact-note">${note}</span></div>`).join('')}</div>
    ${status}
    <div class="grid split">
      <div class="stack">
        ${panel({ title: t('What an attacker can do'), body: impactBody })}
        ${panel({ title: t('What to do'), body: todoBody })}
        ${panel({ title: t('Affected products'), body: affected })}
        ${panel({ title: t('Coverage'), sub: t('Incidents, reporting and official advisories that name this CVE.'), body: coverage })}
        ${panel({ title: t('References'), body: refs })}
      </div>
      <div class="stack">
        ${panel({ title: t('Exploit availability'), body: exploitBody })}
        ${panel({ title: t('Scores'), body: scores })}
        ${panel({ title: t('Timeline'), body: timeline })}
        ${panel({ title: t('Identifiers and records'), body: `<div class="chips">${ids.map((l) => l.replace('<a ', '<a class="chip" ')).join('')}</div>${record}` })}
        ${panel({
          title: t('Cite'),
          id: 'cite',
          body: citeBlock({
            cite: citeVuln({ id: v.id, title: v.title, siteUrl: siteRoot(meta), snapshot: meta.generatedAt, retrieved: new Date().toISOString() }),
            slug: `pwnorama-${v.id.toLowerCase()}`,
            intro: `<p class="note">${t('The CVE record is the primary source for the flaw itself: {link}. The reference below is for this combined view as of the current snapshot.', { link: extLink(`https://www.cve.org/CVERecord?id=${encodeURIComponent(v.id)}`, v.id) })}</p>`,
            extra: `<p class="note">${esc(t('Scores and exploitation status change over time and are not archived here. Quote the snapshot time.'))} <a href="#about">${esc(t('How to cite'))}</a></p>`,
          }),
        })}
      </div>
    </div>`;
}
