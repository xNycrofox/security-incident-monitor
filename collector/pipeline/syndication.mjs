import { INCIDENT_TYPES } from './classify.mjs';

const esc = (s) =>
  String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    // Control characters are not allowed in XML 1.0.
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, '');

const TYPE_LABEL = {
  'supply-chain': 'Supply chain',
  ransomware: 'Ransomware',
  breach: 'Breach',
  exploitation: 'Active exploitation',
  espionage: 'Espionage',
  malware: 'Malware',
  fraud: 'Fraud',
  disruption: 'Disruption',
  vulnerability: 'Vulnerability',
  'law-enforcement': 'Law enforcement',
  policy: 'Policy',
  other: 'Other',
};

function atom({ id, title, subtitle, selfUrl, siteUrl, updated, entries }) {
  const lines = [
    '<?xml version="1.0" encoding="utf-8"?>',
    '<feed xmlns="http://www.w3.org/2005/Atom">',
    `  <id>${esc(id)}</id>`,
    `  <title>${esc(title)}</title>`,
    `  <subtitle>${esc(subtitle)}</subtitle>`,
    `  <updated>${esc(updated)}</updated>`,
    '  <generator>Pwnorama</generator>',
  ];
  if (selfUrl) lines.push(`  <link rel="self" type="application/atom+xml" href="${esc(selfUrl)}"/>`);
  if (siteUrl) lines.push(`  <link rel="alternate" type="text/html" href="${esc(siteUrl)}"/>`);
  for (const e of entries) {
    lines.push('  <entry>');
    lines.push(`    <id>${esc(e.id)}</id>`);
    lines.push(`    <title>${esc(e.title)}</title>`);
    lines.push(`    <updated>${esc(e.updated)}</updated>`);
    if (e.published) lines.push(`    <published>${esc(e.published)}</published>`);
    if (e.link) lines.push(`    <link rel="alternate" href="${esc(e.link)}"/>`);
    for (const c of e.categories || []) lines.push(`    <category term="${esc(c)}"/>`);
    lines.push(`    <author><name>${esc(e.author || 'Pwnorama')}</name></author>`);
    lines.push(`    <content type="html">${esc(e.html)}</content>`);
    lines.push('  </entry>');
  }
  lines.push('</feed>', '');
  return lines.join('\n');
}

const p = (s) => (s ? `<p>${esc(s)}</p>` : '');
const a = (url, text) => `<a href="${esc(url)}">${esc(text)}</a>`;

function incidentEntry(i, feedName, siteUrl) {
  const sources = i.items
    .slice(0, 12)
    .map((it) => `<li>${a(it.url, it.title)} (${esc(feedName(it.src))})</li>`)
    .join('');
  const cves = i.cves.length ? p(`Related CVEs: ${i.cves.join(', ')}`) : '';
  return {
    id: `urn:pwnorama:incident:${i.id}`,
    title: `[${TYPE_LABEL[i.type] || i.type}] ${i.title}`,
    updated: i.lastSeen,
    published: i.firstSeen,
    link: siteUrl ? `${siteUrl}#inc-${i.id}` : i.items[0]?.url,
    categories: [i.type, ...i.types],
    html: `${p(i.summary)}${cves}<p>${i.reportCount} report${i.reportCount === 1 ? '' : 's'} from ${i.sourceCount} source${i.sourceCount === 1 ? '' : 's'}:</p><ul>${sources}</ul>`,
  };
}

function vulnEntry(v, siteUrl, when) {
  const facts = [
    v.cvss ? `CVSS ${v.cvss.score.toFixed(1)} (${v.cvss.sev})` : null,
    v.epss ? `EPSS ${(v.epss.score * 100).toFixed(1)}%` : null,
    v.kev ? `in CISA KEV since ${v.kev.added}${v.kev.due ? `, remediation due ${v.kev.due}` : ''}` : null,
    v.kev?.ransomware ? 'used in ransomware campaigns' : null,
    v.exploits ? 'public exploit code available' : null,
    `heat ${v.heat}/100`,
  ].filter(Boolean);
  const product = [v.vendor, v.product].filter(Boolean).join(' ');
  return {
    id: `urn:pwnorama:vuln:${v.id}:${when.slice(0, 10)}`,
    title: `${v.id}: ${v.title}`,
    updated: when,
    published: when,
    link: siteUrl ? `${siteUrl}#${v.id.toLowerCase()}` : `https://www.cve.org/CVERecord?id=${v.id}`,
    categories: [v.cvss?.sev, v.exploited ? 'exploited' : null].filter(Boolean),
    html: `${p(facts.join(' · '))}${product ? p(`Affected: ${product}`) : ''}${p(v.desc)}${v.kev?.action ? p(`Required action: ${v.kev.action}`) : ''}`,
  };
}

/**
 * Build the outgoing Atom and JSON feeds.
 * @returns {Record<string, string>} file name -> file content
 */
export function buildSyndication({ incidents, vulns, feedName, state, now, siteUrl }) {
  const nowIso = new Date(now).toISOString();
  const base = siteUrl ? siteUrl.replace(/\/+$/, '/') : '';
  const files = {};
  const feedUrl = (name) => (base ? `${base}feeds/${name}` : '');

  const real = incidents.filter((i) => INCIDENT_TYPES.has(i.type));
  const byFirstSeen = (list) => list.slice().sort((x, y) => (x.firstSeen < y.firstSeen ? 1 : -1));

  const make = (name, title, subtitle, list) => {
    const entries = byFirstSeen(list).slice(0, 60).map((i) => incidentEntry(i, feedName, base));
    files[name] = atom({
      id: `urn:pwnorama:feed:${name}`,
      title,
      subtitle,
      selfUrl: feedUrl(name),
      siteUrl: base,
      updated: entries[0]?.updated || nowIso,
      entries,
    });
  };
  make('incidents.xml', 'Pwnorama – Security incidents', 'Breaches, ransomware, supply-chain compromises, exploitation campaigns and other incidents, clustered from security reporting.', real);
  for (const type of ['supply-chain', 'ransomware', 'breach', 'exploitation']) {
    make(`incidents-${type}.xml`, `Pwnorama – ${TYPE_LABEL[type]} incidents`, `Incidents classified as "${TYPE_LABEL[type]}".`, real.filter((i) => i.type === type));
  }

  const kevEntries = vulns
    .filter((v) => v.kev)
    .sort((x, y) => (x.kev.added < y.kev.added ? 1 : x.kev.added > y.kev.added ? -1 : y.heat - x.heat))
    .slice(0, 60)
    .map((v) => vulnEntry(v, base, `${v.kev.added}T00:00:00Z`));
  files['exploited.xml'] = atom({
    id: 'urn:pwnorama:feed:exploited.xml',
    title: 'Pwnorama – Newly exploited vulnerabilities',
    subtitle: 'Vulnerabilities added to the CISA Known Exploited Vulnerabilities catalogue, enriched with EPSS, exploit availability and coverage.',
    selfUrl: feedUrl('exploited.xml'),
    siteUrl: base,
    updated: kevEntries[0]?.updated || nowIso,
    entries: kevEntries,
  });

  // A vulnerability enters the "hot" feed once, the first time its heat reaches the threshold.
  const HOT = 60;
  const firstHot = state.load('hot-first-seen', {});
  for (const v of vulns) if (v.heat >= HOT && !firstHot[v.id]) firstHot[v.id] = nowIso;
  for (const [id, at] of Object.entries(firstHot)) if (now - Date.parse(at) > 120 * 86_400_000) delete firstHot[id];
  state.save('hot-first-seen', firstHot);
  const vulnById = new Map(vulns.map((v) => [v.id, v]));
  const hotEntries = Object.entries(firstHot)
    .filter(([id]) => vulnById.has(id))
    .sort((x, y) => (x[1] < y[1] ? 1 : x[1] > y[1] ? -1 : vulnById.get(y[0]).heat - vulnById.get(x[0]).heat))
    .slice(0, 60)
    .map(([id, at]) => vulnEntry(vulnById.get(id), base, at));
  files['hot.xml'] = atom({
    id: 'urn:pwnorama:feed:hot.xml',
    title: 'Pwnorama – Hot vulnerabilities',
    subtitle: `Vulnerabilities whose heat score reached ${HOT} or more: exploited, exploitable and in the news.`,
    selfUrl: feedUrl('hot.xml'),
    siteUrl: base,
    updated: hotEntries[0]?.updated || nowIso,
    entries: hotEntries,
  });

  const jsonItems = [
    ...byFirstSeen(real).slice(0, 60).map((i) => {
      const e = incidentEntry(i, feedName, base);
      return { id: e.id, title: e.title, url: e.link, content_html: e.html, date_published: e.published, date_modified: e.updated, tags: e.categories };
    }),
    ...kevEntries.map((e) => ({ id: e.id, title: e.title, url: e.link, content_html: e.html, date_published: e.published, date_modified: e.updated, tags: e.categories })),
  ].sort((x, y) => (x.date_published < y.date_published ? 1 : -1));
  files['all.json'] = JSON.stringify(
    {
      version: 'https://jsonfeed.org/version/1.1',
      title: 'Pwnorama – Incidents and exploited vulnerabilities',
      description: 'Combined feed of security incidents and newly exploited vulnerabilities.',
      ...(base ? { home_page_url: base, feed_url: feedUrl('all.json') } : {}),
      items: jsonItems,
    },
    null,
    1,
  );
  return files;
}
