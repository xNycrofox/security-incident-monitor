import { INCIDENT_TYPES } from './classify.mjs';

const esc = (s) =>
  String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    // Control characters are not allowed in XML 1.0.
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, '');

const plural = (n, one, other) => `${n} ${n === 1 ? one : other}`;

const DE_DATE = new Intl.DateTimeFormat('de-DE', { day: '2-digit', month: '2-digit', year: 'numeric', timeZone: 'UTC' });

// Everything the generator writes itself, one table per language. Text taken
// from the data (titles, summaries, source names, CISA's action text) is passed
// through untranslated.
const MESSAGES = {
  en: {
    types: {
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
    },
    // Severity names in the data are already English.
    severity: {},
    exploited: 'exploited',
    date: (day) => day,
    percent: (x) => `${x.toFixed(1)}%`,
    incidentsTitle: 'Pwnorama – Security incidents',
    incidentsSubtitle: 'Breaches, ransomware, supply-chain compromises, exploitation campaigns and other incidents, clustered from security reporting.',
    typeTitle: (label) => `Pwnorama – ${label} incidents`,
    typeSubtitle: (label) => `Incidents classified as "${label}".`,
    exploitedTitle: 'Pwnorama – Newly exploited vulnerabilities',
    exploitedSubtitle: 'Vulnerabilities added to the CISA Known Exploited Vulnerabilities catalogue, enriched with EPSS, exploit availability and coverage.',
    hotTitle: 'Pwnorama – Hot vulnerabilities',
    hotSubtitle: (min) => `Vulnerabilities whose heat score reached ${min} or more: exploited, exploitable and in the news.`,
    allTitle: 'Pwnorama – Incidents and exploited vulnerabilities',
    allDescription: 'Combined feed of security incidents and newly exploited vulnerabilities.',
    relatedCves: (list) => `Related CVEs: ${list}`,
    coverage: (reports, sources) => `${plural(reports, 'report', 'reports')} from ${plural(sources, 'source', 'sources')}:`,
    inKev: (since, due) => `in CISA KEV since ${since}${due ? `, remediation due ${due}` : ''}`,
    ransomwareUse: 'used in ransomware campaigns',
    exploitCode: 'public exploit code available',
    heat: (n) => `heat ${n}/100`,
    affected: (product) => `Affected: ${product}`,
    requiredAction: (text) => `Required action: ${text}`,
  },
  de: {
    types: {
      'supply-chain': 'Supply Chain',
      ransomware: 'Ransomware',
      breach: 'Datenleck',
      exploitation: 'Aktive Ausnutzung',
      espionage: 'Spionage',
      malware: 'Malware',
      fraud: 'Betrug',
      disruption: 'Störung',
      vulnerability: 'Schwachstelle',
      'law-enforcement': 'Strafverfolgung',
      policy: 'Regulierung',
      other: 'Sonstiges',
    },
    severity: { critical: 'kritisch', high: 'hoch', medium: 'mittel', low: 'niedrig', none: 'keine', unknown: 'unbekannt' },
    exploited: 'aktiv ausgenutzt',
    date: (day) => {
      const ms = Date.parse(day);
      return Number.isNaN(ms) ? day : DE_DATE.format(ms);
    },
    percent: (x) => `${x.toFixed(1).replace('.', ',')}\u00a0%`,
    incidentsTitle: 'Pwnorama – Sicherheitsvorfälle',
    incidentsSubtitle: 'Datenlecks, Ransomware, Supply-Chain-Angriffe, aktiv ausgenutzte Schwachstellen und weitere Vorfälle, gebündelt aus der Sicherheitsberichterstattung.',
    typeTitle: (label) => `Pwnorama – Vorfälle: ${label}`,
    typeSubtitle: (label) => `Vorfälle der Kategorie „${label}“.`,
    exploitedTitle: 'Pwnorama – Neu ausgenutzte Schwachstellen',
    exploitedSubtitle: 'Schwachstellen, die neu in den CISA-Katalog „Known Exploited Vulnerabilities“ (KEV) aufgenommen wurden, ergänzt um EPSS, Exploit-Verfügbarkeit und Berichterstattung.',
    hotTitle: 'Pwnorama – Brisante Schwachstellen',
    hotSubtitle: (min) => `Schwachstellen mit einem Heat-Score von ${min} oder mehr: aktiv ausgenutzt, ausnutzbar und in den Schlagzeilen.`,
    allTitle: 'Pwnorama – Vorfälle und ausgenutzte Schwachstellen',
    allDescription: 'Gemeinsamer Feed für Sicherheitsvorfälle und neu ausgenutzte Schwachstellen.',
    relatedCves: (list) => `Zugehörige CVEs: ${list}`,
    coverage: (reports, sources) => `${plural(reports, 'Bericht', 'Berichte')} aus ${plural(sources, 'Quelle', 'Quellen')}:`,
    inKev: (since, due) => `im CISA-KEV-Katalog seit ${since}${due ? `, Behebung fällig bis ${due}` : ''}`,
    ransomwareUse: 'in Ransomware-Kampagnen eingesetzt',
    exploitCode: 'Exploit-Code öffentlich verfügbar',
    heat: (n) => `Heat-Score ${n}/100`,
    affected: (product) => `Betroffen: ${product}`,
    requiredAction: (text) => `Erforderliche Maßnahme: ${text}`,
  },
};

// The primary edition keeps the plain file names and ids; every other language
// gets its own folder and an id suffix.
const PRIMARY = 'en';
const LANGS = Object.keys(MESSAGES);
const HOT = 60;
const INCIDENT_TYPE_FEEDS = ['supply-chain', 'ransomware', 'breach', 'exploitation'];

function atom({ id, lang, title, subtitle, selfUrl, siteUrl, alternates, updated, entries }) {
  const lines = [
    '<?xml version="1.0" encoding="utf-8"?>',
    `<feed xmlns="http://www.w3.org/2005/Atom" xml:lang="${esc(lang)}">`,
    `  <id>${esc(id)}</id>`,
    `  <title>${esc(title)}</title>`,
    `  <subtitle>${esc(subtitle)}</subtitle>`,
    `  <updated>${esc(updated)}</updated>`,
    '  <generator>Pwnorama</generator>',
  ];
  if (selfUrl) lines.push(`  <link rel="self" type="application/atom+xml" href="${esc(selfUrl)}"/>`);
  if (siteUrl) lines.push(`  <link rel="alternate" type="text/html" href="${esc(siteUrl)}"/>`);
  for (const alt of alternates || []) {
    lines.push(`  <link rel="alternate" type="application/atom+xml" hreflang="${esc(alt.lang)}" href="${esc(alt.url)}"/>`);
  }
  for (const e of entries) {
    lines.push('  <entry>');
    lines.push(`    <id>${esc(e.id)}</id>`);
    lines.push(`    <title>${esc(e.title)}</title>`);
    lines.push(`    <updated>${esc(e.updated)}</updated>`);
    if (e.published) lines.push(`    <published>${esc(e.published)}</published>`);
    if (e.link) lines.push(`    <link rel="alternate" href="${esc(e.link)}"/>`);
    for (const c of e.categories || []) {
      lines.push(`    <category term="${esc(c.term)}"${c.label ? ` label="${esc(c.label)}"` : ''}/>`);
    }
    lines.push(`    <author><name>${esc(e.author || 'Pwnorama')}</name></author>`);
    lines.push(`    <content type="html">${esc(e.html)}</content>`);
    lines.push('  </entry>');
  }
  lines.push('</feed>', '');
  return lines.join('\n');
}

const p = (s) => (s ? `<p>${esc(s)}</p>` : '');
const a = (url, text) => `<a href="${esc(url)}">${esc(text)}</a>`;

function incidentEntry(i, ed) {
  const { L } = ed;
  const sources = i.items
    .slice(0, 12)
    .map((it) => `<li>${a(it.url, it.title)} (${esc(ed.feedName(it.src))})</li>`)
    .join('');
  const cves = i.cves.length ? p(L.relatedCves(i.cves.join(', '))) : '';
  return {
    id: `urn:pwnorama:incident:${i.id}${ed.idSuffix}`,
    title: `[${L.types[i.type] || i.type}] ${i.title}`,
    updated: i.lastSeen,
    published: i.firstSeen,
    link: ed.base ? `${ed.base}#inc-${i.id}` : i.items[0]?.url,
    categories: [i.type, ...i.types].map((type) => ed.category(type, L.types[type])),
    html: `${p(i.summary)}${cves}<p>${esc(L.coverage(i.reportCount, i.sourceCount))}</p><ul>${sources}</ul>`,
  };
}

function vulnEntry(v, when, ed) {
  const { L } = ed;
  const severity = v.cvss ? L.severity[v.cvss.sev] || v.cvss.sev : null;
  const facts = [
    v.cvss ? `CVSS ${v.cvss.score.toFixed(1)} (${severity})` : null,
    v.epss ? `EPSS ${L.percent(v.epss.score * 100)}` : null,
    v.kev ? L.inKev(L.date(v.kev.added), v.kev.due ? L.date(v.kev.due) : '') : null,
    v.kev?.ransomware ? L.ransomwareUse : null,
    v.exploits ? L.exploitCode : null,
    L.heat(v.heat),
  ].filter(Boolean);
  const product = [v.vendor, v.product].filter(Boolean).join(' ');
  return {
    id: `urn:pwnorama:vuln:${v.id}:${when.slice(0, 10)}${ed.idSuffix}`,
    title: `${v.id}: ${v.title}`,
    updated: when,
    published: when,
    link: ed.base ? `${ed.base}#${v.id.toLowerCase()}` : `https://www.cve.org/CVERecord?id=${v.id}`,
    categories: [
      v.cvss?.sev ? ed.category(v.cvss.sev, severity) : null,
      v.exploited ? ed.category('exploited', L.exploited) : null,
    ].filter(Boolean),
    html: `${p(facts.join(' · '))}${product ? p(L.affected(product)) : ''}${p(v.desc)}${v.kev?.action ? p(L.requiredAction(v.kev.action)) : ''}`,
  };
}

const byFirstSeen = (list) => list.slice().sort((x, y) => (x.firstSeen < y.firstSeen ? 1 : -1));

/**
 * Render all feeds for one language from an already selected set of incidents and vulnerabilities.
 * @returns {Record<string, string>} file name (with language folder) -> file content
 */
function buildEdition(lang, { real, kev, hot, feedName, nowIso, base }) {
  const L = MESSAGES[lang];
  const pathOf = (code, name) => (code === PRIMARY ? name : `${code}/${name}`);
  const feedUrl = (code, name) => (base ? `${base}feeds/${pathOf(code, name)}` : '');
  const ed = {
    L,
    base,
    feedName,
    idSuffix: lang === PRIMARY ? '' : `:${lang}`,
    // Terms are the same in every edition so a filter works on any of them;
    // translated editions add a readable label.
    category: (term, label) => (lang !== PRIMARY && label ? { term, label } : { term }),
  };
  const files = {};

  const writeAtom = (name, title, subtitle, entries) => {
    files[pathOf(lang, name)] = atom({
      id: `urn:pwnorama:feed:${name}${ed.idSuffix}`,
      lang,
      title,
      subtitle,
      selfUrl: feedUrl(lang, name),
      siteUrl: base,
      alternates: base ? LANGS.filter((code) => code !== lang).map((code) => ({ lang: code, url: feedUrl(code, name) })) : [],
      updated: entries[0]?.updated || nowIso,
      entries,
    });
  };
  const incidentEntries = (list) => byFirstSeen(list).slice(0, 60).map((i) => incidentEntry(i, ed));

  writeAtom('incidents.xml', L.incidentsTitle, L.incidentsSubtitle, incidentEntries(real));
  for (const type of INCIDENT_TYPE_FEEDS) {
    const label = L.types[type];
    writeAtom(`incidents-${type}.xml`, L.typeTitle(label), L.typeSubtitle(label), incidentEntries(real.filter((i) => i.type === type)));
  }

  const kevEntries = kev.map((v) => vulnEntry(v, `${v.kev.added}T00:00:00Z`, ed));
  writeAtom('exploited.xml', L.exploitedTitle, L.exploitedSubtitle, kevEntries);
  writeAtom('hot.xml', L.hotTitle, L.hotSubtitle(HOT), hot.map(({ vuln, at }) => vulnEntry(vuln, at, ed)));

  const jsonItem = (e) => ({
    id: e.id,
    title: e.title,
    url: e.link,
    content_html: e.html,
    date_published: e.published,
    date_modified: e.updated,
    tags: e.categories.map((c) => c.label || c.term),
  });
  const jsonItems = [...incidentEntries(real).map(jsonItem), ...kevEntries.map(jsonItem)].sort((x, y) => (x.date_published < y.date_published ? 1 : -1));
  files[pathOf(lang, 'all.json')] = JSON.stringify(
    {
      version: 'https://jsonfeed.org/version/1.1',
      title: L.allTitle,
      description: L.allDescription,
      language: lang,
      ...(base ? { home_page_url: base, feed_url: feedUrl(lang, 'all.json') } : {}),
      items: jsonItems,
    },
    null,
    1,
  );
  return files;
}

/**
 * Build the outgoing Atom and JSON feeds in every language. English files keep
 * their plain names; other languages live in a folder named after the language.
 * @returns {Record<string, string>} file name -> file content
 */
export function buildSyndication({ incidents, vulns, feedName, state, now, siteUrl }) {
  const nowIso = new Date(now).toISOString();
  const base = siteUrl ? siteUrl.replace(/\/*$/, '/') : '';

  const real = incidents.filter((i) => INCIDENT_TYPES.has(i.type));

  const kev = vulns
    .filter((v) => v.kev)
    .sort((x, y) => (x.kev.added < y.kev.added ? 1 : x.kev.added > y.kev.added ? -1 : y.heat - x.heat))
    .slice(0, 60);

  // A vulnerability enters the "hot" feed once, the first time its heat reaches the threshold.
  // The record is updated once per run, before any edition is rendered, so all languages
  // list the same entries with the same timestamps.
  const firstHot = state.load('hot-first-seen', {});
  for (const v of vulns) if (v.heat >= HOT && !firstHot[v.id]) firstHot[v.id] = nowIso;
  for (const [id, at] of Object.entries(firstHot)) if (now - Date.parse(at) > 120 * 86_400_000) delete firstHot[id];
  state.save('hot-first-seen', firstHot);
  const vulnById = new Map(vulns.map((v) => [v.id, v]));
  const hot = Object.entries(firstHot)
    .filter(([id]) => vulnById.has(id))
    .sort((x, y) => (x[1] < y[1] ? 1 : x[1] > y[1] ? -1 : vulnById.get(y[0]).heat - vulnById.get(x[0]).heat))
    .slice(0, 60)
    .map(([id, at]) => ({ vuln: vulnById.get(id), at }));

  const files = {};
  for (const lang of LANGS) Object.assign(files, buildEdition(lang, { real, kev, hot, feedName, nowIso, base }));
  return files;
}
