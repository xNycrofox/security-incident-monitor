// Static pages for archived incidents. They carry the full record without any
// script, so they can be cited, crawled, printed and stored by web archives.
import { citeIncident, incidentUrl } from '../../site/js/cite.js';

const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
const safeUrl = (u) => (/^https?:\/\//i.test(String(u)) ? esc(u) : '#');
const day = (iso) => String(iso || '').slice(0, 10);
const stamp = (iso) => `${String(iso || '').slice(0, 16).replace('T', ' ')} UTC`;
const num = (n) => Number(n).toLocaleString('en-US');

const TYPE_LABEL = {
  'supply-chain': 'Supply chain',
  ransomware: 'Ransomware',
  breach: 'Breach',
  exploitation: 'Active exploitation',
  espionage: 'Espionage',
  malware: 'Malware',
  fraud: 'Fraud & phishing',
  disruption: 'Disruption',
  vulnerability: 'Vulnerability',
  'law-enforcement': 'Law enforcement',
  policy: 'Policy & legal',
  other: 'Other',
};

// The earliest capture the Wayback Machine holds on or after the given day.
export const waybackUrl = (url, iso) => `https://web.archive.org/web/${day(iso).replace(/-/g, '')}/${url}`;

// Follows the theme chosen in the dashboard.
const MODE_SCRIPT = `<script>try{if(localStorage.getItem('pwnorama:mode')==='light')document.documentElement.dataset.mode='light'}catch(e){}</script>`;

// A build without a site address only knows the page's relative path. The
// references then get the address the page is actually served from.
const ABSOLUTE_URL_SCRIPT = (relative) =>
  `\n  <script>(function(){var u=location.href.split('#')[0];document.querySelectorAll('.r-cite').forEach(function(e){e.textContent=e.textContent.split(${JSON.stringify(relative)}).join(u)})})()</script>`;

function shell({ title, description, head = '', body, canonical }) {
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title)}</title>
<meta name="description" content="${esc(description)}">
<meta name="color-scheme" content="dark light">
${canonical ? `<link rel="canonical" href="${esc(canonical)}">\n` : ''}${head}<link rel="stylesheet" href="../css/app.css">
${MODE_SCRIPT}
</head>
<body class="record-page">
<header class="top">
  <div class="top-row">
    <a class="brand" href="../" aria-label="Pwnorama overview">
      <svg class="brand-mark" viewBox="0 0 32 32" width="26" height="26" aria-hidden="true">
        <circle cx="16" cy="16" r="14" fill="none" stroke="currentColor" stroke-width="2"/>
        <path d="M2 16h8l3-7 5 14 3-7h9" fill="none" stroke="var(--crit)" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/>
      </svg>
      <span class="brand-name">Pwnorama</span>
    </a>
    <nav class="record-nav" aria-label="Sections">
      <a href="../">Dashboard</a>
      <a href="./">Incident archive</a>
      <a href="../#about">About and citing</a>
    </nav>
  </div>
</header>
<main id="main" class="record">
${body}
</main>
<footer class="foot">Pwnorama is an automatic aggregator. Titles and summaries belong to the linked publishers; the reports themselves are the authority on what happened.</footer>
</body>
</html>
`;
}

function reportList(items, kind) {
  if (!items.length) return '';
  const rows = items
    .slice()
    .sort((a, b) => (a.date < b.date ? -1 : 1))
    .map(
      (it) => `<li>
      <time datetime="${esc(it.date)}">${day(it.date)}</time>
      <span class="r-src">${esc(it.source || it.src)}</span>
      <a href="${safeUrl(it.url)}" rel="noopener nofollow"${it.lang && it.lang !== 'en' ? ` hreflang="${esc(it.lang)}"` : ''}>${esc(it.title)}</a>
      <a class="r-arch" href="${safeUrl(waybackUrl(it.url, it.date))}" rel="noopener nofollow">archived copy</a>
    </li>`,
    )
    .join('\n');
  return `<section aria-labelledby="h-${kind}">
  <h2 id="h-${kind}">${kind === 'reports' ? `Source reports (${items.length})` : `Official advisories (${items.length})`}</h2>
  <ol class="r-list">
${rows}
  </ol>
</section>`;
}

function breachBlock(breach) {
  if (!breach) return '';
  const rows = [];
  if (breach.victim) rows.push(['Organisation', esc(breach.victim)]);
  if (breach.affected) rows.push(['Stated number affected', `${num(breach.affected.count)} ${esc(breach.affected.unit || '')}`]);
  if (breach.data?.length) rows.push(['Data named in reports', esc(breach.data.join(', '))]);
  if (breach.vector) rows.push(['Reported cause', esc(breach.vector)]);
  if (!rows.length) return '';
  return `<section aria-labelledby="h-breach">
  <h2 id="h-breach">Extracted facts</h2>
  <dl class="r-facts">${rows.map(([k, v]) => `<div><dt>${k}</dt><dd>${v}</dd></div>`).join('')}</dl>
  <p class="r-note">Read from headlines and summaries by pattern rules. Check the source reports before quoting a figure.</p>
</section>`;
}

/** One incident record as a standalone page. */
export function incidentPage({ record, siteUrl, generatedAt }) {
  const cite = citeIncident({ record, siteUrl, retrieved: generatedAt });
  const canonical = siteUrl ? cite.url : '';
  const typeLabel = TYPE_LABEL[record.type] || record.type;
  const jsonLd = {
    '@context': 'https://schema.org',
    '@type': 'Report',
    '@id': canonical || undefined,
    name: record.title,
    headline: record.title,
    abstract: record.summary || undefined,
    identifier: `pwnorama:${record.id}`,
    version: String(record.revision || 1),
    datePublished: record.archived || record.firstSeen,
    dateModified: record.updated || record.lastSeen,
    temporalCoverage: `${day(record.firstSeen)}/${day(record.lastSeen)}`,
    about: record.type,
    keywords: [typeLabel, ...record.cves, ...(record.breach?.victim ? [record.breach.victim] : [])].join(', '),
    inLanguage: 'en',
    isAccessibleForFree: true,
    publisher: { '@type': 'Organization', name: 'Pwnorama', url: siteUrl || undefined },
    isBasedOn: [...record.items, ...record.official].map((it) => ({
      '@type': 'Article',
      headline: it.title,
      url: it.url,
      datePublished: it.date,
      publisher: { '@type': 'Organization', name: it.source || it.src },
    })),
  };
  const head = `<meta name="citation_title" content="${esc(record.title)}">
<meta name="citation_author" content="Pwnorama">
<meta name="citation_publication_date" content="${day(record.updated || record.lastSeen).replace(/-/g, '/')}">
<meta name="citation_online_date" content="${day(record.archived || record.firstSeen).replace(/-/g, '/')}">
${canonical ? `<meta name="citation_public_url" content="${esc(canonical)}">\n` : ''}<meta name="DC.title" content="${esc(record.title)}">
<meta name="DC.creator" content="Pwnorama">
<meta name="DC.type" content="Dataset record">
<meta name="DC.identifier" content="pwnorama:${esc(record.id)}">
<meta name="DC.date" content="${day(record.updated || record.lastSeen)}">
<meta property="og:type" content="article">
<meta property="og:title" content="${esc(record.title)}">
<meta property="og:description" content="${esc(record.summary || `${typeLabel} incident reported by ${record.sourceCount} sources.`)}">
<script type="application/ld+json">${JSON.stringify(jsonLd).replace(/</g, '\\u003c')}</script>
`;

  const merged = record.mergedInto
    ? `<p class="r-banner">This record was merged into <a href="${esc(record.mergedInto)}.html">record ${esc(record.mergedInto)}</a>, which covers the same event. It is kept so that existing references keep working.</p>`
    : '';
  const cves = record.cves.length
    ? `<section aria-labelledby="h-cves">
  <h2 id="h-cves">Vulnerabilities named in the reports</h2>
  <ul class="r-cves">${record.cves.map((id) => `<li><a href="https://www.cve.org/CVERecord?id=${esc(id)}" rel="noopener">${esc(id)}</a></li>`).join('')}</ul>
</section>`
    : '';

  const body = `<p class="kicker">Incident record · ${esc(typeLabel)}</p>
<h1>${esc(record.title)}</h1>
${merged}${record.summary ? `<p class="r-summary">${esc(record.summary)}</p>` : ''}
<dl class="r-facts">
  <div><dt>Record</dt><dd><code>${esc(record.id)}</code>, revision ${record.revision || 1}</dd></div>
  <div><dt>First report</dt><dd><time datetime="${esc(record.firstSeen)}">${stamp(record.firstSeen)}</time></dd></div>
  <div><dt>Latest report</dt><dd><time datetime="${esc(record.lastSeen)}">${stamp(record.lastSeen)}</time></dd></div>
  <div><dt>Coverage</dt><dd>${record.reportCount} report${record.reportCount === 1 ? '' : 's'} from ${record.sourceCount} source${record.sourceCount === 1 ? '' : 's'}</dd></div>
  <div><dt>Record updated</dt><dd><time datetime="${esc(record.updated)}">${stamp(record.updated)}</time></dd></div>
  <div><dt>Classification</dt><dd>${esc([typeLabel, ...(record.types || []).map((t) => TYPE_LABEL[t] || t)].join(', '))}</dd></div>
</dl>
${breachBlock(record.breach)}
${reportList(record.items, 'reports')}
${reportList(record.official, 'official')}
${cves}
<section aria-labelledby="h-cite">
  <h2 id="h-cite">Cite this record</h2>
  <p>The address of this page is permanent. The record can still change while new reports arrive, so quote the revision and your retrieval date.</p>
  <pre class="r-cite">${esc(cite.text)}</pre>
  <details><summary>BibTeX</summary><pre class="r-cite">${esc(cite.bibtex)}</pre></details>
  <details><summary>RIS</summary><pre class="r-cite">${esc(cite.ris)}</pre></details>${canonical ? '' : ABSOLUTE_URL_SCRIPT(cite.url)}
  <p class="r-note">Pwnorama groups reports automatically and adds no reporting of its own. For any factual claim cite the source reports listed above; the archived copies show them as they were published.</p>
</section>
<p class="r-foot"><a href="../#inc-${esc(record.id)}">Open in the dashboard</a> · Page generated <time datetime="${esc(generatedAt)}">${stamp(generatedAt)}</time></p>`;

  return shell({
    title: `${record.title} · Pwnorama incident ${record.id}`,
    description: record.summary || `${typeLabel} incident reported by ${record.sourceCount} sources, first seen ${day(record.firstSeen)}.`,
    head,
    body,
    canonical,
  });
}

/** Month-by-month list of every archived incident, newest first. */
export function archiveIndexPage({ byMonth, siteUrl, generatedAt, total }) {
  const months = [...byMonth.keys()].sort().reverse();
  const sections = months
    .map((month) => {
      const records = byMonth.get(month).filter((r) => !r.mergedInto).sort((a, b) => (a.firstSeen < b.firstSeen ? 1 : -1));
      const label = new Date(`${month}-01T00:00:00Z`).toLocaleDateString('en-GB', { month: 'long', year: 'numeric', timeZone: 'UTC' });
      return `<section aria-labelledby="m-${month}">
  <h2 id="m-${month}">${label} <small>${records.length}</small></h2>
  <ol class="r-list r-index">
${records
  .map(
    (r) => `    <li><time datetime="${esc(r.firstSeen)}">${day(r.firstSeen)}</time> <span class="r-src">${esc(TYPE_LABEL[r.type] || r.type)}</span> <a href="${esc(r.id)}.html">${esc(r.title)}</a></li>`,
  )
  .join('\n')}
  </ol>
</section>`;
    })
    .join('\n');
  const body = `<p class="kicker">Archive</p>
<h1>Incident archive</h1>
<p class="r-summary">Every incident Pwnorama has recorded, ${num(total)} so far. Records stay here after they leave the dashboard's reporting window, and their addresses do not change.</p>
${months.length ? `<nav class="r-months" aria-label="Months">${months.map((m) => `<a href="#m-${m}">${m}</a>`).join(' ')}</nav>` : '<p>No records yet.</p>'}
${sections}
<p class="r-foot">The same records as data: <a href="../data/archive/index.json">archive index</a>, one JSON file per month under <code>data/archive/incidents/</code>. Page generated <time datetime="${esc(generatedAt)}">${stamp(generatedAt)}</time></p>`;
  return shell({
    title: 'Incident archive · Pwnorama',
    description: 'Permanent archive of security incidents recorded by Pwnorama, by month.',
    body,
    canonical: siteUrl ? incidentUrl(siteUrl, 'index').replace(/index\.html$/, '') : '',
  });
}

export function sitemap({ siteUrl, ids, generatedAt }) {
  const base = siteUrl.replace(/\/*$/, '/');
  const urls = [base, `${base}incident/`, ...ids.map((id) => incidentUrl(siteUrl, id))];
  return `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
${urls.map((u) => `<url><loc>${esc(u)}</loc></url>`).join('\n')}
</urlset>
<!-- generated ${generatedAt} -->
`;
}
