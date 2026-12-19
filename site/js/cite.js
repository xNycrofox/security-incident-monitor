// Citation strings and reference-manager exports. Pure functions without DOM
// access: the collector uses the same code for the static record pages.

const MONTHS = ['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December'];

const day = (iso) => String(iso || '').slice(0, 10);
const longDate = (iso) => {
  const [y, m, d] = day(iso).split('-').map(Number);
  return y && m && d ? `${d} ${MONTHS[m - 1]} ${y}` : '';
};
const apaDate = (iso) => {
  const [y, m, d] = day(iso).split('-').map(Number);
  return y && m && d ? `${y}, ${MONTHS[m - 1]} ${d}` : 'n.d.';
};

const base = (siteUrl) => (siteUrl ? siteUrl.replace(/\/*$/, '/') : '');
export const incidentUrl = (siteUrl, id) => `${base(siteUrl)}incident/${id}.html`;
export const vulnUrl = (siteUrl, id) => `${base(siteUrl)}#${id.toLowerCase()}`;

const TEX = { '\\': '\\textbackslash{}', '{': '\\{', '}': '\\}', '%': '\\%', '&': '\\&', '#': '\\#', _: '\\_', $: '\\$', '~': '\\textasciitilde{}', '^': '\\textasciicircum{}' };
const tex = (s) => String(s ?? '').replace(/[\\{}%&#_$~^]/g, (c) => TEX[c]);
const bibEntry = (type, key, fields) =>
  `@${type}{${key},\n${Object.entries(fields)
    .filter(([, v]) => v !== '' && v !== null && v !== undefined)
    .map(([k, v]) => `  ${k} = {${v}}`)
    .join(',\n')}\n}`;
const risEntry = (pairs) => `${pairs.filter(([, v]) => v).map(([k, v]) => `${k}  - ${String(v).replace(/\s+/g, ' ')}`).join('\n')}\nER  - \n`;
const risDate = (iso) => day(iso).replace(/-/g, '/');

/**
 * Reference to one incident record.
 * @param {{record: object, siteUrl: string, retrieved: string}} args  `retrieved` is an ISO date
 */
export function citeIncident({ record, siteUrl, retrieved }) {
  const url = incidentUrl(siteUrl, record.id);
  const stamp = record.updated || record.lastSeen;
  const revision = record.revision ? `, revision ${record.revision}` : '';
  const text = `Pwnorama. (${apaDate(stamp)}). ${record.title} [Incident record ${record.id}${revision}]. Retrieved ${longDate(retrieved)}, from ${url}`;
  const note = `Aggregated from ${record.reportCount} report${record.reportCount === 1 ? '' : 's'} by ${record.sourceCount} source${record.sourceCount === 1 ? '' : 's'}; first reported ${day(record.firstSeen)}, record last updated ${day(stamp)}`;
  const bibtex = bibEntry('misc', `pwnorama_${record.id}`, {
    author: '{Pwnorama}',
    title: `{${tex(record.title)}}`,
    year: day(stamp).slice(0, 4),
    month: Number(day(stamp).slice(5, 7)) || '',
    howpublished: `Pwnorama incident record ${record.id}${revision}`,
    url,
    urldate: day(retrieved),
    note: tex(note),
  });
  const ris = risEntry([
    ['TY', 'ELEC'], ['AU', 'Pwnorama'], ['TI', record.title], ['PY', day(stamp).slice(0, 4)], ['DA', risDate(stamp)],
    ['UR', url], ['Y2', risDate(retrieved)], ['N1', `Incident record ${record.id}${revision}. ${note}.`],
  ]);
  return { url, text, bibtex, ris };
}

const reportKey = (it) => `${String(it.src || 'source').replace(/[^a-z0-9]/gi, '')}_${day(it.date).slice(0, 4)}_${it.id || ''}`;

/** The original reports behind an incident, for a reference manager. */
export function reportsBibtex(record, { retrieved, sourceName = (it) => it.source || it.src }) {
  return [...record.items, ...(record.official || [])]
    .map((it) =>
      bibEntry('online', reportKey(it), {
        title: `{${tex(it.title)}}`,
        organization: tex(sourceName(it)),
        year: day(it.date).slice(0, 4),
        date: day(it.date),
        url: it.url,
        urldate: day(retrieved),
        langid: it.lang && it.lang !== 'en' ? it.lang : '',
      }),
    )
    .join('\n\n');
}

export function reportsRis(record, { retrieved, sourceName = (it) => it.source || it.src }) {
  return [...record.items, ...(record.official || [])]
    .map((it) =>
      risEntry([
        ['TY', 'ELEC'], ['TI', it.title], ['T2', sourceName(it)], ['PY', day(it.date).slice(0, 4)], ['DA', risDate(it.date)],
        ['UR', it.url], ['Y2', risDate(retrieved)], ['LA', it.lang || 'en'],
      ]),
    )
    .join('\n');
}

/**
 * Reference to a vulnerability page. The CVE record itself is the primary
 * source; this cites the aggregated view as it stood at one snapshot.
 */
export function citeVuln({ id, title, siteUrl, snapshot, retrieved }) {
  const url = vulnUrl(siteUrl, id);
  const text = `Pwnorama. (${apaDate(snapshot)}). ${id}: ${title} [Vulnerability record, snapshot ${String(snapshot).slice(0, 16)}Z]. Retrieved ${longDate(retrieved)}, from ${url}`;
  const bibtex = bibEntry('misc', `pwnorama_${id.toLowerCase().replace(/-/g, '_')}`, {
    author: '{Pwnorama}',
    title: `{${tex(`${id}: ${title}`)}}`,
    year: day(snapshot).slice(0, 4),
    howpublished: `Pwnorama vulnerability record, snapshot ${String(snapshot).slice(0, 16)}Z`,
    url,
    urldate: day(retrieved),
    note: tex(`Primary record: https://www.cve.org/CVERecord?id=${id}`),
  });
  const ris = risEntry([
    ['TY', 'ELEC'], ['AU', 'Pwnorama'], ['TI', `${id}: ${title}`], ['PY', day(snapshot).slice(0, 4)], ['DA', risDate(snapshot)],
    ['UR', url], ['Y2', risDate(retrieved)], ['N1', `Snapshot ${snapshot}. Primary record: https://www.cve.org/CVERecord?id=${id}`],
  ]);
  return { url, text, bibtex, ris, primary: `https://www.cve.org/CVERecord?id=${id}` };
}

/** Reference to the whole dataset as it stood at one snapshot. */
export function citeDataset({ siteUrl, version, doi, snapshot, retrieved }) {
  const url = doi ? `https://doi.org/${doi}` : base(siteUrl);
  const year = day(snapshot).slice(0, 4);
  const title = 'Pwnorama: open security incident and vulnerability monitor';
  const text = `Pwnorama contributors. (${year}). ${title} (Version ${version}) [Data set]. ${doi ? url : `Retrieved ${longDate(retrieved)}, from ${url}`}`;
  const bibtex = bibEntry('misc', `pwnorama_${year}`, {
    author: '{Pwnorama contributors}',
    title: `{${tex(title)}}`,
    year,
    version,
    howpublished: 'Data set',
    doi: doi || '',
    url,
    urldate: day(retrieved),
    note: tex(`Snapshot of ${String(snapshot).slice(0, 16)}Z`),
  });
  const ris = risEntry([
    ['TY', 'DATA'], ['AU', 'Pwnorama contributors'], ['TI', title], ['PY', year], ['ET', version],
    ['DO', doi], ['UR', url], ['Y2', risDate(retrieved)], ['N1', `Snapshot of ${snapshot}`],
  ]);
  return { url, text, bibtex, ris };
}

/** Rows to RFC 4180 CSV. Cells starting with a formula character are neutralised for spreadsheet apps. */
export function toCsv(columns, rows) {
  const cell = (v) => {
    let s = v === null || v === undefined ? '' : String(v);
    if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
    return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  };
  return `${[columns.map((c) => cell(c)).join(','), ...rows.map((r) => r.map(cell).join(','))].join('\r\n')}\r\n`;
}
