import test from 'node:test';
import assert from 'node:assert/strict';
import { incidentPage, archiveIndexPage, waybackUrl } from '../collector/pipeline/pages.mjs';
import { citeIncident, citeVuln, reportsBibtex, reportsRis, toCsv } from '../site/js/cite.js';

const record = {
  id: 'abcd1234',
  title: 'Example Corp breach exposes 1.2 million <customers> & "partners"',
  summary: 'Attackers took a customer database.',
  type: 'breach',
  types: ['ransomware'],
  firstSeen: '2026-12-01T08:00:00.000Z',
  lastSeen: '2026-12-03T09:30:00.000Z',
  sourceCount: 2,
  reportCount: 2,
  cves: ['CVE-2026-1234'],
  entities: ['Example Corp'],
  breach: { victim: 'Example Corp', affected: { count: 1200000, unit: 'customers' }, data: ['Names', 'Email addresses'], vector: null },
  items: [
    { id: 'r1', src: 'one', source: 'Outlet One', title: 'Example Corp hacked', url: 'https://one.example/a?x=1&y=2', date: '2026-12-01T08:00:00.000Z', lang: 'en' },
    { id: 'r2', src: 'two', source: 'Zweite Quelle', title: 'Datenleck bei Example Corp: 100% betroffen', url: 'https://two.example/b', date: '2026-12-03T09:30:00.000Z', lang: 'de' },
  ],
  official: [],
  archived: '2026-12-01T08:15:00.000Z',
  updated: '2026-12-03T09:45:00.000Z',
  revision: 3,
};

test('incident page carries the record, escaped, with citation metadata', () => {
  const html = incidentPage({ record, siteUrl: 'https://example.org/pwnorama', generatedAt: '2026-12-10T00:00:00.000Z' });
  assert.match(html, /<link rel="canonical" href="https:\/\/example\.org\/pwnorama\/incident\/abcd1234\.html">/);
  assert.match(html, /<h1>Example Corp breach exposes 1\.2 million &lt;customers&gt; &amp; &quot;partners&quot;<\/h1>/);
  assert.ok(!html.includes('<customers>'));
  assert.match(html, /name="citation_title"/);
  assert.match(html, /revision 3/);
  assert.match(html, /1,200,000 customers/);
  assert.match(html, /https:\/\/web\.archive\.org\/web\/20261201\/https:\/\/one\.example\/a\?x=1&amp;y=2/);
  const ld = JSON.parse(/<script type="application\/ld\+json">(.*?)<\/script>/s.exec(html)[1]);
  assert.equal(ld.identifier, 'pwnorama:abcd1234');
  assert.equal(ld.isBasedOn.length, 2);
  // No script is needed when the address is known.
  assert.ok(!html.includes('location.href'));
});

test('a merged record points to its successor', () => {
  const html = incidentPage({ record: { ...record, mergedInto: 'zzzz9999' }, siteUrl: '', generatedAt: '2026-12-10T00:00:00.000Z' });
  assert.match(html, /href="zzzz9999\.html"/);
});

test('archive index lists months newest first and leaves merged records out', () => {
  const byMonth = new Map([
    ['2026-11', [{ ...record, id: 'older000', firstSeen: '2026-11-05T00:00:00.000Z' }]],
    ['2026-12', [record, { ...record, id: 'gone0000', mergedInto: 'abcd1234' }]],
  ]);
  const html = archiveIndexPage({ byMonth, siteUrl: '', generatedAt: '2026-12-10T00:00:00.000Z', total: 3 });
  assert.ok(html.indexOf('id="m-2026-12"') < html.indexOf('id="m-2026-11"'));
  assert.ok(html.includes('abcd1234.html') && html.includes('older000.html'));
  assert.ok(!html.includes('gone0000.html'));
});

test('references name id, revision and both dates', () => {
  const cite = citeIncident({ record, siteUrl: 'https://example.org/', retrieved: '2026-12-10T12:00:00.000Z' });
  assert.equal(cite.url, 'https://example.org/incident/abcd1234.html');
  assert.match(cite.text, /^Pwnorama\. \(2026, December 3\)\. .* \[Incident record abcd1234, revision 3\]\. Retrieved 10 December 2026, from https:/);
  assert.match(cite.bibtex, /^@misc\{pwnorama_abcd1234,/);
  assert.match(cite.bibtex, /urldate = \{2026-12-10\}/);
  // Characters that are special to TeX are escaped in titles.
  assert.match(cite.bibtex, /\\&/);
  assert.match(cite.ris, /^TY {2}- ELEC\n/);
  assert.match(cite.ris, /ER {2}- \n$/);
});

test('source reports export to BibTeX and RIS', () => {
  const bib = reportsBibtex(record, { retrieved: '2026-12-10' });
  assert.equal(bib.match(/@online\{/g).length, 2);
  assert.match(bib, /100\\% betroffen/);
  assert.match(bib, /langid = \{de\}/);
  const ris = reportsRis(record, { retrieved: '2026-12-10' });
  assert.equal(ris.match(/^TY {2}- ELEC$/gm).length, 2);
  assert.match(ris, /T2 {2}- Zweite Quelle/);
});

test('vulnerability reference points to the CVE record as primary source', () => {
  const cite = citeVuln({ id: 'CVE-2026-1234', title: 'Example flaw', siteUrl: 'https://example.org/', snapshot: '2026-12-10T11:52:00.000Z', retrieved: '2026-12-10' });
  assert.equal(cite.url, 'https://example.org/#cve-2026-1234');
  assert.match(cite.bibtex, /cve\.org\/CVERecord\?id=CVE-2026-1234/);
});

test('csv quotes what needs quoting and defuses formulas', () => {
  const csv = toCsv(['a', 'b'], [['plain', 'with, comma'], ['say "hi"', '=SUM(A1)'], [null, 3]]);
  assert.equal(csv, 'a,b\r\nplain,"with, comma"\r\n"say ""hi""",\'=SUM(A1)\r\n,3\r\n');
});

test('wayback links address the day of publication', () => {
  assert.equal(waybackUrl('https://one.example/a', '2026-12-01T08:00:00.000Z'), 'https://web.archive.org/web/20261201/https://one.example/a');
});
