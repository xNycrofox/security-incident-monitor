import test from 'node:test';
import assert from 'node:assert/strict';
import { XMLParser, XMLValidator } from 'fast-xml-parser';
import { buildSyndication } from '../collector/pipeline/syndication.mjs';

const now = Date.parse('2026-12-19T12:00:00Z');

const incidents = [
  {
    id: 'a1',
    type: 'breach',
    types: ['fraud'],
    title: 'Acme confirms breach of <customer> & "partner" data',
    summary: 'Attackers copied a customer database.',
    firstSeen: '2026-12-17T08:00:00.000Z',
    lastSeen: '2026-12-18T09:30:00.000Z',
    cves: ['CVE-2026-1111', 'CVE-2026-1112'],
    reportCount: 3,
    sourceCount: 2,
    items: [
      { url: 'https://news.example/a?x=1&y=2', title: 'Acme breach', src: 'one' },
      { url: 'https://blog.example/b', title: 'More on Acme', src: 'two' },
      { url: 'https://news.example/c', title: 'Acme follow-up', src: 'one' },
    ],
  },
  {
    id: 'b2',
    type: 'ransomware',
    types: [],
    title: 'Brewery halts production after ransomware attack',
    summary: '',
    firstSeen: '2026-12-18T10:00:00.000Z',
    lastSeen: '2026-12-18T10:00:00.000Z',
    cves: [],
    reportCount: 1,
    sourceCount: 1,
    items: [{ url: 'https://news.example/d', title: 'Brewery down', src: 'one' }],
  },
  {
    // Not an incident type; must stay out of every feed.
    id: 'c3',
    type: 'policy',
    types: [],
    title: 'New reporting rules take effect',
    summary: '',
    firstSeen: '2026-12-18T11:00:00.000Z',
    lastSeen: '2026-12-18T11:00:00.000Z',
    cves: [],
    reportCount: 1,
    sourceCount: 1,
    items: [{ url: 'https://news.example/e', title: 'Rules', src: 'two' }],
  },
];

const vulns = [
  {
    id: 'CVE-2026-1111',
    title: 'Acme Gateway command injection',
    desc: 'A command injection in the management interface.',
    vendor: 'Acme',
    product: 'Gateway',
    cvss: { score: 9.8, sev: 'critical' },
    epss: { score: 0.4321 },
    kev: { added: '2026-12-01', due: '2026-12-22', ransomware: true, action: 'Apply mitigations per vendor instructions.' },
    exploits: 2,
    exploited: true,
    heat: 88,
  },
  {
    id: 'CVE-2026-2222',
    title: 'Foo Server auth bypass',
    desc: 'Authentication can be bypassed.',
    vendor: '',
    product: 'Foo Server',
    cvss: { score: 7.5, sev: 'high' },
    epss: null,
    kev: { added: '2026-12-10' },
    exploits: 0,
    exploited: true,
    heat: 40,
  },
  {
    id: 'CVE-2026-3333',
    title: 'Bar library overflow',
    desc: 'Heap overflow in the parser.',
    cvss: null,
    epss: { score: 0.021 },
    kev: null,
    exploits: 1,
    exploited: false,
    heat: 65,
  },
];

const feedName = (id) => ({ one: 'Example News', two: 'Example Blog' })[id] || id;

function recordingState(initial = {}) {
  const calls = { load: [], save: [] };
  return {
    calls,
    load(name, fallback) {
      calls.load.push(name);
      return name in initial ? structuredClone(initial[name]) : fallback;
    },
    save(name, value) {
      calls.save.push([name, structuredClone(value)]);
    },
  };
}

const build = (extra = {}) =>
  buildSyndication({ incidents, vulns, feedName, state: recordingState(), now, siteUrl: 'https://pwnorama.example', ...extra });

const parser = new XMLParser({ ignoreAttributes: false, attributeNamePrefix: '@_', isArray: (name) => name === 'entry' || name === 'link' || name === 'category' });
const parseAtom = (xml) => {
  assert.equal(XMLValidator.validate(xml), true);
  return parser.parse(xml).feed;
};

const ENGLISH_FILES = [
  'incidents.xml',
  'incidents-supply-chain.xml',
  'incidents-ransomware.xml',
  'incidents-breach.xml',
  'incidents-exploitation.xml',
  'exploited.xml',
  'hot.xml',
  'all.json',
];

test('every feed is written in English and in German', () => {
  const files = build();
  assert.deepEqual(Object.keys(files).filter((name) => !name.includes('/')).sort(), ENGLISH_FILES.slice().sort());
  for (const name of ENGLISH_FILES) assert.ok(typeof files[`de/${name}`] === 'string' && files[`de/${name}`].length > 0, `de/${name} is missing`);
  assert.equal(Object.keys(files).length, ENGLISH_FILES.length * 2);
});

test('English edition keeps its wording, ids and file names', () => {
  const files = build();
  const inc = files['incidents.xml'];
  assert.match(inc, /<id>urn:pwnorama:feed:incidents\.xml<\/id>/);
  assert.match(inc, /<title>Pwnorama – Security incidents<\/title>/);
  assert.match(inc, /Breaches, ransomware, supply-chain compromises, exploitation campaigns and other incidents, clustered from security reporting\./);
  assert.match(inc, /<id>urn:pwnorama:incident:a1<\/id>/);
  assert.match(inc, /<title>\[Breach\] Acme confirms breach of &lt;customer&gt; &amp; &quot;partner&quot; data<\/title>/);
  assert.match(inc, /Related CVEs: CVE-2026-1111, CVE-2026-1112/);
  assert.match(inc, /3 reports from 2 sources:/);
  assert.match(inc, /1 report from 1 source:/);
  assert.match(inc, /<category term="breach"\/>/);
  assert.doesNotMatch(inc, /New reporting rules/);
  assert.match(inc, /<link rel="self" type="application\/atom\+xml" href="https:\/\/pwnorama\.example\/feeds\/incidents\.xml"\/>/);

  assert.match(files['incidents-ransomware.xml'], /<title>Pwnorama – Ransomware incidents<\/title>/);
  assert.match(files['incidents-breach.xml'], /Incidents classified as &quot;Breach&quot;\./);

  const kev = files['exploited.xml'];
  assert.match(kev, /<title>Pwnorama – Newly exploited vulnerabilities<\/title>/);
  assert.match(kev, /<id>urn:pwnorama:vuln:CVE-2026-1111:2026-12-01<\/id>/);
  assert.ok(
    kev.includes(
      'CVSS 9.8 (critical) · EPSS 43.2% · in CISA KEV since 2026-12-01, remediation due 2026-12-22 · used in ransomware campaigns · public exploit code available · heat 88/100',
    ),
  );
  assert.match(kev, /Affected: Acme Gateway/);
  assert.match(kev, /Required action: Apply mitigations per vendor instructions\./);
  assert.match(kev, /CVSS 7\.5 \(high\) · in CISA KEV since 2026-12-10 · heat 40\/100/);

  const hot = files['hot.xml'];
  assert.match(hot, /<title>Pwnorama – Hot vulnerabilities<\/title>/);
  assert.match(hot, /Vulnerabilities whose heat score reached 60 or more: exploited, exploitable and in the news\./);
  assert.match(hot, /EPSS 2\.1% · public exploit code available · heat 65\/100/);

  const all = JSON.parse(files['all.json']);
  assert.equal(all.title, 'Pwnorama – Incidents and exploited vulnerabilities');
  assert.equal(all.description, 'Combined feed of security incidents and newly exploited vulnerabilities.');
  assert.equal(all.language, 'en');
  assert.equal(all.feed_url, 'https://pwnorama.example/feeds/all.json');
  assert.deepEqual(all.items.map((item) => item.id), [
    'urn:pwnorama:incident:b2',
    'urn:pwnorama:incident:a1',
    'urn:pwnorama:vuln:CVE-2026-2222:2026-12-10',
    'urn:pwnorama:vuln:CVE-2026-1111:2026-12-01',
  ]);
  assert.deepEqual(all.items[1].tags, ['breach', 'fraud']);
});

test('German edition translates labels and templates but not the data', () => {
  const files = build();
  const inc = files['de/incidents.xml'];
  assert.match(inc, /<title>Pwnorama – Sicherheitsvorfälle<\/title>/);
  assert.match(inc, /<title>\[Datenleck\] Acme confirms breach of &lt;customer&gt; &amp; &quot;partner&quot; data<\/title>/);
  assert.match(inc, /<title>\[Ransomware\] Brewery halts production after ransomware attack<\/title>/);
  assert.match(inc, /Zugehörige CVEs: CVE-2026-1111, CVE-2026-1112/);
  assert.match(inc, /3 Berichte aus 2 Quellen:/);
  assert.match(inc, /1 Bericht aus 1 Quelle:/);
  assert.match(inc, /Attackers copied a customer database\./);
  assert.match(inc, /\(Example News\)/);
  assert.match(inc, /<category term="breach" label="Datenleck"\/>/);

  assert.match(files['de/incidents-breach.xml'], /<title>Pwnorama – Vorfälle: Datenleck<\/title>/);
  assert.match(files['de/incidents-exploitation.xml'], /Vorfälle der Kategorie „Aktive Ausnutzung“\./);
  assert.match(files['de/incidents-supply-chain.xml'], /<title>Pwnorama – Vorfälle: Supply Chain<\/title>/);

  const kev = files['de/exploited.xml'];
  assert.match(kev, /<title>Pwnorama – Neu ausgenutzte Schwachstellen<\/title>/);
  assert.ok(
    kev.includes(
      'CVSS 9.8 (kritisch) · EPSS 43,2\u00a0% · im CISA-KEV-Katalog seit 01.12.2026, Behebung fällig bis 22.12.2026 · in Ransomware-Kampagnen eingesetzt · Exploit-Code öffentlich verfügbar · Heat-Score 88/100',
    ),
  );
  assert.match(kev, /Betroffen: Acme Gateway/);
  assert.match(kev, /Erforderliche Maßnahme: Apply mitigations per vendor instructions\./);
  assert.match(kev, /CVSS 7\.5 \(hoch\) · im CISA-KEV-Katalog seit 10\.12\.2026 · Heat-Score 40\/100/);
  assert.match(kev, /<title>CVE-2026-1111: Acme Gateway command injection<\/title>/);
  assert.match(kev, /<category term="exploited" label="aktiv ausgenutzt"\/>/);
  // Machine-readable dates are not localised.
  assert.match(kev, /<updated>2026-12-01T00:00:00Z<\/updated>/);

  assert.match(files['de/hot.xml'], /<title>Pwnorama – Brisante Schwachstellen<\/title>/);
  assert.match(files['de/hot.xml'], /Schwachstellen mit einem Heat-Score von 60 oder mehr/);

  const all = JSON.parse(files['de/all.json']);
  assert.equal(all.title, 'Pwnorama – Vorfälle und ausgenutzte Schwachstellen');
  assert.equal(all.language, 'de');
  assert.equal(all.feed_url, 'https://pwnorama.example/feeds/de/all.json');
  assert.deepEqual(all.items[1].tags, ['Datenleck', 'Betrug']);

  const leftovers = [
    /\d+ reports? from/,
    /from \d+ sources?/,
    /Related CVEs/,
    /in CISA KEV since/,
    /remediation due/,
    /used in ransomware campaigns/,
    /public exploit code available/,
    /heat \d+\/100/,
    /Affected:/,
    /Required action:/,
    /Security incidents/,
    /Incidents classified/,
    /Newly exploited/,
    /Hot vulnerabilities/,
    // The catalogue's proper name stays English, the sentences around it do not.
    /Vulnerabilities (added|whose)/,
    /Combined feed/,
    /\[Breach\]/,
    /\((critical|high|medium|low)\)/,
  ];
  for (const name of ENGLISH_FILES) {
    for (const pattern of leftovers) assert.doesNotMatch(files[`de/${name}`], pattern, `de/${name} still contains ${pattern}`);
  }
});

test('German Atom feeds are well-formed, tagged as German and distinct from the English ones', () => {
  const files = build();
  for (const name of ENGLISH_FILES.filter((file) => file.endsWith('.xml'))) {
    const en = parseAtom(files[name]);
    const de = parseAtom(files[`de/${name}`]);
    assert.equal(en['@_xml:lang'], 'en');
    assert.equal(de['@_xml:lang'], 'de');
    assert.equal(en.id, `urn:pwnorama:feed:${name}`);
    assert.notEqual(de.id, en.id);

    const link = (feed, rel, hreflang) => feed.link.find((l) => l['@_rel'] === rel && l['@_hreflang'] === hreflang)?.['@_href'];
    assert.equal(link(en, 'self'), `https://pwnorama.example/feeds/${name}`);
    assert.equal(link(de, 'self'), `https://pwnorama.example/feeds/de/${name}`);
    assert.equal(link(en, 'alternate', 'de'), link(de, 'self'));
    assert.equal(link(de, 'alternate', 'en'), link(en, 'self'));

    const enEntries = en.entry || [];
    const deEntries = de.entry || [];
    assert.equal(deEntries.length, enEntries.length);
    const enIds = new Set(enEntries.map((e) => e.id));
    for (const [n, entry] of deEntries.entries()) {
      assert.ok(!enIds.has(entry.id), `${entry.id} is used by both editions`);
      assert.equal(entry.id, `${enEntries[n].id}:de`);
      assert.equal(entry.updated, enEntries[n].updated);
      assert.equal(entry.published, enEntries[n].published);
    }
  }
  assert.equal(parseAtom(files['de/incidents.xml']).entry.length, 2);
  assert.equal(parseAtom(files['de/exploited.xml']).entry.length, 2);

  const enItems = JSON.parse(files['all.json']).items;
  const deItems = JSON.parse(files['de/all.json']).items;
  assert.deepEqual(deItems.map((item) => item.id), enItems.map((item) => `${item.id}:de`));
});

test('feeds without a site URL carry no self or cross-edition links', () => {
  const files = build({ siteUrl: '' });
  for (const name of ['incidents.xml', 'de/incidents.xml']) {
    assert.doesNotMatch(files[name], /rel="self"/);
    assert.doesNotMatch(files[name], /hreflang/);
    parseAtom(files[name]);
  }
  assert.equal('feed_url' in JSON.parse(files['de/all.json']), false);
});

test('hot-feed state is read and written once and shared by both editions', () => {
  const state = recordingState({
    'hot-first-seen': {
      'CVE-2026-1111': '2026-12-05T06:00:00.000Z',
      'CVE-2026-0001': '2026-06-01T00:00:00.000Z',
    },
  });
  const files = build({ state });
  assert.deepEqual(state.calls.load, ['hot-first-seen']);
  assert.equal(state.calls.save.length, 1);
  const [key, saved] = state.calls.save[0];
  assert.equal(key, 'hot-first-seen');
  // Newly hot entries are stamped with the run time, expired ones are dropped.
  assert.deepEqual(saved, {
    'CVE-2026-1111': '2026-12-05T06:00:00.000Z',
    'CVE-2026-3333': '2026-12-19T12:00:00.000Z',
  });

  const summary = (xml) => parseAtom(xml).entry.map((e) => [e.id.replace(/:de$/, ''), e.updated, e.published]);
  const expected = [
    ['urn:pwnorama:vuln:CVE-2026-3333:2026-12-19', '2026-12-19T12:00:00.000Z', '2026-12-19T12:00:00.000Z'],
    ['urn:pwnorama:vuln:CVE-2026-1111:2026-12-05', '2026-12-05T06:00:00.000Z', '2026-12-05T06:00:00.000Z'],
  ];
  assert.deepEqual(summary(files['hot.xml']), expected);
  assert.deepEqual(summary(files['de/hot.xml']), expected);
});
