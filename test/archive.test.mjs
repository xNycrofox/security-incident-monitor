import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { updateArchive, idMapFromArchive } from '../collector/pipeline/archive.mjs';

const incident = (id, firstSeen, items, extra = {}) => ({
  id,
  title: `Incident ${id}`,
  summary: '',
  type: 'breach',
  types: [],
  firstSeen,
  lastSeen: items[items.length - 1].date,
  sourceCount: new Set(items.map((i) => i.src)).size,
  reportCount: items.length,
  score: Math.random(),
  cves: [],
  entities: [],
  items,
  official: [],
  ...extra,
});
const report = (id, src, date) => ({ id, src, title: `Report ${id}`, url: `https://example.org/${id}`, date, lang: 'en' });

test('archives incidents once, revises them on change and keeps them afterwards', (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'archive-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const a1 = report('a1', 'one', '2026-11-29T10:00:00.000Z');
  const a2 = report('a2', 'two', '2026-12-01T09:00:00.000Z');

  let res = updateArchive({ dir, incidents: [incident('aaaa1111', a1.date, [a1])], nowIso: '2026-11-29T12:00:00.000Z' });
  assert.equal(res.added, 1);
  assert.deepEqual(res.changed, ['2026-11']);

  // Same content, different score: nothing is rewritten.
  res = updateArchive({ dir, incidents: [incident('aaaa1111', a1.date, [a1])], nowIso: '2026-11-29T13:00:00.000Z' });
  assert.deepEqual([res.added, res.revised, res.changed.length], [0, 0, 0]);

  res = updateArchive({ dir, incidents: [incident('aaaa1111', a1.date, [a1, a2])], nowIso: '2026-12-01T10:00:00.000Z' });
  assert.equal(res.revised, 1);
  const month = JSON.parse(readFileSync(join(dir, 'incidents', '2026-11.json'), 'utf8'));
  assert.equal(month.aaaa1111.revision, 2);
  assert.equal(month.aaaa1111.archived, '2026-11-29T12:00:00.000Z');
  assert.equal(month.aaaa1111.updated, '2026-12-01T10:00:00.000Z');
  assert.equal(month.aaaa1111.score, undefined);

  // The incident leaves the live window; its record stays.
  res = updateArchive({ dir, incidents: [], nowIso: '2027-01-15T00:00:00.000Z' });
  assert.equal(res.index.total, 1);
  assert.equal(res.index.ids.aaaa1111, '2026-11');
});

test('an id whose reports moved to another incident becomes an alias', (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'archive-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const a = report('a', 'one', '2026-12-10T08:00:00.000Z');
  const b = report('b', 'two', '2026-12-10T09:00:00.000Z');
  updateArchive({
    dir,
    incidents: [incident('first000', a.date, [a]), incident('second00', b.date, [b])],
    nowIso: '2026-12-10T10:00:00.000Z',
  });
  const res = updateArchive({ dir, incidents: [incident('first000', a.date, [a, b])], nowIso: '2026-12-10T11:00:00.000Z' });
  assert.equal(res.merged, 1);
  assert.equal(res.index.aliases.second00, 'first000');
  assert.equal(res.index.total, 2);
  assert.deepEqual(idMapFromArchive(dir, '2026-12-01T00:00:00.000Z'), { a: 'first000', b: 'first000' });
});

test('a record keeps reports that have left the collector window', (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'archive-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const a = report('a', 'one', '2026-11-01T08:00:00.000Z');
  const b = report('b', 'two', '2026-11-20T09:00:00.000Z');
  const c = report('c', 'three', '2026-12-05T09:00:00.000Z');
  const read = () => JSON.parse(readFileSync(join(dir, 'incidents', '2026-11.json'), 'utf8')).aaaa1111;

  updateArchive({ dir, incidents: [incident('aaaa1111', a.date, [a, b])], nowIso: '2026-11-20T10:00:00.000Z' });

  // The first report expired: the record is left as it was.
  let res = updateArchive({ dir, incidents: [incident('aaaa1111', b.date, [b])], nowIso: '2026-12-02T10:00:00.000Z' });
  assert.equal(res.revised, 0);
  assert.equal(read().items.length, 2);

  // A late report arrives after the first one expired: it is added, nothing is dropped.
  res = updateArchive({ dir, incidents: [incident('aaaa1111', b.date, [b, c])], nowIso: '2026-12-05T10:00:00.000Z' });
  assert.equal(res.revised, 1);
  const record = read();
  assert.deepEqual(record.items.map((it) => it.id), ['a', 'b', 'c']);
  assert.equal(record.firstSeen, a.date);
  assert.equal(record.sourceCount, 3);
  assert.equal(record.reportCount, 3);
});
