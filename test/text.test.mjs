import test from 'node:test';
import assert from 'node:assert/strict';
import { extractCves, stripHtml, toIso, truncate, hostOf, isCveId } from '../collector/lib/text.mjs';

test('extracts and normalises CVE ids', () => {
  assert.deepEqual(extractCves('Fix for cve-2026-1234 and CVE-2026-1234', 'also CVE-2025-99999.'), ['CVE-2026-1234', 'CVE-2025-99999']);
  assert.deepEqual(extractCves('no ids here', null), []);
  assert.ok(isCveId('CVE-2026-123456'));
  assert.ok(!isCveId('CVE-26-1'));
});

test('strips markup and decodes entities', () => {
  assert.equal(stripHtml('<p>A &amp; B<br>next &#8211; line</p><script>x()</script>'), 'A & B next – line');
});

test('normalises dates and rejects garbage', () => {
  assert.equal(toIso('Tue, 15 Dec 2026 10:00:00 +0100'), '2026-12-15T09:00:00.000Z');
  assert.equal(toIso('not a date'), null);
});

test('truncates on a word boundary and reads hostnames', () => {
  const out = truncate('one two three four five', 12);
  assert.ok(out.length <= 13 && out.endsWith('…'));
  assert.equal(hostOf('https://www.example.org/x'), 'example.org');
});
