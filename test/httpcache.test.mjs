import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { cachedText } from '../collector/lib/httpcache.mjs';

test('a cached file is reused while fresh and revalidated afterwards', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'httpcache-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const calls = [];
  let version = 1;
  const fetcher = async (url, opts) => {
    calls.push(opts.headers);
    if (opts.headers['if-none-match'] === `"v${version}"`) return { status: 304, headers: new Headers(), body: null };
    return { status: 200, headers: new Headers({ etag: `"v${version}"` }), body: `body ${version}` };
  };
  const url = 'https://example.org/index.csv';
  const t0 = Date.parse('2026-12-01T00:00:00Z');
  const min = 60_000;

  let res = await cachedText(url, { dir, now: t0, minAgeMs: 30 * min, fetcher });
  assert.deepEqual([res.text, res.cached], ['body 1', false]);

  // Inside the minimum age nothing is requested.
  res = await cachedText(url, { dir, now: t0 + 10 * min, minAgeMs: 30 * min, fetcher });
  assert.deepEqual([res.text, res.cached, calls.length], ['body 1', true, 1]);

  // Afterwards the stored validator is sent and a 304 keeps the copy.
  res = await cachedText(url, { dir, now: t0 + 40 * min, minAgeMs: 30 * min, fetcher });
  assert.deepEqual([res.text, res.cached, calls.length], ['body 1', true, 2]);
  assert.equal(calls[1]['if-none-match'], '"v1"');
  assert.equal(res.checkedAt, new Date(t0 + 40 * min).toISOString());

  version = 2;
  res = await cachedText(url, { dir, now: t0 + 80 * min, minAgeMs: 30 * min, fetcher });
  assert.deepEqual([res.text, res.cached], ['body 2', false]);

  // `force` skips the age check but still revalidates.
  res = await cachedText(url, { dir, now: t0 + 81 * min, minAgeMs: 30 * min, force: true, fetcher });
  assert.deepEqual([res.cached, calls.length], [true, 4]);
});
