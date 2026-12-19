import test from 'node:test';
import assert from 'node:assert/strict';
import { parseFeed } from '../collector/lib/feed.mjs';

test('parses RSS 2.0 items and strips tracking parameters', () => {
  const xml = `<?xml version="1.0"?><rss version="2.0"><channel><title>Example</title>
    <item><title>Patch released for &amp;quot;Foo&amp;quot; server</title>
      <link>https://example.org/a?utm_source=rss&amp;id=7</link>
      <pubDate>Tue, 15 Dec 2026 10:00:00 GMT</pubDate>
      <description><![CDATA[<p>Fixes <b>CVE-2026-12345</b>.</p>]]></description>
      <category>Security</category></item>
  </channel></rss>`;
  const feed = parseFeed(xml);
  assert.equal(feed.items.length, 1);
  const [item] = feed.items;
  assert.equal(item.url, 'https://example.org/a?id=7');
  assert.equal(item.date, '2026-12-15T10:00:00.000Z');
  assert.match(item.summary, /CVE-2026-12345/);
  assert.doesNotMatch(item.summary, /</);
});

test('parses Atom entries with alternate links', () => {
  const xml = `<feed xmlns="http://www.w3.org/2005/Atom"><title>Example</title>
    <entry><title type="html">Advisory one</title>
      <link rel="self" href="https://example.org/self"/>
      <link rel="alternate" href="https://example.org/advisory-1"/>
      <updated>2026-12-10T08:30:00Z</updated><summary>Short text</summary></entry>
    <entry><title>Advisory two</title><link href="https://example.org/advisory-2"/>
      <published>2026-12-11T08:30:00Z</published></entry>
  </feed>`;
  const feed = parseFeed(xml);
  assert.deepEqual(feed.items.map((i) => i.url), ['https://example.org/advisory-1', 'https://example.org/advisory-2']);
  assert.equal(feed.items[0].date, '2026-12-10T08:30:00.000Z');
});

test('rejects HTML error pages', () => {
  assert.throws(() => parseFeed('<!DOCTYPE html><html><body>Blocked</body></html>'), /HTML page/);
  assert.throws(() => parseFeed(''), /Empty/);
});
