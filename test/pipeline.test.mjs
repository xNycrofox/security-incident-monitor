import test from 'node:test';
import assert from 'node:assert/strict';
import { classify } from '../collector/pipeline/classify.mjs';
import { clusterArticles, isRoundup } from '../collector/pipeline/incidents.mjs';

test('classifies headlines by what happened', () => {
  assert.equal(classify('Malicious npm package steals developer credentials').type, 'supply-chain');
  assert.equal(classify('Hospital chain confirms ransomware attack, systems offline').type, 'ransomware');
  assert.equal(classify('Retailer discloses data breach affecting 2 million customers').type, 'breach');
  assert.equal(classify('Acme patches firewall zero-day exploited in the wild').type, 'exploitation');
  assert.equal(classify('Ten tips for a tidy desk').type, 'other');
});

const article = (id, src, date, title, cves = []) => ({ id, src, date, title, summary: '', cves });

test('merges reports about the same event and keeps others apart', () => {
  const articles = [
    article('a', 'one', '2026-12-10T08:00:00.000Z', 'Acme VPN zero-day exploited to breach government networks'),
    article('b', 'two', '2026-12-10T12:00:00.000Z', 'Attackers exploit Acme VPN zero-day in government network breaches'),
    article('c', 'three', '2026-12-11T09:00:00.000Z', 'Brewery halts production after ransomware attack'),
    article('d', 'one', '2026-12-11T10:00:00.000Z', 'New phishing kit targets online banking customers'),
  ];
  const clusters = clusterArticles(articles, new Map());
  const of = (id) => clusters.findIndex((c) => c.some((a) => a.id === id));
  assert.equal(of('a'), of('b'));
  assert.notEqual(of('a'), of('c'));
  assert.notEqual(of('c'), of('d'));
});

test('a shared CVE joins differently worded reports, but only within the time window', () => {
  const near = [
    article('a', 'one', '2026-12-10T08:00:00.000Z', 'Critical flaw in Acme mail gateway under attack', ['CVE-2026-1111']),
    article('b', 'two', '2026-12-11T08:00:00.000Z', 'Acme gateway customers urged to patch after attack reports', ['CVE-2026-1111']),
  ];
  assert.equal(clusterArticles(near, new Map()).length, 1);
  const far = [near[0], { ...near[1], date: '2026-12-25T08:00:00.000Z' }];
  assert.equal(clusterArticles(far, new Map()).length, 2);
});

test('reports that share a CVE merge regardless of arrival order', () => {
  const articles = [
    article('a', 'one', '2026-12-10T08:00:00.000Z', 'Mail gateway vendor Acme ships emergency fix', ['CVE-2026-2222', 'CVE-2026-2223', 'CVE-2026-2224', 'CVE-2026-2225']),
    article('b', 'two', '2026-12-10T09:00:00.000Z', 'Acme mail gateway zero-day used to wipe logs', ['CVE-2026-2222']),
    article('c', 'three', '2026-12-11T09:00:00.000Z', 'Emergency fix for Acme gateway after zero-day attacks', ['CVE-2026-2222']),
  ];
  const clusters = clusterArticles(articles, new Map());
  const of = (id) => clusters.findIndex((c) => c.some((a) => a.id === id));
  assert.equal(of('b'), of('c'));
});

test('digests and catalogue announcements are recognised', () => {
  assert.ok(isRoundup('CISA adds 22 vulnerabilities to its Known Exploited Vulnerabilities catalog'));
  assert.ok(isRoundup('Week in review: firewall zero-day, retailer breach'));
  assert.ok(isRoundup('14th December – Threat Intelligence Report'));
  assert.ok(!isRoundup('Retailer discloses data breach affecting 2 million customers'));
});
