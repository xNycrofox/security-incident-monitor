import test from 'node:test';
import assert from 'node:assert/strict';
import { affectedCount, breachFacts } from '../collector/pipeline/breachfacts.mjs';

test('reads head counts in the common spellings', () => {
  assert.deepEqual(affectedCount('Konami breach impacts up to 2.24 million accounts dating back to 2003'), { count: 2_240_000, unit: 'accounts' });
  assert.deepEqual(affectedCount('Deloitte data breach exposed info of nearly 390,000 employees'), { count: 390_000, unit: 'employees' });
  assert.deepEqual(affectedCount('Tax agency never told 8.5M people their data was stolen'), { count: 8_500_000, unit: 'people' });
  assert.deepEqual(affectedCount('Datenleck: 1,2 Millionen Kunden betroffen'), { count: 1_200_000, unit: 'customers' });
  assert.deepEqual(affectedCount('Hacker erbeuten 450.000 Datensätze'), { count: 450_000, unit: 'records' });
});

test('ignores money, dates and small numbers', () => {
  assert.equal(affectedCount('AT&T pays $59M to settle lawsuits'), null);
  assert.equal(affectedCount('Breach disclosed after 14 days, 20 brands hit'), null);
  assert.equal(affectedCount('Patch released in 2026 for 3 products'), null);
  assert.equal(affectedCount('Breach volumes decreased in 2026 but customers are still paying the price'), null);
});

test('collects exposed data types and the likely cause', () => {
  const facts = breachFacts([
    { title: 'Retailer confirms breach of 1.3 million customers', summary: 'Names, email addresses and hashed passwords were taken after a phishing attack on the help desk.' },
  ]);
  assert.equal(facts.affected.count, 1_300_000);
  assert.deepEqual(facts.data, ['Email addresses', 'Passwords', 'Names']);
  assert.equal(facts.vector, 'Phishing or social engineering');
});

test('does not read ransom sums as head counts', () => {
  assert.equal(affectedCount('Gang that took $400 Million from US victims hit by takedown'), null);
});

test('a decimal before a scale word is not read as grouped thousands', () => {
  assert.equal(affectedCount('Breach exposes 1.234 million customers').count, 1234000);
  assert.equal(affectedCount('Breach exposes 2,5 Millionen Kunden').count, 2500000);
  assert.equal(affectedCount('Breach exposes 1,234,567 customers').count, 1234567);
  assert.equal(affectedCount('Datenleck betrifft 12.500 Kunden').count, 12500);
});
