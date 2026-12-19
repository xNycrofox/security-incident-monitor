import test from 'node:test';
import assert from 'node:assert/strict';
import { parseVector, scoreV3, severityFromScore } from '../collector/lib/cvss.mjs';

test('scores CVSS v3.1 vectors like the specification examples', () => {
  assert.equal(scoreV3('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'), 9.8);
  assert.equal(scoreV3('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H'), 10);
  assert.equal(scoreV3('CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N'), 6.1);
  assert.equal(scoreV3('CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H'), 7.8);
  assert.equal(scoreV3('CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N'), 5.9);
});

test('returns null for incomplete or non-v3 vectors', () => {
  assert.equal(scoreV3('CVSS:3.1/AV:N/AC:L'), null);
  assert.equal(scoreV3('AV:N/AC:L/Au:N/C:P/I:P/A:P'), null);
  assert.equal(scoreV3(null), null);
});

test('parses vectors and maps scores to severity names', () => {
  assert.deepEqual(parseVector('CVSS:4.0/AV:N/AC:L'), { version: '4.0', metrics: { AV: 'N', AC: 'L' } });
  assert.equal(severityFromScore(9.8), 'critical');
  assert.equal(severityFromScore(7.0), 'high');
  assert.equal(severityFromScore(4.0), 'medium');
  assert.equal(severityFromScore(0.1), 'low');
});
