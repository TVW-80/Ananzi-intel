import test from 'node:test';
import assert from 'node:assert/strict';
import { cyberStability, stabilityBand } from './cyberStability.js';

test('a quiet body scores STABLE near 100', () => {
  const s = cyberStability({ hijacks: [], leaks: [], rate: { perMinute: 2 }, malware: [], phishing: [], attackTypes: [{}] });
  assert.ok(s.score >= 75, `expected stable, got ${s.score}`);
  assert.equal(s.band, 'STABLE');
});

test('stressors subtract bounded, explainable penalties', () => {
  const s = cyberStability({
    hijacks: [1, 2], leaks: [1], // 3 incidents → 15
    rate: { perMinute: 50 }, // 10
    malware: [1, 2, 3], // 6
    phishing: [1, 2], // 2
    attackTypes: [1, 2, 3, 4], // 8
  });
  // 100 - (15+10+6+2+8) = 59
  assert.equal(s.score, 59);
  assert.equal(s.band, 'STRAINED');
  const routing = s.factors.find((f) => f.label === 'Routing instability');
  assert.equal(routing.penalty, 15);
  assert.match(routing.detail, /3 BGP route incidents/);
  // factors are sorted largest-penalty first
  for (let i = 1; i < s.factors.length; i += 1) assert.ok(s.factors[i - 1].penalty >= s.factors[i].penalty);
});

test('penalties are capped so one stressor cannot dominate unboundedly', () => {
  const s = cyberStability({ hijacks: Array(100).fill(1), leaks: Array(100).fill(1) }); // routing capped at 25
  const routing = s.factors.find((f) => f.label === 'Routing instability');
  assert.equal(routing.penalty, 25);
});

test('an overwhelming body floors at 0 / CRITICAL, never negative', () => {
  const s = cyberStability({
    hijacks: Array(20).fill(1), leaks: Array(20).fill(1), rate: { perMinute: 1000 },
    malware: Array(50).fill(1), phishing: Array(50).fill(1), attackTypes: Array(50).fill(1),
  });
  assert.equal(s.score, 0);
  assert.equal(s.band, 'CRITICAL');
});

test('cyberStability degrades honestly on an empty body', () => {
  const s = cyberStability();
  assert.equal(s.score, 100); // nothing known → no stressors subtracted
  assert.deepEqual(s.factors, []);
});

test('stabilityBand thresholds', () => {
  assert.equal(stabilityBand(90).label, 'STABLE');
  assert.equal(stabilityBand(60).label, 'STRAINED');
  assert.equal(stabilityBand(30).label, 'CRITICAL');
});
