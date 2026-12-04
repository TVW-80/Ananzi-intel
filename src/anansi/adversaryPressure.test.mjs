import test from 'node:test';
import assert from 'node:assert/strict';
import { adversaryPressure, pressureBand, COVERAGE_BY_TIER } from './adversaryPressure.js';

test('pressureBand maps scores to hottest-first bands', () => {
  assert.equal(pressureBand(90).label, 'CRITICAL');
  assert.equal(pressureBand(60).label, 'CRITICAL');
  assert.equal(pressureBand(40).label, 'HIGH');
  assert.equal(pressureBand(20).label, 'ELEVATED');
  assert.equal(pressureBand(5).label, 'LOW');
  assert.ok(pressureBand(90).rank < pressureBand(5).rank); // lower rank = hotter
  assert.equal(COVERAGE_BY_TIER.T, 1); // detected = fully covered
  assert.equal(COVERAGE_BY_TIER.M, 0); // missed = blind
});

test('adversaryPressure fuses live volume with detection exposure', () => {
  const index = new Map([
    ['T1190', { ev: 'M', name: 'Exploit Public-Facing Application' }], // high volume + missed → CRITICAL
    ['T1110', { ev: 'T', name: 'Brute Force' }], // highest volume but DETECTED → ~0 pressure
    ['T1046', { ev: 'C', name: 'Network Service Discovery' }], // mid volume, lab-only (half covered)
    ['T1595', { ev: 'M', name: 'Active Scanning' }], // low volume + missed → modest
  ]);
  const rows = adversaryPressure([
    { key: 'T1110', count: 200 }, // loudest, but you catch it
    { key: 'T1190', count: 180 }, // loud and you'd miss it
    { key: 'T1046', count: 90 },
    { key: 'T1595', count: 20 },
  ], index);

  const by = Object.fromEntries(rows.map((r) => [r.id, r]));
  // detected technique carries ~no pressure no matter how loud
  assert.equal(by.T1110.score, 0);
  assert.equal(by.T1110.band, 'LOW');
  // loud + missed is the top of the board
  assert.equal(rows[0].id, 'T1190');
  assert.equal(by.T1190.band, 'CRITICAL');
  // lab-only (half covered) sits below a fully-missed technique of similar volume
  assert.ok(by.T1046.score < by.T1190.score);
  // exposure is 1 - coverage, attackers carried through
  assert.equal(by.T1190.exposure, 1);
  assert.equal(by.T1190.attackers, 180);
  // sorted hottest first
  for (let i = 1; i < rows.length; i += 1) assert.ok(rows[i - 1].score >= rows[i].score);
});

test('adversaryPressure degrades safely and floors unknown techniques to no coverage', () => {
  assert.deepEqual(adversaryPressure(), []);
  assert.deepEqual(adversaryPressure([], new Map()), []);
  const rows = adversaryPressure([{ key: 'T9999', count: 50 }], new Map());
  assert.equal(rows[0].tier, '-'); // not in the matrix → treated as no coverage
  assert.equal(rows[0].exposure, 1);
  assert.equal(rows[0].band, 'CRITICAL'); // sole technique → full relative volume × full exposure
});
