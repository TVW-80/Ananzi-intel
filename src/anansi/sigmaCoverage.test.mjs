import test from 'node:test';
import assert from 'node:assert/strict';
import { sigmaCoverage } from './sigmaCoverage.js';

// Minimal matrix index (techId -> {name, ev}); ev is the Coverage Lab tier.
const index = new Map([
  ['T1059', { id: 'T1059', name: 'Command and Scripting Interpreter', ev: 'T' }], // detected → tapped
  ['T1218', { id: 'T1218', name: 'System Binary Proxy Execution', ev: 'M' }], // missed → untapped
  ['T1003', { id: 'T1003', name: 'OS Credential Dumping', ev: 'C' }], // lab-only → untapped
  ['T1021', { id: 'T1021', name: 'Remote Services', ev: 'E' }], // explained-only → untapped
  ['T1110', { id: 'T1110', name: 'Brute Force', ev: 'T' }], // detected → tapped
]);
const rules = { T1218: 221, T1059: 337, T1003: 140, T1021: 87, T1110: 27, T9999: 50 };

test('sigmaCoverage counts potential vs tapped and computes maturity', () => {
  const r = sigmaCoverage(index, rules);
  assert.equal(r.potential, 5); // T9999 ignored (not in FANGS matrix)
  assert.equal(r.tapped, 2); // T1059 + T1110 (tier T)
  assert.equal(r.maturity, 40); // 2/5
});

test('sigmaCoverage ranks untapped techniques by rules available, cheapest wins first', () => {
  const r = sigmaCoverage(index, rules);
  assert.deepEqual(r.untapped.map((u) => u.id), ['T1218', 'T1003', 'T1021']); // 221 > 140 > 87
  assert.equal(r.untapped[0].rules, 221);
  assert.equal(r.untapped[0].tier, 'M');
  assert.ok(!r.untapped.some((u) => u.id === 'T1059')); // detected techniques are not untapped
});

test('sigmaCoverage ignores corpus tags FANGS does not track, keeping the denominator honest', () => {
  const r = sigmaCoverage(index, { T9999: 99, T8888: 10 });
  assert.equal(r.potential, 0);
  assert.equal(r.maturity, 0);
  assert.deepEqual(r.untapped, []);
});

test('sigmaCoverage degrades on empty input', () => {
  assert.equal(sigmaCoverage(new Map(), {}).potential, 0);
  assert.equal(sigmaCoverage(new Map()).maturity, 0); // default real corpus, empty matrix
  const r = sigmaCoverage(index); // default real SIGMA_RULE_COUNTS
  assert.ok(r.potential >= 5 && r.corpus && r.corpus.commit);
});

test('sigmaCoverage accepts a plain-object index too', () => {
  const r = sigmaCoverage({ T1059: { name: 'x', ev: 'T' }, T1218: { name: 'y', ev: 'M' } }, { T1059: 337, T1218: 221 });
  assert.equal(r.potential, 2);
  assert.equal(r.tapped, 1);
  assert.equal(r.untapped[0].id, 'T1218');
});
