import test from 'node:test';
import assert from 'node:assert/strict';
import { boardExposure, boardKpis, BOARD_VERDICT } from './trendsBoard.js';

test('boardExposure joins live techniques with detection tiers, gaps first', () => {
  const index = new Map([
    ['T1110', { id: 'T1110', name: 'Brute Force', ev: 'T' }],
    ['T1190', { id: 'T1190', name: 'Exploit Public-Facing Application', ev: 'M' }],
    ['T1046', { id: 'T1046', name: 'Network Service Discovery', ev: 'C' }],
  ]);
  const rows = boardExposure([
    { key: 'T1110', count: 120 }, // detected — sinks
    { key: 'T1190', count: 40 }, // missed — rises
    { key: 'T1046', count: 10 }, // lab-only
    { key: 'T1595', count: 8 }, // unknown → no-coverage
  ], index);
  assert.deepEqual(rows.map((r) => r.id), ['T1190', 'T1595', 'T1046', 'T1110']);
  assert.equal(rows[0].ev, 'M');
  assert.equal(rows[0].name, 'Exploit Public-Facing Application');
  assert.equal(rows[1].ev, '-'); // unknown technique floors to no-coverage
  assert.equal(rows[3].ev, 'T');
  assert.deepEqual(boardExposure([], index), []);
  assert.deepEqual(boardExposure(undefined, index), []);
});

test('boardKpis derives headline numbers and counts only gap techniques', () => {
  const index = new Map([
    ['T1190', { ev: 'M' }], ['T1595', { ev: '-' }], ['T1110', { ev: 'T' }], ['T1046', { ev: 'C' }],
  ]);
  const trends = {
    tracked: 4812, repeatCount: 211, windowDays: 30,
    byTechnique: [{ key: 'T1190', count: 40 }, { key: 'T1595', count: 33 }, { key: 'T1110', count: 120 }, { key: 'T1046', count: 10 }],
    perDay: [{ date: '2026-11-29', uniqueIps: 200, newIps: 30 }, { date: '2026-11-30', uniqueIps: 210, newIps: 25 }],
  };
  const exp = boardExposure(trends.byTechnique, index);
  const k = boardKpis(trends, exp);
  assert.equal(k.tracked, 4812);
  assert.equal(k.repeat, 211);
  assert.equal(k.newInfra, 55); // 30 + 25
  assert.equal(k.techniques, 4);
  assert.equal(k.gaps, 2); // only M and - count as gaps (rank <= 1), not C/T
  assert.equal(k.windowDays, 30);
});

test('boardKpis is safe on an empty/absent trends object', () => {
  const k = boardKpis({}, []);
  assert.deepEqual([k.tracked, k.repeat, k.newInfra, k.gaps, k.techniques], [0, 0, 0, 0, 0]);
  assert.equal(k.windowDays, 30); // sensible default
  assert.equal(BOARD_VERDICT.M.rank, 0);
  assert.ok(BOARD_VERDICT.T.rank > BOARD_VERDICT.M.rank);
});
