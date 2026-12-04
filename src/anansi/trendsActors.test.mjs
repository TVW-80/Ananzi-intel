import test from 'node:test';
import assert from 'node:assert/strict';
import { liveGroupOverlap, groupOverlapLabel } from './trendsActors.js';

test('liveGroupOverlap sums live volume over matched techniques and folds sub-techniques', () => {
  // fake matcher: echoes one actor that matched T1110 and T1059
  const matcher = (ids) => {
    assert.ok(ids.includes('T1110') && ids.includes('T1059')); // parents, not sub-techniques
    return [{ id: 'G9001', name: 'TestPanda', aliases: ['TP'], country: 'CN', sponsor: 'China', overlap: 2, of: 3, matched: ['T1110', 'T1059'] }];
  };
  const rows = liveGroupOverlap([
    { key: 'T1110', count: 120 },
    { key: 'T1110.001', count: 30 }, // sub-technique folds into T1110 → 150 total
    { key: 'T1059', count: 40 },
    { key: 'T1046', count: 999 }, // not matched by this actor → not counted
  ], { matcher });
  assert.equal(rows.length, 1);
  assert.equal(rows[0].id, 'G9001');
  assert.equal(rows[0].liveVolume, 150 + 40); // only matched techniques, sub folded to parent
  assert.equal(rows[0].overlap, 2);
});

test('liveGroupOverlap ranks by overlap, then by live volume on ties', () => {
  const matcher = () => [
    { id: 'G2', name: 'Quiet', aliases: [], country: 'RU', sponsor: '', overlap: 2, of: 4, matched: ['T1001'] },
    { id: 'G1', name: 'Loud', aliases: [], country: 'IR', sponsor: '', overlap: 2, of: 4, matched: ['T1190'] },
    { id: 'G3', name: 'Broadest', aliases: [], country: 'CN', sponsor: '', overlap: 3, of: 4, matched: ['T1190', 'T1001'] },
  ];
  const rows = liveGroupOverlap([
    { key: 'T1190', count: 500 },
    { key: 'T1001', count: 10 },
  ], { matcher });
  assert.equal(rows[0].id, 'G3'); // highest overlap wins outright
  assert.equal(rows[1].id, 'G1'); // tie at overlap 2 → louder live volume (T1190=500) first
  assert.equal(rows[2].id, 'G2');
});

test('liveGroupOverlap degrades safely', () => {
  assert.deepEqual(liveGroupOverlap(), []);
  assert.deepEqual(liveGroupOverlap([], { matcher: () => [] }), []);
  assert.deepEqual(liveGroupOverlap(null, { matcher: () => [{ id: 'X' }] }), []); // no live set → no call
  assert.deepEqual(liveGroupOverlap([{ key: 'T1', count: 1 }], { matcher: () => null }), []); // matcher miss
});

test('liveGroupOverlap works against the real ATT&CK groups data', () => {
  // A distinctive, broad technique mix should surface at least one real lead,
  // each with a computed liveVolume and a real overlap (>= default minOverlap 2).
  const rows = liveGroupOverlap([
    { key: 'T1190', count: 80 }, { key: 'T1059', count: 60 }, { key: 'T1021', count: 40 },
    { key: 'T1003', count: 30 }, { key: 'T1566', count: 20 }, { key: 'T1078', count: 10 },
  ]);
  assert.ok(rows.length >= 1, 'expected at least one real actor lead');
  for (const r of rows) {
    assert.ok(r.overlap >= 2, 'matcher must require a real overlap');
    assert.ok(typeof r.liveVolume === 'number' && r.liveVolume > 0, 'liveVolume computed from live counts');
    assert.ok(r.id && r.name, 'real actor carries id + name');
  }
});

test('groupOverlapLabel reads as a lead, not attribution', () => {
  const label = groupOverlapLabel({ name: 'APT28', country: 'RU', overlap: 3, of: 7 });
  assert.equal(label, 'APT28 (RU) — 3 of 7 live techniques');
});
