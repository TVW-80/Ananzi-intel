import test from 'node:test';
import assert from 'node:assert/strict';
import { parseD3fend, enrichTechniquesWithD3fend, D3FEND_TACTIC_RANK } from './d3fend.js';

// Shape taken from the real D3FEND API response for T1110 (2026-12-04).
const bind = (tid, name, parent, tactic) => ({
  def_tech_id: { value: tid }, def_tech_label: { value: name },
  def_tech_parent_label: { value: parent }, def_tactic_label: { value: tactic },
});
const T1110 = {
  off_to_def: { results: { bindings: [
    bind('D3-NTSA', 'Network Traffic Signature Analysis', 'Network Traffic Analysis', 'Detect'),
    bind('D3-PR', 'Password Rotation', 'Credential Rotation', 'Harden'),
    bind('D3-CR', 'Credential Revocation', 'Credential Eviction', 'Evict'),
    bind('D3-CTS', 'Credential Transmission Scoping', 'Access Mediation', 'Isolate'),
    bind('D3-PR', 'Password Rotation', 'Credential Rotation', 'Harden'), // duplicate → deduped
  ] } },
};

test('parseD3fend dedupes and ranks prevention before detection before response', () => {
  const cms = parseD3fend(T1110, { perTechnique: 0 });
  assert.deepEqual(cms.map((c) => c.id), ['D3-PR', 'D3-CTS', 'D3-NTSA', 'D3-CR']); // Harden, Isolate, Detect, Evict
  assert.equal(cms[0].name, 'Password Rotation');
  assert.equal(cms[0].parent, 'Credential Rotation');
  assert.ok(D3FEND_TACTIC_RANK.Harden < D3FEND_TACTIC_RANK.Detect);
});

test('parseD3fend caps per technique and degrades on bad input', () => {
  assert.equal(parseD3fend(T1110, { perTechnique: 2 }).length, 2);
  assert.deepEqual(parseD3fend(null), []);
  assert.deepEqual(parseD3fend({}), []);
  assert.deepEqual(parseD3fend({ off_to_def: { results: {} } }), []);
});

test('enrichTechniquesWithD3fend folds sub-techniques, bounds work, and maps parents', async () => {
  const calls = [];
  const impl = async (url) => { calls.push(url); return { ok: true, json: async () => T1110 }; };
  const out = await enrichTechniquesWithD3fend(
    ['T1110.001', 'T1110', 'T1059', 'T1021', 'T1003'],
    { fetchImpl: impl, now: () => 1000, limit: 3, perTechnique: 2 },
  );
  // T1110.001 and T1110 fold to one parent; limit 3 → T1110, T1059, T1021 queried (not T1003)
  assert.equal(calls.length, 3);
  assert.ok(calls[0].endsWith('/T1110.json'));
  assert.deepEqual([...out.keys()].sort(), ['T1021', 'T1059', 'T1110']);
  assert.equal(out.get('T1110').length, 2); // perTechnique cap honoured
  assert.ok(!out.has('T1003')); // beyond the limit
});

test('enrichTechniquesWithD3fend caches by technique, so a refresh makes no new calls', async () => {
  let n = 0;
  const impl = async () => { n += 1; return { ok: true, json: async () => T1110 }; };
  const cache = new Map();
  await enrichTechniquesWithD3fend(['T1110'], { fetchImpl: impl, cache, now: () => 1000 });
  await enrichTechniquesWithD3fend(['T1110'], { fetchImpl: impl, cache, now: () => 2000 });
  assert.equal(n, 1); // second refresh served from cache
});

test('enrichTechniquesWithD3fend is best-effort: an unreachable API yields no countermeasures, not a throw', async () => {
  const impl = async () => { throw new Error('ENOTFOUND d3fend.mitre.org'); };
  const out = await enrichTechniquesWithD3fend(['T1190', 'T1110'], { fetchImpl: impl, now: () => 1 });
  assert.equal(out.size, 0);
  assert.deepEqual(await enrichTechniquesWithD3fend([], { fetchImpl: impl }).then((m) => [...m]), []);
  // an HTTP error is swallowed too
  const bad = async () => ({ ok: false, status: 503, json: async () => ({}) });
  assert.equal((await enrichTechniquesWithD3fend(['T1190'], { fetchImpl: bad, now: () => 1 })).size, 0);
});
