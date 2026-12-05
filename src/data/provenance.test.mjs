import test from 'node:test';
import assert from 'node:assert/strict';
import { provenanceRecord, evidenceTrail, evidenceLabel } from './provenance.js';

const graph = {
  edges: [
    { from: 'ip:1', to: 'technique:T1110', state: 'observed', source: 'honeypot', confidence: 80 },
    { from: 'ip:1', to: 'asn:AS1', state: 'observed', source: 'dshield' },
    { from: 'actor:APT28', to: 'technique:T1110', state: 'assessed', source: 'ATT&CK groups', confidence: 67, reason: 'shares 2/3 techniques — a lead' },
    { from: 'malware:X', to: 'ip:9', state: 'observed', source: 'mirage' }, // does not touch ip:1
  ],
};

test('evidenceTrail counts distinct sources and strongest confidence for an entity', () => {
  const t = evidenceTrail(graph, 'technique:T1110');
  assert.equal(t.corroboration, 2); // honeypot + ATT&CK groups
  assert.deepEqual(t.sources.sort(), ['ATT&CK groups', 'honeypot']);
  assert.equal(t.observed, 1);
  assert.equal(t.assessed, 1);
  assert.equal(t.confidence, 80); // max across touching edges
  assert.equal(t.basis, 'observed'); // at least one observed edge → observed basis
  assert.ok(t.reasons.some((r) => /lead/.test(r)));
});

test('evidenceTrail basis is assessed when only assessed edges touch it', () => {
  const t = evidenceTrail(graph, 'actor:APT28');
  assert.equal(t.basis, 'assessed');
  assert.equal(t.observed, 0);
  assert.equal(t.assessed, 1);
});

test('evidenceTrail degrades for an unknown node or empty graph', () => {
  const t = evidenceTrail(graph, 'ip:does-not-exist');
  assert.equal(t.corroboration, 0);
  assert.equal(t.basis, 'none');
  assert.deepEqual(evidenceTrail({}, 'x').sources, []);
});

test('provenanceRecord gives the canonical shape with honest null defaults', () => {
  const r = provenanceRecord({ sourceId: 'dshield', confidence: 70 });
  assert.equal(r.sourceId, 'dshield');
  assert.equal(r.confidence, 70);
  assert.equal(r.tlp, 'TLP:CLEAR'); // public-feed default
  assert.equal(r.rawHash, null); // not fabricated
  assert.equal(r.parserVersion, null);
  assert.ok('retrievedAt' in r && 'geoPrecision' in r);
});

test('evidenceLabel reads as a compact trail', () => {
  assert.equal(evidenceLabel(evidenceTrail(graph, 'ip:does-not-exist')), 'no corroborating sources');
  assert.match(evidenceLabel(evidenceTrail(graph, 'technique:T1110')), /observed · 2 sources: .* · conf 80%/);
});
