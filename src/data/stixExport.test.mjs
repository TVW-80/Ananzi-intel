import test from 'node:test';
import assert from 'node:assert/strict';
import { buildKnowledgeGraph } from './knowledgeGraph.js';
import { toStixBundle } from './stixExport.js';

const coverage = new Map([['T1190', { ev: 'M', name: 'Exploit Public-Facing Application' }]]);
const events = [
  { ip: '203.0.113.9', asn: 'AS9009 M247', domain: 'evil.example', malware: 'DarkGate', cve: 'CVE-2026-1', technique: { id: 'T1190' }, adversary: 'APT28', source: 'honeypot' },
];
const graph = buildKnowledgeGraph({ events, coverage });
const now = '2026-12-05T00:00:00.000Z';

test('toStixBundle emits a valid 2.1 bundle with TLP:CLEAR and typed SDOs', () => {
  const b = toStixBundle(graph, { now });
  assert.equal(b.type, 'bundle');
  assert.match(b.id, /^bundle--[0-9a-f-]{36}$/);
  const types = new Set(b.objects.map((o) => o.type));
  for (const t of ['marking-definition', 'indicator', 'malware', 'attack-pattern', 'intrusion-set', 'vulnerability', 'identity', 'relationship']) {
    assert.ok(types.has(t), `expected a ${t} object`);
  }
  assert.ok(b.objects.every((o) => o.type === 'marking-definition' || o.object_marking_refs?.length), 'every SDO/SRO carries a TLP marking');
  const ind = b.objects.find((o) => o.type === 'indicator' && o.pattern.includes('ipv4-addr'));
  assert.equal(ind.pattern, "[ipv4-addr:value = '203.0.113.9']");
  assert.equal(ind.pattern_type, 'stix');
});

test('attack-pattern carries the MITRE ATT&CK external reference', () => {
  const ap = toStixBundle(graph, { now }).objects.find((o) => o.type === 'attack-pattern');
  const ref = ap.external_references.find((r) => r.source_name === 'mitre-attack');
  assert.equal(ref.external_id, 'T1190');
  assert.match(ref.url, /attack\.mitre\.org\/techniques\/T1190/);
});

test('assessed relationships are flagged as leads, not attribution; confidence rides along when present', () => {
  const rels = toStixBundle(graph, { now }).objects.filter((o) => o.type === 'relationship');
  const lead = rels.find((r) => /ASSESSED LEAD/.test(r.description));
  assert.ok(lead, 'an assessed actor→technique link should be present and flagged');
  assert.equal(lead.relationship_type, 'uses');
  assert.ok(rels.some((r) => /Observed in a source/.test(r.description)));

  // The live-overlap path carries a confidence, which must survive into STIX.
  const g2 = buildKnowledgeGraph({
    events, coverage,
    actorsFor: () => [{ name: 'APT-Test', country: 'RU', overlap: 2, of: 3, matched: ['T1190'] }],
    byTechnique: [{ key: 'T1190', count: 9 }],
  });
  const rel2 = toStixBundle(g2, { now }).objects.find((o) => o.type === 'relationship' && /ASSESSED LEAD/.test(o.description) && typeof o.confidence === 'number');
  assert.ok(rel2, 'an assessed relationship with numeric confidence should be exported');
  assert.equal(rel2.confidence, 67);
});

test('toStixBundle is deterministic and references resolve within the bundle', () => {
  const a = toStixBundle(graph, { now });
  const b = toStixBundle(graph, { now });
  assert.deepEqual(a.objects.map((o) => o.id), b.objects.map((o) => o.id)); // stable ids
  const ids = new Set(a.objects.map((o) => o.id));
  for (const r of a.objects.filter((o) => o.type === 'relationship')) {
    assert.ok(ids.has(r.source_ref) && ids.has(r.target_ref), 'relationship endpoints resolve to objects in the bundle');
  }
});

test('toStixBundle degrades to just the TLP marking on an empty graph', () => {
  const b = toStixBundle({ nodes: [], edges: [] }, { now });
  assert.equal(b.objects.length, 1);
  assert.equal(b.objects[0].type, 'marking-definition');
});
