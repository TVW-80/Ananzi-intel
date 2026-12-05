import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildKnowledgeGraph, layoutKnowledgeGraph, neighbors, blindSpotPaths, EVIDENCE_STATE, HOME_VICTIM,
} from './knowledgeGraph.js';

const coverage = new Map([
  ['T1190', { ev: 'M', name: 'Exploit Public-Facing Application' }], // missed → blind spot
  ['T1110', { ev: 'T', name: 'Brute Force' }], // detected
]);

const events = [
  { ip: '203.0.113.9', asn: 'AS9009 M247', domain: 'evil.example', cert: 'sha:abc', malware: 'DarkGate', cve: 'CVE-2026-1', technique: { id: 'T1190' }, source: 'honeypot', adversary: 'Unknown' },
  { ip: '203.0.113.9', technique: { id: 'T1110.001' }, source: 'dshield' }, // sub-technique folds to T1110
];

test('buildKnowledgeGraph makes canonical nodes with provenance and coverage tiers', () => {
  const g = buildKnowledgeGraph({ events, coverage });
  const byId = new Map(g.nodes.map((n) => [n.id, n]));
  assert.ok(byId.has(`victim:${HOME_VICTIM}`));
  assert.ok(byId.has('ip:203.0.113.9'));
  assert.ok(byId.has('domain:evil.example'));
  assert.ok(byId.has('cert:sha:abc'));
  assert.ok(byId.has('malware:DarkGate'));
  // technique node folds the sub-technique and carries the coverage tier
  const t1190 = byId.get('technique:T1190');
  assert.equal(t1190.meta.tier, 'M');
  assert.equal(byId.get('technique:T1110').meta.tier, 'T');
  // honeypot IP→technique is OBSERVED
  const obs = g.edges.find((e) => e.from === 'ip:203.0.113.9' && e.to === 'technique:T1190');
  assert.equal(obs.state, EVIDENCE_STATE.OBSERVED);
  assert.equal(obs.rel, 'used-technique');
});

test('actor overlap against the live set is ASSESSED, never observed', () => {
  const actorsFor = (ids) => {
    assert.ok(ids.includes('T1190')); // parent ids passed in
    return [{ name: 'APT-Test', country: 'RU', overlap: 2, of: 3, matched: ['T1190', 'T1110'] }];
  };
  const g = buildKnowledgeGraph({ events, coverage, actorsFor, byTechnique: [{ key: 'T1190', count: 9 }, { key: 'T1110', count: 4 }] });
  const actor = g.nodes.find((n) => n.id === 'actor:APT-Test');
  assert.equal(actor.state, EVIDENCE_STATE.ASSESSED);
  const ae = g.edges.find((e) => e.from === 'actor:APT-Test' && e.to === 'technique:T1190');
  assert.equal(ae.state, EVIDENCE_STATE.ASSESSED);
  assert.equal(ae.source, 'ATT&CK groups');
  assert.ok(/lead, not attribution/i.test(ae.reason));
  assert.equal(ae.confidence, 67); // round(2/3*100)
  assert.ok(g.stats.assessed >= 2 && g.stats.observed >= 1);
});

test('neighbors returns linked nodes with the connecting edge', () => {
  const g = buildKnowledgeGraph({ events, coverage });
  const n = neighbors(g, 'ip:203.0.113.9').map((x) => x.id);
  assert.ok(n.includes('asn:AS9009 M247'));
  assert.ok(n.includes('technique:T1190'));
  assert.ok(neighbors(g, 'ip:203.0.113.9').every((x) => x.edge && x.edge.rel));
});

test('blindSpotPaths: from a malware family, missed techniques surface first with their infra', () => {
  const g = buildKnowledgeGraph({ events, coverage });
  const rows = blindSpotPaths(g, 'DarkGate');
  assert.ok(rows.length >= 1);
  // T1190 is tier M (missed) → blind, and ranked first
  assert.equal(rows[0].technique.id, 'technique:T1190');
  assert.equal(rows[0].blind, true);
  assert.ok(rows[0].infra.some((n) => n.id === 'ip:203.0.113.9'));
  assert.deepEqual(blindSpotPaths(g, 'nonexistent'), []);
});

test('layoutKnowledgeGraph places the victim at centre and resolves edge endpoints', () => {
  const g = layoutKnowledgeGraph(buildKnowledgeGraph({ events, coverage }), { width: 360, height: 240 });
  const victim = g.nodes.find((n) => n.kind === 'victim');
  assert.equal(victim.x, 180);
  assert.equal(victim.y, 120);
  assert.ok(g.nodes.every((n) => Number.isFinite(n.x) && Number.isFinite(n.y)));
  assert.ok(g.edges.every((e) => e.a && e.b && e.state)); // endpoints resolved, provenance preserved
});

test('buildKnowledgeGraph degrades to just the victim with no inputs', () => {
  const g = buildKnowledgeGraph();
  assert.equal(g.nodes.length, 1);
  assert.equal(g.nodes[0].kind, 'victim');
  assert.deepEqual(g.edges, []);
  assert.deepEqual(g.stats, { observed: 0, assessed: 0, forecast: 0 });
});
