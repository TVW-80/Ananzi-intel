import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildKnowledgeGraph, layoutKnowledgeGraph, neighbors, blindSpotPaths, EVIDENCE_STATE,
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
  // the actual sensors that picked the attack up sit at the centre (not "you")
  assert.ok(byId.has('sensor:Honeypot'));
  assert.ok(byId.has('sensor:DShield'));
  const obsBy = g.edges.find((e) => e.to === 'sensor:Honeypot' && e.rel === 'observed-by');
  assert.ok(obsBy, 'the attack is observed-by its sensor');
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

test('layoutKnowledgeGraph puts a lone sensor dead-centre and resolves edge endpoints', () => {
  const g = layoutKnowledgeGraph(
    buildKnowledgeGraph({ events: [{ ip: '1.1.1.1', technique: { id: 'T1190' }, source: 'honeypot' }], coverage }),
    { width: 360, height: 240 },
  );
  const sensor = g.nodes.find((n) => n.kind === 'sensor');
  assert.equal(sensor.x, 180);
  assert.equal(sensor.y, 120);
  assert.ok(g.nodes.every((n) => Number.isFinite(n.x) && Number.isFinite(n.y)));
  assert.ok(g.edges.every((e) => e.a && e.b && e.state)); // endpoints resolved, provenance preserved
});

test('layoutKnowledgeGraph spreads multiple sensors onto a small inner ring', () => {
  const g = layoutKnowledgeGraph(buildKnowledgeGraph({ events, coverage }), { width: 360, height: 240 });
  const sensors = g.nodes.filter((n) => n.kind === 'sensor');
  assert.ok(sensors.length >= 2);
  // not all stacked on the exact centre point
  assert.ok(sensors.some((s) => s.x !== 180 || s.y !== 120));
});

test('buildKnowledgeGraph degrades to an empty graph with no inputs', () => {
  const g = buildKnowledgeGraph();
  assert.equal(g.nodes.length, 0); // sensors come from events; none → nothing
  assert.deepEqual(g.edges, []);
  assert.deepEqual(g.stats, { observed: 0, assessed: 0, forecast: 0 });
});
