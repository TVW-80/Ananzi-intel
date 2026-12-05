import test from 'node:test';
import assert from 'node:assert/strict';
import { buildGraph, layoutGraph, DEFAULT_SENSOR } from './reconGraph.js';

const events = [
  { adversary: 'RU', technique: { id: 'T1486', name: 'Data Encrypted for Impact' }, malware: 'LockBit', ip: '198.51.100.7', cve: 'CVE-2026-1', source: 'honeypot' },
  { adversary: 'RU', technique: { id: 'T1071', name: 'Application Layer Protocol' }, ip: '198.51.100.7', source: 'honeypot' },
  { adversary: 'Unknown', technique: { id: 'T1566', name: 'Phishing' }, source: 'dshield' },
];

test('buildGraph creates typed nodes, a sensor hub named by the feed, and dedupes edges', () => {
  const g = buildGraph(events);
  const types = new Set(g.nodes.map((n) => n.type));
  assert.ok(types.has('sensor') && types.has('adversary') && types.has('technique') && types.has('malware') && types.has('infra') && types.has('cve'));
  // the actual sensors that picked the attack up sit at the centre (not "you")
  assert.ok(g.nodes.some((n) => n.type === 'sensor' && n.label === 'Honeypot'));
  assert.ok(g.nodes.some((n) => n.type === 'sensor' && n.label === 'DShield'));
  // The shared IP appears once, with weight from both events.
  const ip = g.nodes.find((n) => n.label === '198.51.100.7');
  assert.equal(ip.weight, 2);
  // No duplicate edges.
  const keys = g.edges.map((e) => [e.from, e.to].sort().join('__'));
  assert.equal(keys.length, new Set(keys).size);
});

test('buildGraph falls back to the default sensor label when a feed names no source', () => {
  const g = buildGraph([{ technique: { id: 'T1595' }, ip: '10.0.0.1' }]);
  assert.ok(g.nodes.some((n) => n.type === 'sensor' && n.label === DEFAULT_SENSOR));
});

test('layoutGraph places a lone sensor at centre and others on type rings', () => {
  const laid = layoutGraph(buildGraph([{ adversary: 'RU', technique: { id: 'T1486' }, ip: '198.51.100.7', source: 'honeypot' }]), { width: 300, height: 240 });
  const sensors = laid.nodes.filter((n) => n.type === 'sensor');
  assert.equal(sensors.length, 1);
  assert.deepEqual([sensors[0].x, sensors[0].y], [150, 120]);
  assert.ok(laid.nodes.every((n) => Number.isFinite(n.x) && Number.isFinite(n.y)));
  // Edges resolve to endpoint coordinates.
  assert.ok(laid.edges.every((e) => e.a && e.b));
});

test('layoutGraph spreads multiple sensors onto a small inner ring', () => {
  const laid = layoutGraph(buildGraph(events), { width: 300, height: 240 });
  const sensors = laid.nodes.filter((n) => n.type === 'sensor');
  assert.ok(sensors.length >= 2);
  // not all stacked on the exact centre point
  assert.ok(sensors.some((s) => s.x !== 150 || s.y !== 120));
});

test('buildGraph caps node count', () => {
  const many = Array.from({ length: 200 }, (_, i) => ({ adversary: `C${i}`, technique: { id: 'T1595', name: 'Active Scanning' }, ip: `10.0.0.${i}`, source: 'honeypot' }));
  const g = buildGraph(many, { maxNodes: 30 });
  assert.ok(g.nodes.length <= 31); // + sensor
});
