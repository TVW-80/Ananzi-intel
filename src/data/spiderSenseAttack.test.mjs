import test from 'node:test';
import assert from 'node:assert/strict';
import {
  DEVICE_CLASS,
  spiderSenseTtp,
  isAttackType,
  buildDetectionDiamond,
  detectionsToKgEvents,
  summarizeDetectionTtps,
} from './spiderSenseAttack.js';
import { TECHNIQUES } from './attackTtp.js';
import { buildKnowledgeGraph } from './knowledgeGraph.js';

test('attack-class types map to a real ATT&CK technique that exists in TECHNIQUES', () => {
  for (const t of ['DEAUTH', 'EVILTWIN', 'EVIL TWIN', 'HACKER']) {
    const r = spiderSenseTtp(t);
    assert.equal(r.cls, DEVICE_CLASS.ATTACK, `${t} should be ATTACK`);
    assert.ok(r.technique, `${t} should carry a technique`);
    assert.ok(TECHNIQUES[r.technique.id], `${t} technique must exist in attackTtp`);
    assert.ok(r.techniqueUrl.startsWith('https://attack.mitre.org/techniques/'));
    assert.equal(r.note, ''); // no caveat needed when a real technique is attached
  }
  // the specific, defensible mappings
  assert.equal(spiderSenseTtp('DEAUTH').technique.id, 'T1498');
  assert.equal(spiderSenseTtp('EVILTWIN').technique.id, 'T1557');
  assert.equal(spiderSenseTtp('HACKER').technique.id, 'T1595');
});

test('surveillance / tracker / skimmer types get NO fabricated ATT&CK technique', () => {
  for (const t of ['FLOCK', 'ALPR', 'AXON', 'CAMERA', 'RING', 'META', 'RAVEN', 'DRONE', 'AIRTAG', 'TILE', 'SAMSUNG_TAG', 'GOOGLE_TAG', 'SKIMMER', 'IBEACON', 'UNKNOWN']) {
    const r = spiderSenseTtp(t);
    assert.equal(r.technique, null, `${t} must not carry a technique`);
    assert.equal(r.techniqueUrl, null);
    assert.ok(r.note.length > 0, `${t} should explain why there is no technique`);
    assert.notEqual(r.cls, DEVICE_CLASS.ATTACK);
  }
});

test('the adversary vertex names an operator class, never a person or a MAC', () => {
  // trackers must hedge — a nearby tag may be benign
  assert.match(spiderSenseTtp('AIRTAG').capability, /may be benign/i);
  assert.match(spiderSenseTtp('AIRTAG').adversary, /unknown/i);
  // attack gear is honest that attribution is unknown
  assert.match(spiderSenseTtp('DEAUTH').adversary, /unattributed/i);
});

test('spiderSenseTtp is case-insensitive and falls back to UNKNOWN', () => {
  assert.equal(spiderSenseTtp('deauth').technique.id, 'T1498');
  assert.equal(spiderSenseTtp('  eviltwin  ').technique.id, 'T1557');
  assert.equal(spiderSenseTtp('definitely-not-a-type').cls, DEVICE_CLASS.UNKNOWN);
  assert.equal(spiderSenseTtp(undefined).cls, DEVICE_CLASS.UNKNOWN);
});

test('isAttackType is true only for active attack gear', () => {
  assert.ok(isAttackType('DEAUTH'));
  assert.ok(isAttackType('eviltwin'));
  assert.ok(!isAttackType('FLOCK'));
  assert.ok(!isAttackType('AIRTAG'));
  assert.ok(!isAttackType('UNKNOWN'));
});

test('buildDetectionDiamond frames a detection with honest infrastructure + victim', () => {
  const d = buildDetectionDiamond({ type: 'EVILTWIN', mac: 'de:ad:be:ef:00:01', vendor: 'Espressif' });
  assert.match(d.adversary, /RF operator/i);
  assert.equal(d.technique.id, 'T1557');
  assert.equal(d.infrastructure, 'DE:AD:BE:EF:00:01 · Espressif'); // what the sensor actually saw
  assert.match(d.victim, /Spider Sense/);
  assert.equal(d.cls, DEVICE_CLASS.ATTACK);

  // a surveillance device: framed, but no technique, with the caveat
  const f = buildDetectionDiamond({ type: 'FLOCK', mac: 'AA:BB:CC:DD:EE:FF' });
  assert.equal(f.technique, null);
  assert.equal(f.infrastructure, 'AA:BB:CC:DD:EE:FF');
  assert.ok(f.note.length > 0);

  // no MAC, no vendor → honest "unknown radio", never fabricated
  assert.equal(buildDetectionDiamond({ type: 'HACKER' }).infrastructure, 'Unknown radio');
});

test('detectionsToKgEvents only emits attack-class events, with no invented actor', () => {
  const dets = [
    { type: 'DEAUTH', conf: 'H', mac: 'AA:AA:AA:AA:AA:AA', vendor: 'Espressif' },
    { type: 'FLOCK', conf: 'H', mac: 'BB:BB:BB:BB:BB:BB' }, // surveillance → dropped
    { type: 'AIRTAG', conf: 'M' }, // tracker → dropped
    { type: 'HACKER', conf: 'L', mac: 'CC:CC:CC:CC:CC:CC' },
  ];
  const events = detectionsToKgEvents(dets);
  assert.equal(events.length, 2); // DEAUTH + HACKER only
  for (const e of events) {
    assert.equal(e.source, 'Spider Sense');
    assert.ok(TECHNIQUES[e.technique.id]);
    assert.ok(!('adversary' in e)); // we never claim who
  }
  assert.equal(events[0].confidence, 90); // H
  assert.equal(events[1].confidence, 30); // L
});

test('events feed buildKnowledgeGraph and register a Spider Sense sensor node', () => {
  const dets = [
    { type: 'EVILTWIN', conf: 'H', mac: 'AA:AA:AA:AA:AA:AA', vendor: 'Espressif' },
    { type: 'DEAUTH', conf: 'M', mac: 'BB:BB:BB:BB:BB:BB' },
  ];
  const graph = buildKnowledgeGraph({ events: detectionsToKgEvents(dets) });
  const sensor = graph.nodes.find((n) => n.kind === 'sensor');
  assert.ok(sensor, 'a sensor node should exist');
  assert.equal(sensor.label, 'Spider Sense'); // SENSOR_LABELS normalised the casing
  // both techniques present, each observed-by the sensor; no actor invented
  const techIds = graph.nodes.filter((n) => n.kind === 'technique').map((n) => n.label).sort();
  assert.deepEqual(techIds, ['T1498', 'T1557']);
  assert.equal(graph.nodes.filter((n) => n.kind === 'actor').length, 0);
  assert.ok(graph.edges.some((e) => e.rel === 'observed-by'));
});

test('summarizeDetectionTtps counts classes, distinct techniques, and the attack flag', () => {
  const dets = [
    { type: 'DEAUTH' }, { type: 'DEAUTH' }, { type: 'EVILTWIN' },
    { type: 'FLOCK' }, { type: 'AIRTAG' }, { type: 'AIRTAG' }, null,
  ];
  const s = summarizeDetectionTtps(dets);
  assert.equal(s.total, 6); // null filtered out
  assert.equal(s.byClass[DEVICE_CLASS.ATTACK], 3);
  assert.equal(s.byClass[DEVICE_CLASS.SURVEILLANCE], 1);
  assert.equal(s.byClass[DEVICE_CLASS.TRACKER], 2);
  assert.ok(s.hasAttack);
  // distinct techniques, DEAUTH (T1498) most frequent first
  assert.deepEqual(s.techniques.map((t) => t.id), ['T1498', 'T1557']);
  assert.equal(s.techniques[0].count, 2);

  const quiet = summarizeDetectionTtps([{ type: 'FLOCK' }, { type: 'IBEACON' }]);
  assert.ok(!quiet.hasAttack);
  assert.deepEqual(quiet.techniques, []);
});
