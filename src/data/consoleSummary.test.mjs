import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildConsoleSummary, threatLevel, coverageBand, THREAT, ATTACK_TYPES,
} from './consoleSummary.js';

const NOW = 1_700_000_000_000;
const ago = (ms) => NOW - ms;

test('coverageBand maps capture-recall fraction to pct + band', () => {
  assert.deepEqual(coverageBand(0.758), { pct: 76, band: 'STRONG' });
  assert.deepEqual(coverageBand(0.5), { pct: 50, band: 'FAIR' });
  assert.deepEqual(coverageBand(0.2), { pct: 20, band: 'WEAK' });
  assert.deepEqual(coverageBand(undefined), { pct: 0, band: 'WEAK' }); // honest default
});

test('threatLevel: a recent attack-gear detection drives CRITICAL', () => {
  const t = threatLevel({ recent: [{ type: 'EVILTWIN', tMs: ago(2 * 60 * 1000) }], now: NOW });
  assert.equal(t.level, 'CRITICAL');
  assert.equal(t.color, THREAT.CRITICAL.color);
  assert.match(t.why, /EVILTWIN/);
});

test('threatLevel: a stale attack or a surveillance hit is not CRITICAL', () => {
  // attack-gear but 20 min old → falls through to ELEVATED (still within activity window)
  assert.equal(threatLevel({ recent: [{ type: 'DEAUTH', tMs: ago(20 * 60 * 1000) }], now: NOW }).level, 'ELEVATED');
  // a camera (surveillance, not attack) a few minutes ago → ELEVATED, never CRITICAL
  assert.equal(threatLevel({ recent: [{ type: 'FLOCK', tMs: ago(3 * 60 * 1000) }], now: NOW }).level, 'ELEVATED');
});

test('threatLevel: weak coverage with no field activity is ELEVATED; otherwise NOMINAL', () => {
  assert.equal(threatLevel({ recent: [], coverage: { band: 'WEAK' }, now: NOW }).level, 'ELEVATED');
  assert.equal(threatLevel({ recent: [], coverage: { band: 'STRONG' }, now: NOW }).level, 'NOMINAL');
  // an old detection outside the 30-min window no longer counts
  assert.equal(threatLevel({ recent: [{ type: 'DEAUTH', tMs: ago(60 * 60 * 1000) }], coverage: { band: 'STRONG' }, now: NOW }).level, 'NOMINAL');
});

test('every attack type is recognised case-insensitively', () => {
  for (const ty of ATTACK_TYPES) {
    const t = threatLevel({ recent: [{ type: ty.toLowerCase(), tMs: ago(60 * 1000) }], now: NOW });
    assert.equal(t.level, 'CRITICAL', `${ty} should be CRITICAL`);
  }
});

test('buildConsoleSummary assembles a compact, microcontroller-friendly object', () => {
  const coverage = { telemetry: { captureRecall: 0.758 } };
  const flipper = {
    feed: { connected: true, detections: 42 },
    status: { running: true, framesPerSec: 120, channel: 6 },
    recent: [
      { type: 'FLOCK', conf: 'H', vendor: 'Flock Safety', name: 'Falcon', rssi: -58, tMs: ago(30 * 3600 * 1000) },
      { type: 'DEAUTH', conf: 'M', vendor: 'Espressif', name: '', rssi: -40, tMs: ago(3 * 60 * 1000) },
    ],
  };
  const s = buildConsoleSummary({ coverage, flipper, now: NOW });
  assert.equal(s.v, 1);
  assert.equal(s.generatedAt, NOW);
  assert.equal(s.threat.level, 'CRITICAL'); // recent DEAUTH wins
  assert.ok(Array.isArray(s.threat.rgb) && s.threat.rgb.length === 3);
  assert.deepEqual(s.coverage, { pct: 76, band: 'STRONG' });
  assert.equal(s.sensor.connected, true);
  assert.equal(s.sensor.running, true);
  assert.equal(s.sensor.framesPerSec, 120);
  assert.equal(s.sensor.total, 42);
  assert.equal(s.sensor.detections24h, 1); // only the DEAUTH is within 24h
  assert.equal(s.sensor.last.type, 'DEAUTH');
  assert.equal(s.sensor.last.conf, 'M');
  assert.equal(s.sensor.last.vendor, 'Espressif');
  assert.ok(s.sensor.recent.length === 2 && s.sensor.recent.every((d) => d.type && 'rssi' in d));
});

test('sensor.health surfaces only protocol-reported fields (no invented battery)', () => {
  const flipper = {
    feed: { connected: true, detections: 7, lines: 5000, lastLineAt: ago(3000) },
    status: { running: true, framesPerSec: 90, channel: 11, hopping: true, uptimeSec: 3600, dropped: 12 },
    recent: [],
  };
  const s = buildConsoleSummary({ flipper, now: NOW });
  assert.deepEqual(s.sensor.health, {
    uptimeSec: 3600, hopping: true, dropped: 12, lines: 5000, lastLineAgeMs: 3000,
  });
  assert.ok(!('battery' in s.sensor.health), 'the protocol sends no battery; none is invented');
});

test('sensor.health.lastLineAgeMs is null until a line is seen', () => {
  const s = buildConsoleSummary();
  assert.equal(s.sensor.health.lastLineAgeMs, null);
  assert.equal(s.sensor.health.uptimeSec, 0);
  assert.equal(s.sensor.health.hopping, false);
});

test('buildConsoleSummary degrades cleanly with no inputs', () => {
  const s = buildConsoleSummary();
  assert.equal(s.v, 1);
  assert.equal(s.threat.level, 'ELEVATED'); // no coverage telemetry → WEAK band → ELEVATED
  assert.deepEqual(s.coverage, { pct: 0, band: 'WEAK' });
  assert.equal(s.sensor.connected, false);
  assert.equal(s.sensor.last, null);
  assert.deepEqual(s.sensor.recent, []);
});
