import test from 'node:test';
import assert from 'node:assert/strict';
import { sourceHealth, healthBand } from './sourceHealth.js';

const feeds = [
  { id: 'dshield', label: 'DShield', status: 'ok' },
  { id: 'otx', label: 'OTX', status: 'ok' },
  { id: 'radar', label: 'Cloudflare Radar', status: 'stale', error: 'HTTP 503' }, // degraded
  { id: 'd3fend', label: 'D3FEND', status: 'degraded' }, // degraded
  { id: 'vt', label: 'VirusTotal', status: 'key-required', keyEnv: 'VIRUSTOTAL_API_KEY' }, // key win
  { id: 'censys', label: 'Censys', status: 'off', keyEnv: 'CENSYS_API_ID' }, // key win
  { id: 'broken', label: 'Broken', status: 'error', error: 'parse failed' }, // error
];

test('sourceHealth buckets feeds and scores the share that are live', () => {
  const h = sourceHealth(feeds);
  assert.equal(h.total, 7);
  assert.equal(h.live, 2);
  assert.equal(h.score, 29); // round(2/7*100)
  assert.deepEqual(h.buckets, { live: 2, degraded: 2, keyLimited: 1, off: 1, error: 1 });
});

test('sourceHealth lists what is down and where a key would help', () => {
  const h = sourceHealth(feeds);
  assert.deepEqual(h.down.map((d) => d.id).sort(), ['broken', 'd3fend', 'radar']);
  assert.ok(h.down.find((d) => d.id === 'radar').reason.includes('503'));
  assert.deepEqual(h.keyWins.map((k) => k.id).sort(), ['censys', 'vt']);
  assert.equal(h.keyWins.find((k) => k.id === 'vt').keyEnv, 'VIRUSTOTAL_API_KEY');
});

test('sourceHealth degrades on empty/garbage input', () => {
  assert.deepEqual(sourceHealth(), { total: 0, live: 0, score: 0, buckets: { live: 0, degraded: 0, keyLimited: 0, off: 0, error: 0 }, down: [], keyWins: [] });
  assert.equal(sourceHealth([{ label: 'no status' }]).total, 0); // entries without a status are ignored
});

test('healthBand maps score to a band', () => {
  assert.equal(healthBand(95).label, 'HEALTHY');
  assert.equal(healthBand(60).label, 'DEGRADED');
  assert.equal(healthBand(20).label, 'IMPAIRED');
});
