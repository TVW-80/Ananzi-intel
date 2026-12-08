import test from 'node:test';
import assert from 'node:assert/strict';
import { buildC2Dossiers, canonicalFamily } from './c2.js';

test('canonicalFamily merges spellings', () => {
  assert.equal(canonicalFamily('cobaltstrike'), 'Cobalt Strike');
  assert.equal(canonicalFamily('  QBot '), 'QakBot');
  assert.equal(canonicalFamily('NewThing'), 'NewThing');
  assert.equal(canonicalFamily(''), '');
});

test('dossiers: four vertices, adversary never inferred, victim = our sensors', () => {
  const out = buildC2Dossiers({
    feodo: [
      {
        ip: '5.5.5.5',
        port: 443,
        country: 'de',
        malware: 'QakBot',
        lastOnline: '2026-12-05',
      },
      {
        ip: '6.6.6.6',
        port: 8080,
        country: 'US',
        malware: 'QakBot',
        lastOnline: '2026-12-06',
      },
    ],
    c2intel: [
      { ip: '5.5.5.5', malware: 'qbot' },
      { ip: '7.7.7.7', malware: 'cobaltstrike' },
    ],
    threatfox: [
      {
        ip: '8.8.8.8',
        port: 4444,
        malware: 'Sliver',
        threatType: 'botnet_cc',
        firstSeen: '2026-12-06 10:00:00',
      },
      { ip: '9.9.9.9', malware: 'Sliver', threatType: 'payload_delivery' },
    ],
    sslbl: ['6.6.6.6'],
    honeypot: [{ ip: '7.7.7.7', country: 'NL', hits: 12 }],
  });
  assert.equal(out.servers, 4);
  assert.equal(out.overlaps, 1);
  const by = Object.fromEntries(out.dossiers.map((d) => [d.family, d]));
  // the sensor overlap ranks first
  assert.equal(out.dossiers[0].family, 'Cobalt Strike');
  assert.equal(by['Cobalt Strike'].vertices.victim.sensorHits, 12);
  assert.equal(by['Cobalt Strike'].dualUse, true);
  const q = by.QakBot;
  assert.equal(q.vertices.infrastructure.servers, 2);
  assert.deepEqual(
    q.vertices.infrastructure.countries.map((c) => c.cc).sort(),
    ['DE', 'US'],
  );
  assert.equal(q.vertices.infrastructure.lastSeen, '2026-12-06');
  assert.equal(by['Cobalt Strike'].vertices.infrastructure.countryUnknown, 1);
  assert.deepEqual(by['Cobalt Strike'].vertices.infrastructure.countries, []);
  assert.equal(
    q.corroborated,
    2,
    'one IP on Feodo + C2Intel, one on Feodo + SSLBL',
  );
  assert.equal(q.confidence, 'moderate');
  assert.equal(
    by.Sliver.vertices.infrastructure.servers,
    1,
    'payload URLs are not C2',
  );
  assert.equal(by.Sliver.confidence, 'low');
  for (const d of out.dossiers) {
    assert.equal(d.vertices.adversary.attribution, 'unattributed');
    assert.equal(d.vertices.victim.scope, 'Ananzi honeypot sensors only');
  }
});

test('empty input degrades to empty dossiers', () => {
  const out = buildC2Dossiers();
  assert.deepEqual(out.dossiers, []);
  assert.equal(out.servers, 0);
});
