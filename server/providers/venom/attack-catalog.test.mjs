import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  compactAttack,
  heatMap,
  huntStarter,
  PYRAMID_OF_PAIN,
} from './attack-catalog.js';

const BUNDLE = JSON.parse(
  readFileSync(new URL('./fixtures/attack-mini.json', import.meta.url), 'utf8'),
);
const CAT = compactAttack(BUNDLE);

test('compactAttack: version, tactics in matrix order, detection + mitigations', () => {
  assert.match(CAT.version, /^\d+\.\d+$/);
  assert.equal(CAT.tactics[0].short, 'reconnaissance');
  assert.equal(
    CAT.tactics.find((t) => t.short === 'initial-access').id,
    'TA0001',
  );
  const t = CAT.techniques.get('T1190');
  assert.equal(t.name, 'Exploit Public-Facing Application');
  assert.deepEqual(t.tactics, ['initial-access']);
  assert.ok(t.detection.name.length > 5);
  assert.ok(t.detection.analytics[0].logSources.length > 0);
  assert.ok(t.mitigations.some((m) => /^M\d{4}$/.test(m.id)));
  assert.ok(CAT.techniques.has('T1059.004'));
  assert.equal(compactAttack(null).techniques.size, 0);
});

test('heatMap: distinct shooters per technique, tactic columns, sub-technique falls back to parent', () => {
  const rows = [
    { ip: '1.1.1.1', hits: 5, attack: ['T1190', 'T1059.004'] },
    { ip: '2.2.2.2', hits: 3, attack: ['T1190', 'T9999', 'bogus'] },
    { ip: '2.2.2.2', hits: 3, attack: ['T1190'] },
  ];
  const h = heatMap(rows, CAT);
  const ia = h.columns.find((c) => c.tactic === 'initial-access');
  assert.equal(ia.techniques[0].id, 'T1190');
  assert.equal(ia.techniques[0].shooters, 2);
  assert.equal(ia.techniques[0].heat, 1);
  assert.ok(h.columns.some((c) => c.tactic === 'execution'));
  assert.deepEqual(
    h.unmapped.map((c) => c.id),
    ['T9999'],
  );
  assert.equal(h.pyramidLevel, 6);
  assert.equal(heatMap([], CAT).maxShooters, 0);
});

test('huntStarter: hypothesis, logs to check, mitigations, follow-on techniques', () => {
  const hs = huntStarter(
    {
      cve: 'CVE-2024-3400',
      vendor: 'Palo Alto Networks',
      product: 'PAN-OS',
      shooters: 12,
      techniques: [
        ['T1190', 9],
        ['T1059.004', 4],
      ],
    },
    CAT,
  );
  assert.equal(hs.technique.id, 'T1190');
  assert.match(hs.hypothesis, /Palo Alto Networks PAN-OS/);
  assert.match(hs.hypothesis, /CVE-2024-3400/);
  assert.ok(hs.analytics.length > 0);
  assert.ok(hs.analytics[0].logSources[0].name);
  assert.ok(hs.mitigations.length > 0);
  assert.equal(hs.followOn[0].id, 'T1059.004');
  assert.match(hs.outcomes, /successful hunt/);
  assert.equal(huntStarter(null, CAT), null);
  const bare = huntStarter({ cve: 'CVE-1', techniques: [] }, null);
  assert.equal(bare.technique.id, 'T1190');
  assert.equal(bare.analytics.length, 0);
});

test('Pyramid of Pain has six levels, IPs low, TTPs top', () => {
  assert.equal(PYRAMID_OF_PAIN.length, 6);
  assert.equal(PYRAMID_OF_PAIN[1].type, 'IP addresses');
  assert.equal(PYRAMID_OF_PAIN[5].type, 'TTPs');
});
