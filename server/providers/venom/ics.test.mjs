import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  parseCsafChanges,
  parseCsafAdvisory,
  icsCveIndex,
  sectorTally,
  icsHoneypot,
  ICS_PROTOCOLS,
} from './ics.js';

// Real CISA CSAF advisory (trimmed); its CVE id is swapped for a test CVE.
const ADV = JSON.parse(
  readFileSync(new URL('./fixtures/icsa-sample.json', import.meta.url), 'utf8'),
);

test('parseCsafChanges keeps only advisory JSON paths', () => {
  const rows = parseCsafChanges(
    '"2026/icsa-26-335-01.json","2026-12-01T06:00:00Z"\n"2026/icsma-26-335-02.json","2026-12-01T06:00:00Z"\nREADME.md,x\n"../etc/passwd","x"',
  );
  assert.deepEqual(
    rows.map((r) => r.path),
    ['2026/icsa-26-335-01.json', '2026/icsma-26-335-02.json'],
  );
});

test('parseCsafAdvisory: id, sectors, vendor, CVEs, CVSS, link', () => {
  const a = parseCsafAdvisory(ADV);
  assert.equal(a.id, 'ICSMA-26-335-02');
  assert.equal(a.medical, true);
  assert.deepEqual(a.sectors, ['Healthcare and Public Health']);
  assert.equal(a.deployed, 'Worldwide');
  assert.ok(a.vendors.includes('OFFIS DCMTK'));
  assert.ok(a.cves.includes('CVE-2024-3400'));
  assert.equal(a.maxCvss, 9.1);
  assert.equal(
    a.url,
    'https://www.cisa.gov/news-events/ics-advisories/icsma-26-335-02',
  );
  assert.equal(
    parseCsafAdvisory({ document: { tracking: { id: 'nope' } } }),
    null,
  );
});

test('icsCveIndex + sectorTally', () => {
  const a = parseCsafAdvisory(ADV);
  const idx = icsCveIndex([a, null]);
  assert.equal(idx.get('CVE-2024-3400')[0].id, 'ICSMA-26-335-02');
  assert.deepEqual(sectorTally([a], { since: '2026-01-01' }), [
    ['Healthcare and Public Health', 1],
  ]);
  assert.deepEqual(sectorTally([a], { since: '2027-01-01' }), []);
});

test('icsHoneypot matches protocol names and ports, distinct IPs', () => {
  const rows = [
    { ip: '1.1.1.1', country: 'CN', hits: 4, services: 'modbus;https' },
    { ip: '1.1.1.1', country: 'CN', hits: 4, services: '502' },
    { ip: '2.2.2.2', country: 'RU', hits: 2, services: 'bacnet' },
    { ip: '3.3.3.3', country: 'US', hits: 1, services: 'tcp:47808' },
    { ip: '4.4.4.4', country: 'US', hits: 1, services: 'ssh;http' },
  ];
  const out = Object.fromEntries(icsHoneypot(rows).map((p) => [p.id, p]));
  assert.equal(out.modbus.shooters, 1);
  assert.equal(out.bacnet.shooters, 2);
  assert.equal(out.bacnet.use.includes('Building automation'), true);
  assert.equal(Object.keys(out).length, 2);
  assert.ok(ICS_PROTOCOLS.every((p) => p.ports.length));
});
