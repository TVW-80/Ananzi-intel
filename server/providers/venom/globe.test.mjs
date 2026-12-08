import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  c2Nodes,
  strikes,
  drops,
  vendorCountry,
  armedLevel,
  armedChecked,
  buildVenomGlobe,
} from './globe.js';

test('vendorCountry: known HQ, suffixes stripped, unknown stays blank', () => {
  assert.equal(vendorCountry('Palo Alto Networks'), 'US');
  assert.equal(vendorCountry('Fortinet, Inc.'), 'US');
  assert.equal(vendorCountry('Siemens'), 'DE');
  assert.equal(vendorCountry('Some Unknown Widget Co'), '');
  assert.equal(vendorCountry(''), '');
});

test('c2Nodes: frameworks flagged, geo city wins, centroid fallback flagged, unplaceable counted', () => {
  const geo = new Map([
    ['1.1.1.1', { lat: 52.37, lon: 4.9, city: 'Amsterdam', country: 'NL' }],
  ]);
  const out = c2Nodes(
    {
      c2intel: [
        { ip: '1.1.1.1', malware: 'Cobalt Strike', port: 443 },
        { ip: '9.9.9.9', malware: 'cobaltstrike' }, // no country, no geo
      ],
      feodo: [
        {
          ip: '2.2.2.2',
          malware: 'QakBot',
          country: 'US',
          port: 443,
          lastOnline: '2026-12-01',
        },
        { ip: '3.3.3.3', malware: 'Emotet', country: 'US', port: 8080 },
      ],
      threatfox: [
        { ip: '2.2.2.2', malware: 'QakBot', threatType: 'botnet_cc' },
      ],
    },
    { geo, honeypot: [{ ip: '2.2.2.2' }] },
  );
  assert.equal(out.servers, 4);
  assert.equal(out.unplaced, 1);
  const cs = out.nodes.find((n) => n.family === 'Cobalt Strike');
  assert.equal(cs.kind, 'framework');
  assert.equal(cs.precision, 'city');
  assert.equal(cs.place, 'Amsterdam, NL');
  const qb = out.nodes.find((n) => n.family === 'QakBot');
  assert.equal(qb.kind, 'malware');
  assert.equal(qb.precision, 'country');
  assert.equal(qb.confidence, 'moderate'); // Feodo + ThreatFox agree
  assert.equal(qb.sensorOverlap, 1);
  assert.equal(out.nodes[0].family, 'QakBot'); // sensor overlap sorts first
  // two US nodes share a centroid → spread apart so both stay clickable
  const us = out.nodes.filter((n) => n.country === 'US');
  assert.equal(us.length, 2);
  assert.notDeepEqual([us[0].lat, us[0].lon], [us[1].lat, us[1].lon]);
  // and neither sits on the country centroid, which is kept for strike origins
  const c = strikes(
    [{ ip: 'x', country: 'US', hits: 1, cves: ['CVE-1'] }],
    [],
  )[0];
  for (const n of us) assert.notDeepEqual([n.lat, n.lon], [c.lat, c.lon]);
});

test('armedLevel counts public weapon sources only', () => {
  assert.equal(armedLevel({}), 0);
  assert.equal(
    armedLevel({
      poc: { checked: true, count: 2 },
      nuclei: { status: 'present' },
      metasploit: { status: 'unknown' },
    }),
    2,
  );
  // unknown sources are counted as unchecked, never as "not armed"
  assert.equal(
    armedChecked({
      poc: { checked: true },
      exploitdb: { status: 'unknown' },
      nuclei: { status: 'absent' },
    }),
    2,
  );
  assert.equal(armedChecked({}), 0);
});

test('strikes: origin-only, grouped by country, CVEs ranked by shooters', () => {
  const rows = [
    { ip: 'a', country: 'CN', hits: 5, cves: ['CVE-1', 'CVE-2'] },
    { ip: 'b', country: 'CN', hits: 3, cves: ['CVE-1'] },
    { ip: 'c', country: 'RU', hits: 9, cves: ['CVE-2'] },
    { ip: 'd', country: 'RU', hits: 9, cves: [] }, // no CVE → not a strike
    { ip: 'e', country: 'ZZ', hits: 1, cves: ['CVE-1'] }, // unknown country
  ];
  const entries = [
    {
      cve: 'CVE-1',
      kev: { listed: true },
      nuclei: { status: 'present' },
      vendor: 'Ivanti',
    },
  ];
  const s = strikes(rows, entries);
  assert.deepEqual(
    s.map((x) => x.country),
    ['CN', 'RU'],
  );
  assert.equal(s[0].shooters, 2);
  assert.equal(s[0].hits, 8);
  assert.equal(s[0].cves[0].cve, 'CVE-1');
  assert.equal(s[0].cves[0].shooters, 2);
  assert.equal(s[0].kev, true);
  assert.equal(s[0].armed, 1);
  assert.equal(s[0].precision, 'country');
  assert.ok(!('target' in s[0]) && !('victim' in s[0]));
});

test('drops: last 14 days, found weapons only, vendor HQ or unplaced', () => {
  const now = Date.parse('2026-12-08T00:00:00Z');
  const entries = [
    {
      cve: 'CVE-A',
      vendor: 'Fortinet',
      timeline: [
        {
          id: 'nuclei',
          state: 'found',
          date: '2026-12-05',
          label: 'Nuclei template',
        },
        { id: 'poc', state: 'found', date: '2026-10-01', label: 'PoC' }, // too old
        { id: 'kev', state: 'found', date: '2026-12-06', label: 'KEV' }, // not a weapon
        { id: 'metasploit', state: 'absent', date: '2026-12-06' },
      ],
    },
    {
      cve: 'CVE-B',
      vendor: 'Nobody Knows',
      timeline: [{ id: 'poc', state: 'found', date: '2026-12-07' }],
    },
  ];
  const d = drops(entries, { now });
  assert.equal(d.drops.length, 1);
  assert.equal(d.drops[0].cve, 'CVE-A');
  assert.equal(d.drops[0].country, 'US');
  assert.equal(d.unplaced, 1);
});

test('buildVenomGlobe: counts and honesty basis; empty input is safe', () => {
  const g = buildVenomGlobe({});
  assert.deepEqual(g.counts, {
    c2Servers: 0,
    c2Nodes: 0,
    frameworks: 0,
    strikeOrigins: 0,
    drops: 0,
  });
  assert.match(g.basis, /does not say which sensor/);
});
