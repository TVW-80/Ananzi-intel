import test from 'node:test';
import assert from 'node:assert/strict';
import { clusterCampaigns, campaignLabel } from './campaignClustering.js';

const DAY = 86_400_000;

test('clusterCampaigns groups hosts that share an ASN', () => {
  const events = [
    { ip: '1.1.1.1', asn: 'AS9009', technique: { id: 'T1110' }, country: 'RU', timeMs: 0 },
    { ip: '1.1.1.2', asn: 'AS9009', technique: { id: 'T1190' }, country: 'RU', timeMs: 3 * DAY },
    { ip: '1.1.1.3', asn: 'AS9009', timeMs: 5 * DAY },
    { ip: '9.9.9.9', asn: 'AS14061', timeMs: 0 }, // lone host, different ASN → not a campaign
  ];
  const c = clusterCampaigns(events);
  assert.equal(c.length, 1);
  assert.equal(c[0].size, 3);
  assert.deepEqual(c[0].asns, ['AS9009']);
  assert.deepEqual(c[0].techniques.sort(), ['T1110', 'T1190']);
  assert.equal(c[0].spanDays, 5);
});

test('clusterCampaigns bridges hosts via a shared malware family across ASNs', () => {
  const events = [
    { ip: '2.0.0.1', asn: 'AS1', malware: 'DarkGate', timeMs: 0 },
    { ip: '2.0.0.2', asn: 'AS2', malware: 'DarkGate', timeMs: DAY }, // different ASN, same malware → same campaign
    { ip: '2.0.0.3', asn: 'AS2', timeMs: DAY }, // joins via AS2
  ];
  const c = clusterCampaigns(events);
  assert.equal(c.length, 1);
  assert.equal(c[0].size, 3);
  assert.deepEqual(c[0].asns.sort(), ['AS1', 'AS2']);
  assert.deepEqual(c[0].malware, ['DarkGate']);
});

test('technique overlap alone does NOT cluster (avoids merging unrelated activity)', () => {
  const events = [
    { ip: '3.0.0.1', asn: 'AS1', technique: { id: 'T1110' }, timeMs: 0 },
    { ip: '3.0.0.2', asn: 'AS2', technique: { id: 'T1110' }, timeMs: 0 }, // same technique, no shared infra
  ];
  assert.deepEqual(clusterCampaigns(events), []); // two lone hosts, not a campaign
});

test('clusterCampaigns ranks by size and is deterministic', () => {
  const events = [
    { ip: 'a1', asn: 'ASbig' }, { ip: 'a2', asn: 'ASbig' }, { ip: 'a3', asn: 'ASbig' },
    { ip: 'b1', asn: 'ASsmall' }, { ip: 'b2', asn: 'ASsmall' },
  ];
  const c1 = clusterCampaigns(events);
  const c2 = clusterCampaigns(events);
  assert.equal(c1.length, 2);
  assert.equal(c1[0].size, 3); // bigger campaign first
  assert.deepEqual(c1.map((x) => x.id), c2.map((x) => x.id)); // deterministic ids
});

test('clusterCampaigns degrades and respects minIps', () => {
  assert.deepEqual(clusterCampaigns(), []);
  assert.deepEqual(clusterCampaigns([{ ip: 'x', asn: 'AS1' }]), []); // single IP is not a campaign
  assert.equal(clusterCampaigns([{ ip: 'x', asn: 'AS1' }, { ip: 'y', asn: 'AS1' }], { minIps: 2 }).length, 1);
});

test('campaignLabel reads as a compact summary', () => {
  const [c] = clusterCampaigns([
    { ip: '1', asn: 'AS9009', technique: { id: 'T1110' }, timeMs: 0 },
    { ip: '2', asn: 'AS9009', technique: { id: 'T1190' }, timeMs: 17 * DAY },
  ]);
  assert.match(campaignLabel(c), /^A-\d{3} · 2 IPs · 1 ASN · 2 techniques · 17d$/);
});
