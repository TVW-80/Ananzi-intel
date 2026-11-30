import test from 'node:test';
import assert from 'node:assert/strict';
import {
  emptyStore, recordSighting, repeatOffender, pruneHistory, computeTrends, createHistoryStore, threatScore,
} from './attacker-history.js';

const DAY = 86_400_000;
const t = (iso) => Date.parse(`${iso}T12:00:00Z`);

test('recordSighting folds sightings into one per-IP aggregate, deduping days', () => {
  const s = emptyStore();
  recordSighting(s, '1.2.3.4', { sources: ['CINS'], country: 'RU', techniques: ['T1110'] }, t('2026-10-01'));
  recordSighting(s, '1.2.3.4', { sources: ['CINS', 'Mirage'], confidence: 80 }, t('2026-10-01')); // same day
  recordSighting(s, '1.2.3.4', { sources: ['Mirage'], techniques: ['T1190'], confidence: 90 }, t('2026-11-01'));
  const e = s.ips['1.2.3.4'];
  assert.equal(e.count, 3);
  assert.deepEqual(e.days, ['2026-10-01', '2026-11-01']); // one entry per distinct day
  assert.deepEqual(e.sources.sort(), ['CINS', 'Mirage']);
  assert.deepEqual(e.techniques.sort(), ['T1110', 'T1190']);
  assert.equal(e.maxConfidence, 90);
  assert.equal(e.first, '2026-10-01');
  assert.equal(e.last, '2026-11-01');
  assert.equal(recordSighting(s, '', {}, t('2026-11-01')), s); // empty ip is a no-op
});

test('repeatOffender needs multiple days across a span; persistent marks the long haul', () => {
  const one = { first: '2026-11-01', last: '2026-11-01', days: ['2026-11-01'] };
  assert.equal(repeatOffender(one), null); // a single day is not a repeat offender
  const recurring = { first: '2026-10-01', last: '2026-11-05', days: ['2026-10-01', '2026-10-20', '2026-11-05'], count: 9 };
  const ro = repeatOffender(recurring);
  assert.equal(ro.days, 3);
  assert.equal(ro.spanDays, 35);
  assert.equal(ro.persistent, true); // span >= 30
  // two days but only a 3-day span → not yet a repeat offender (minSpanDays 7)
  assert.equal(repeatOffender({ first: '2026-11-01', last: '2026-11-04', days: ['2026-11-01', '2026-11-04'] }), null);
});

test('pruneHistory drops IPs not seen within the retention window', () => {
  const s = emptyStore();
  s.ips.old = { first: '2026-01-01', last: '2026-01-02', days: ['2026-01-02'] };
  s.ips.fresh = { first: '2026-11-20', last: '2026-11-28', days: ['2026-11-28'] };
  pruneHistory(s, { now: t('2026-11-29'), retentionDays: 90 });
  assert.equal(s.ips.old, undefined);
  assert.ok(s.ips.fresh);
});

test('computeTrends reports per-day uniques, repeat offenders and tallies over the window', () => {
  const s = emptyStore();
  // a persistent offender seen on 3 days, and a one-off
  recordSighting(s, '9.9.9.9', { country: 'CN', techniques: ['T1190'] }, t('2026-11-01'));
  recordSighting(s, '9.9.9.9', { country: 'CN' }, t('2026-11-15'));
  recordSighting(s, '9.9.9.9', { country: 'CN' }, t('2026-11-29'));
  recordSighting(s, '8.8.8.8', { country: 'US' }, t('2026-11-29'));
  const tr = computeTrends(s, { now: t('2026-11-29'), windowDays: 30 });
  assert.equal(tr.tracked, 2);
  assert.equal(tr.repeatCount, 1);
  assert.equal(tr.repeatOffenders[0].ip, '9.9.9.9');
  assert.equal(tr.repeatOffenders[0].days, 3);
  const nov29 = tr.perDay.find((d) => d.date === '2026-11-29');
  assert.equal(nov29.uniqueIps, 2); // both IPs seen that day
  assert.equal(nov29.newIps, 1); // only 8.8.8.8 is first-seen that day
  assert.deepEqual(tr.byCountry[0], { key: 'CN', count: 1 });
});

test('threatScore rewards corroboration and persistence, floors thin one-offs', () => {
  // a thin, single-source, single-day IP scores near zero
  const thin = { sources: ['CINS'], techniques: [], maxConfidence: 0, infra: '', first: '2026-11-29', last: '2026-11-29', days: ['2026-11-29'] };
  assert.ok(threatScore(thin) <= 5);
  // a persistent, multi-source, honeypot-verified actor on hosting infra scores high
  const bad = {
    sources: ['CINS', 'OffSeq Mirage (honeypot)', 'TweetFeed', 'DigitalSide', 'Emerging Threats', 'IPsum'],
    techniques: ['T1110', 'T1190', 'T1046', 'T1021', 'T1595'],
    maxConfidence: 95, infra: 'hosting',
    first: '2026-10-01', last: '2026-11-29', days: ['2026-10-01', '2026-10-15', '2026-11-01', '2026-11-20', '2026-11-29'],
  };
  const s = threatScore(bad);
  assert.ok(s >= 85, `expected a high score, got ${s}`);
  assert.ok(s <= 100);
  assert.ok(threatScore(bad) > threatScore(thin));
  assert.equal(threatScore(null), 0);
});

test('recordSighting captures network identity and computeTrends ranks worst networks', () => {
  const s = emptyStore();
  const asn = 'AS9009 M247';
  // three IPs on one bad ASN, each a repeat offender; one IP on a quieter ASN
  for (const ip of ['1.1.1.1', '1.1.1.2', '1.1.1.3']) {
    recordSighting(s, ip, { sources: ['CINS', 'Mirage'], country: 'RU', asn, asname: 'M247', confidence: 80 }, t('2026-10-01'));
    recordSighting(s, ip, { sources: ['TweetFeed'], asn, asname: 'M247' }, t('2026-11-20'));
  }
  recordSighting(s, '2.2.2.2', { sources: ['CINS'], asn: 'AS14061 DigitalOcean', asname: 'DigitalOcean' }, t('2026-11-29'));
  assert.equal(s.ips['1.1.1.1'].asn, asn);
  assert.equal(s.ips['1.1.1.1'].asname, 'M247');
  const tr = computeTrends(s, { now: t('2026-11-29'), windowDays: 90 });
  assert.ok(Array.isArray(tr.worstNetworks));
  assert.equal(tr.worstNetworks[0].asn, asn); // the ASN hosting the most attacker IPs leads
  assert.equal(tr.worstNetworks[0].ipCount, 3);
  assert.ok(tr.worstNetworks[0].maxScore >= tr.worstNetworks[0].avgScore);
  // repeat offenders now carry a sortable score, sorted high-first
  assert.ok(tr.repeatOffenders.length >= 1);
  assert.equal(typeof tr.repeatOffenders[0].score, 'number');
  for (let i = 1; i < tr.repeatOffenders.length; i += 1) {
    assert.ok(tr.repeatOffenders[i - 1].score >= tr.repeatOffenders[i].score);
  }
});

test('createHistoryStore loads, records, flags and saves through injected I/O', () => {
  let saved = null;
  const now = t('2026-11-29');
  const seed = JSON.stringify({ version: 1, ips: { '5.5.5.5': { first: '2026-10-01', last: '2026-11-25', days: ['2026-10-01', '2026-11-10', '2026-11-25'], count: 5, sources: ['CINS'], countries: ['RU'], techniques: [], maxConfidence: 0, infra: '' } } });
  const store = createHistoryStore({ path: '/x.json', now: () => now, readFile: () => seed, writeFile: (_p, txt) => { saved = txt; } });
  // the seeded IP is already a persistent repeat offender
  assert.equal(store.offender('5.5.5.5').persistent, true);
  assert.equal(store.profile('5.5.5.5').count, 5);
  store.record('5.5.5.5', { sources: ['Mirage'] });
  assert.ok(store.save()); // dirty → persisted
  assert.match(saved, /Mirage/);
  // a brand-new IP is tracked but not yet a repeat offender
  store.record('1.1.1.1', {});
  assert.equal(store.offender('1.1.1.1'), null);
});
