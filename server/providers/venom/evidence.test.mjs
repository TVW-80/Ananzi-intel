import test from 'node:test';
import assert from 'node:assert/strict';
import {
  SCHEMA_VERSION,
  STATES,
  lookupState,
  milestoneLink,
  buildTimeline,
  whyHot,
  signalStack,
  providerHealth,
} from './evidence.js';
import { CLOCK_MILESTONES, weaponizationClock } from './arsenal.js';

const NOW = Date.parse('2026-12-07T12:00:00Z');

function entry(over = {}) {
  const base = {
    cve: 'CVE-2024-3400',
    shooters: 12,
    hits: 340,
    countries: [
      ['CN', 5],
      ['US', 4],
    ],
    asns: [['4134', 5]],
    honeypot: { firstSeen: '2026-12-06', lastSeen: '2026-12-07' },
    kev: { listed: true, dateAdded: '2026-12-01', ransomware: true },
    vulncheck: null,
    ransomware: true,
    epss: { score: 0.97, percentile: 0.999 },
    poc: {
      checked: true,
      count: 3,
      firstCreated: '2026-11-20',
      top: [{ url: 'https://github.com/a/x' }],
    },
    exploitdb: { status: 'absent', date: '', count: 0, items: [] },
    nuclei: {
      status: 'present',
      date: '2026-11-28',
      severity: 'critical',
      path: 'http/cves/2024/CVE-2024-3400.yaml',
    },
    metasploit: { status: 'present', date: '', modules: [] },
    ...over,
  };
  base.clock = weaponizationClock({
    disclosed: '2026-11-18',
    pocFirst: base.poc.firstCreated,
    pocChecked: base.poc.checked,
    exploitdb: base.exploitdb,
    nuclei: base.nuclei,
    metasploit: base.metasploit,
    kevAdded: base.kev.listed ? base.kev.dateAdded : '',
    honeypotFirst: base.honeypot.firstSeen,
  });
  return base;
}

const ALL_OK = {
  ghsa: 'ok',
  poc: 'ok',
  exploitdb: 'ok',
  nuclei: 'ok',
  metasploit: 'ok',
  vulncheck: 'key-required',
  kev: 'ok',
  mirage: 'ok',
};

test('schema version is set', () => {
  assert.match(SCHEMA_VERSION, /^\d+\.\d+$/);
});

test('lookupState never turns a missing lookup into "not_found"', () => {
  assert.equal(lookupState('present', 'ok').state, STATES.found);
  assert.equal(lookupState('absent', 'ok').state, STATES.not_found);
  assert.equal(lookupState('unknown', 'ok').state, STATES.pending);
  assert.equal(lookupState('unknown', 'partial').state, STATES.pending);
  assert.equal(lookupState('unknown', 'error').state, STATES.error);
  assert.equal(
    lookupState('unknown', 'key-required').state,
    STATES.not_configured,
  );
  assert.equal(lookupState('unknown', 'weird').state, STATES.unknown);
  assert.equal(lookupState('present', 'stale').freshness, 'stale');
  assert.equal(lookupState('present', 'ok').freshness, 'fresh');
});

test('milestoneLink points at the underlying artifact', () => {
  const e = entry();
  assert.equal(milestoneLink('poc', e), 'https://github.com/a/x');
  assert.equal(
    milestoneLink('nuclei', e),
    'https://github.com/projectdiscovery/nuclei-templates/blob/main/http/cves/2024/CVE-2024-3400.yaml',
  );
  assert.equal(milestoneLink('metasploit', e), null); // no module path known
  assert.match(milestoneLink('kev', e), /cisa\.gov.*CVE-2024-3400/);
  assert.match(milestoneLink('disclosed', e), /github\.com\/advisories/);
});

test('buildTimeline: states, classes, order and links', () => {
  const tl = buildTimeline(entry(), ALL_OK, CLOCK_MILESTONES);
  const by = Object.fromEntries(tl.map((t) => [t.id, t]));
  assert.equal(tl.length, CLOCK_MILESTONES.length);
  // dated events come first, in date order
  const dated = tl.filter((t) => t.date).map((t) => t.date);
  assert.deepEqual(dated, [...dated].sort());
  assert.equal(tl[0].id, 'disclosed');
  assert.equal(by.honeypot.evidenceClass, 'observed');
  assert.equal(by.kev.evidenceClass, 'confirmed');
  assert.equal(by.poc.evidenceClass, 'reported');
  assert.equal(by.exploitdb.state, STATES.not_found);
  assert.equal(by.exploitdb.link, null);
  assert.equal(by.metasploit.state, STATES.found);
  assert.equal(by.metasploit.undated, true);
  assert.equal(by.vulncheck.state, STATES.not_configured);
  assert.ok(by.nuclei.link.includes('nuclei-templates'));
});

test('buildTimeline: a loaded KEV without the CVE is not_found, a down KEV is error', () => {
  const e = entry({ kev: { listed: false } });
  let by = Object.fromEntries(
    buildTimeline(e, ALL_OK, CLOCK_MILESTONES).map((t) => [t.id, t]),
  );
  assert.equal(by.kev.state, STATES.not_found);
  by = Object.fromEntries(
    buildTimeline(e, { ...ALL_OK, kev: 'error' }, CLOCK_MILESTONES).map((t) => [
      t.id,
      t,
    ]),
  );
  assert.equal(by.kev.state, STATES.error);
});

test('buildTimeline: unchecked PoC is pending, not "no PoC"', () => {
  const e = entry({
    poc: { checked: false, count: 0, firstCreated: '', top: [] },
  });
  const by = Object.fromEntries(
    buildTimeline(e, ALL_OK, CLOCK_MILESTONES).map((t) => [t.id, t]),
  );
  assert.equal(by.poc.state, STATES.pending);
});

test('whyHot builds checkable reasons with evidence classes', () => {
  const reasons = whyHot(entry(), { now: NOW });
  const signals = reasons.map((r) => r.signal);
  assert.ok(signals.includes('observed_pressure'));
  assert.ok(signals.includes('new_activity'));
  assert.ok(signals.includes('confirmed_exploitation'));
  assert.ok(signals.includes('forecast_pressure'));
  const kev = reasons.find((r) => r.signal === 'confirmed_exploitation');
  assert.match(kev.text, /added 6 days ago/);
  assert.match(kev.text, /ransomware/);
  const poc = reasons.find((r) => r.text.includes('PoC'));
  assert.equal(poc.evidenceClass, 'reported');
  assert.match(poc.text, /unverified/);
  const lag = reasons.find((r) => r.signal === 'lag');
  assert.equal(lag.evidenceClass, 'inferred');
  assert.match(lag.text, /not proof of cause/);
  const nuc = reasons.find((r) => r.text.startsWith('Nuclei'));
  assert.equal(nuc.recent, true);
  const msf = reasons.find((r) => r.text.startsWith('Metasploit'));
  assert.match(msf.text, /still being looked up/);
});

test('whyHot: no evidence, no reasons', () => {
  assert.deepEqual(whyHot(null), []);
  assert.deepEqual(
    whyHot(
      {
        shooters: 0,
        kev: { listed: false },
        poc: { checked: false },
        clock: {},
      },
      { now: NOW },
    ),
    [],
  );
});

test('signalStack keeps the dimensions separate', () => {
  const s = signalStack(entry());
  assert.equal(s.observedPressure.shooters, 12);
  assert.equal(s.observedPressure.countries, 2);
  assert.deepEqual(s.weaponAvailability.available, [
    'poc',
    'nuclei',
    'metasploit',
  ]);
  assert.equal(s.confirmedExploitation.kev, true);
  assert.equal(s.forecastPressure.horizonDays, 30);
  assert.equal(signalStack(entry({ epss: null })).forecastPressure, null);
});

test('providerHealth: fresh, delayed, down, partial, not_configured', () => {
  const h = providerHealth(
    {
      mirage: {
        label: 'Mirage',
        status: 'ok',
        lastSuccess: '2026-12-07T11:30:00Z',
      },
      kev: { status: 'ok', lastSuccess: '2026-12-06T00:00:00Z' }, // 36h > 2×6h
      exploitdb: { status: 'error', error: 'gitlab.com: HTTP 503' },
      nuclei: { status: 'stale' },
      poc: { status: 'partial', checked: 4, of: 30, keyEnv: 'GITHUB_TOKEN' },
      vulncheck: { status: 'key-required', keyEnv: 'VULNCHECK_API_KEY' },
    },
    { now: NOW },
  );
  assert.equal(h.feeds.mirage.health, 'fresh');
  assert.equal(h.feeds.kev.health, 'delayed');
  assert.equal(h.feeds.exploitdb.health, 'down');
  assert.equal(h.feeds.exploitdb.error, 'gitlab.com: HTTP 503');
  assert.equal(h.feeds.nuclei.health, 'delayed');
  assert.equal(h.feeds.poc.health, 'partial');
  assert.deepEqual(h.feeds.poc.coverage, { checked: 4, of: 30 });
  assert.equal(h.feeds.vulncheck.health, 'not_configured');
  assert.equal(h.degraded, 4);
  assert.equal(h.partialResults, true);
  assert.equal(
    providerHealth({ mirage: { status: 'ok' } }, { now: NOW }).partialResults,
    false,
  );
});

test('timeline carries Kill Chain phase and ATT&CK technique', async () => {
  const { CLOCK_TECHNIQUES } = await import('./evidence.js');
  const e = entry({ techniques: [['T1190', 4]] });
  const by = Object.fromEntries(buildTimeline(e, ALL_OK, CLOCK_MILESTONES).map((t) => [t.id, t]));
  assert.equal(by.nuclei.killChain, 'Weaponization');
  assert.equal(by.nuclei.attack, 'T1595.002');
  assert.equal(by.honeypot.killChain, 'Exploitation');
  assert.equal(by.honeypot.attack, 'T1190');
  assert.equal(by.disclosed.killChain, null);
  for (const t of Object.keys(CLOCK_TECHNIQUES)) assert.match(t, /^T\d{4}/);
  const e2 = entry({ techniques: [['T1059.004', 9]] });
  assert.equal(buildTimeline(e2, ALL_OK, CLOCK_MILESTONES).find((t) => t.id === 'honeypot').attack, 'T1059.004');
});

test('assessConfidence: act / monitor / file across three dimensions', async () => {
  const { assessConfidence } = await import('./evidence.js');
  const e = entry({ honeypot: { firstSeen: '2026-12-06', lastSeen: '2026-12-07' }, vendor: 'Palo Alto Networks', product: 'PAN-OS' });
  const world = assessConfidence(e, { now: NOW });
  assert.equal(world.timeliness.level, 'high');
  assert.equal(world.relevance.level, 'medium');
  assert.equal(world.accuracy.level, 'high');
  assert.equal(world.accuracy.corroboration, 2);
  assert.equal(world.action, 'monitor');
  assert.equal(assessConfidence(e, { now: NOW, region: ['US'] }).action, 'act');
  assert.equal(assessConfidence(e, { now: NOW, stack: ['palo alto'] }).relevance.level, 'high');
  const old = assessConfidence(entry({ honeypot: { lastSeen: '2026-11-01' }, kev: { listed: false } }), { now: NOW, region: ['US'] });
  assert.equal(old.timeliness.level, 'low');
  assert.equal(old.action, 'file');
  const reportedOnly = assessConfidence({ shooters: 0, kev: { listed: false }, vulncheck: { listed: true }, honeypot: {} }, { now: NOW });
  assert.equal(reportedOnly.accuracy.level, 'low');
});

test('prioritization: five criteria and the severity × likelihood quadrant', async () => {
  const { prioritization } = await import('./evidence.js');
  const cvss = { score: 10, severity: 'CRITICAL', vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N', attackVector: 'N', privilegesRequired: 'N', userInteraction: 'N', impact: { confidentiality: 'H', integrity: 'H', availability: 'H' } };
  const p = prioritization(entry({ cveRecord: { cvss, ssvc: { exploitation: 'active', automatable: 'yes', technicalImpact: 'total' }, patch: 'available' } }));
  assert.equal(p.exploitability.level, 'high');
  assert.equal(p.exploitability.automatable, 'yes');
  assert.equal(p.activeExploitation.level, 'yes');
  assert.ok(p.activeExploitation.sources.includes('CISA SSVC: active'));
  assert.equal(p.assetValue.level, 'not_applicable');
  assert.equal(p.impact.level, 'critical');
  assert.equal(p.patch.state, 'available');
  assert.equal(p.severityLikelihood.quadrant, 'severe_and_likely');
  const low = prioritization(entry({ epss: { score: 0.01, percentile: 0.5 }, cveRecord: { cvss: { ...cvss, score: 9.8 }, patch: 'unknown' } }));
  assert.equal(low.severityLikelihood.quadrant, 'severe_but_unlikely');
  const none = prioritization(entry({ cveRecord: undefined, shooters: 0, kev: { listed: false } }));
  assert.equal(none.exploitability.level, 'unknown');
  assert.equal(none.severityLikelihood.quadrant, 'unscored');
  assert.equal(none.patch.state, 'unknown');
});
