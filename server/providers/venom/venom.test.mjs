import test from 'node:test';
import assert from 'node:assert/strict';
import { createVenomService, createVenomMiddleware, parseCountriesParam } from './venom.js';

const CSV = [
  'ip,asn,as_org,country,first_seen,last_seen,services,tags,cves,kev,attack,sensors,networks,hits,confidence',
  '1.1.1.10,4134,China Telecom,CN,2026-12-01T04:00:00Z,2026-12-06T10:00:00Z,https,web-exploit,CVE-2024-3400,true,T1190,5,3,40,90',
  '2.2.2.20,16276,OVH,FR,2026-12-02T00:00:00Z,2026-12-05T00:00:00Z,https,web-exploit,CVE-2024-3400;CVE-2024-6387,true,T1190,3,2,10,70',
].join('\n');

function fakeFetch(routes, calls = []) {
  return async (url) => {
    calls.push(url);
    for (const [match, reply] of routes) {
      if (url.includes(match)) {
        const r = typeof reply === 'function' ? reply(url) : reply;
        if (r instanceof Error) throw r;
        const body = typeof r === 'string' ? r : JSON.stringify(r);
        return { ok: true, status: 200, text: async () => body };
      }
    }
    return { ok: false, status: 404, text: async () => '' };
  };
}

const ROUTES = [
  ['offseq.com', CSV],
  ['known_exploited_vulnerabilities', { vulnerabilities: [{ cveID: 'CVE-2024-3400', dateAdded: '2024-04-12', vulnerabilityName: 'PAN-OS', knownRansomwareCampaignUse: 'Known' }] }],
  ['api.first.org', { data: [{ cve: 'CVE-2024-3400', epss: '0.97', percentile: '0.999' }] }],
  ['search/repositories', (u) => ({ items: u.includes('CVE-2024-3400') ? [{ name: 'CVE-2024-3400-poc', full_name: 'a/x', created_at: '2024-04-16T00:00:00Z', stargazers_count: 9 }] : [] })],
  ['/advisories?', (u) => (u.includes('CVE-2024-3400') ? [{ published_at: '2024-04-12T00:00:00Z' }] : [])],
];

test('parseCountriesParam: ISO2 list or null', () => {
  assert.deepEqual(parseCountriesParam('us, ca,xx1,FR,us'), ['US', 'CA', 'FR']);
  assert.equal(parseCountriesParam(''), null);
  assert.equal(parseCountriesParam('<script>'), null);
});

test('service builds the arsenal end-to-end from the feeds', async () => {
  const svc = createVenomService({ fetchImpl: fakeFetch(ROUTES), envSource: {}, clock: () => Date.parse('2026-12-07T12:00:00Z') });
  const body = await svc.get();
  assert.equal(body.status, 'ok');
  assert.equal(body.entries[0].cve, 'CVE-2024-3400');
  assert.equal(body.entries[0].shooters, 2);
  assert.equal(body.entries[0].kev.ransomware, true);
  assert.equal(body.entries[0].epss.score, 0.97);
  assert.equal(body.entries[0].poc.count, 1);
  assert.equal(body.entries[0].clock.daysToPoc, 4);
  assert.equal(body.feeds.vulncheck.status, 'key-required', 'no key → said so, no request made');
  assert.equal(body.entries[1].poc.checked, true);
  assert.equal(body.entries[1].poc.count, 0);
  assert.ok(body.honesty.includes('country-level'));
});

test('region filter: France only', async () => {
  const svc = createVenomService({ fetchImpl: fakeFetch(ROUTES), envSource: {}, clock: () => 0 });
  const body = await svc.get({ countries: ['FR'] });
  assert.deepEqual(body.entries.map((e) => [e.cve, e.shooters]), [['CVE-2024-3400', 1], ['CVE-2024-6387', 1]]);
  assert.deepEqual(body.region.countries, ['FR']);
});

test('honest degradation: KEV and GitHub down still serve the honeypot ranking', async () => {
  const routes = [['offseq.com', CSV], ['known_exploited', new Error('down')], ['api.github.com', new Error('down')], ['api.first.org', new Error('down')]];
  const svc = createVenomService({ fetchImpl: fakeFetch(routes), envSource: {}, clock: () => 0 });
  const body = await svc.get();
  assert.equal(body.entries.length, 2);
  assert.equal(body.entries[0].kev.listed, false);
  assert.equal(body.entries[0].epss, null);
  assert.equal(body.entries[0].poc.checked, false, 'failed lookups stay unknown, never "no PoC"');
  assert.equal(body.feeds.kev.status, 'error');
  assert.ok(body.errors.length >= 2);
});

test('a dead honeypot feed after a good one serves the last good data as stale', async () => {
  let t = 0;
  let mirageUp = true;
  const routes = [['offseq.com', () => (mirageUp ? CSV : new Error('down'))], ...ROUTES.slice(1)];
  const svc = createVenomService({ fetchImpl: fakeFetch(routes), envSource: {}, clock: () => t });
  assert.equal((await svc.get()).status, 'ok');
  mirageUp = false;
  t += 2 * 3_600_000;
  // an old snapshot is served at once while the refresh runs in the background
  const quick = await svc.get();
  assert.equal(quick.status, 'ok');
  assert.equal(quick.snapshot.refreshing, true);
  await svc.refresh();
  const body = await svc.get();
  assert.equal(body.status, 'stale');
  assert.equal(body.entries.length, 2);
  assert.equal(body.snapshot.refreshing, false);
});

test('GitHub lookups are budgeted per refresh and cached', async () => {
  const many = ['ip,asn,as_org,country,first_seen,last_seen,services,tags,cves,kev,attack,sensors,networks,hits,confidence'];
  for (let i = 0; i < 12; i++) many.push(`9.9.9.${i},1,X,US,2026-12-01T00:00:00Z,2026-12-02T00:00:00Z,http,,CVE-2025-100${i},false,T1190,1,1,1,50`);
  const calls = [];
  const svc = createVenomService({ fetchImpl: fakeFetch([['offseq.com', many.join('\n')], ...ROUTES.slice(1)], calls), envSource: {}, clock: () => 0 });
  const body = await svc.get();
  assert.equal(calls.filter((u) => u.includes('search/repositories')).length, 6, 'keyless budget');
  assert.equal(body.feeds.poc.checked, 6);
  assert.equal(body.entries.filter((e) => !e.poc.checked).length, 6, 'the rest are honestly unknown');
});

test('middleware: GET /arsenal works, others 404/405', async () => {
  const mw = createVenomMiddleware({ fetchImpl: fakeFetch(ROUTES), envSource: {}, clock: () => 0 });
  const call = (method, url) =>
    new Promise((resolve) => {
      const res = { headersSent: false, writeHead(s) { this.s = s; }, end(b) { resolve({ status: this.s, body: JSON.parse(b) }); } };
      mw({ method, url }, res);
    });
  assert.equal((await call('GET', '/arsenal?countries=CN')).body.entries[0].shooters, 1);
  assert.equal((await call('GET', '/nope')).status, 404);
  assert.equal((await call('POST', '/arsenal')).status, 405);
});

test('milestone feeds: Exploit-DB, Nuclei and Metasploit land on the clock with commit dates', async () => {
  const routes = [
    ...ROUTES,
    ['files_exploits.csv', 'id,file,description,date_published,author,type,platform,port,date_added,date_updated,verified,codes\n51199,x,PAN-OS RCE,2024-04-17,a,remote,hardware,,2024-04-17,2024-04-17,1,CVE-2024-3400\n'],
    ['nuclei-templates/main/cves.json', '{"ID":"CVE-2024-3400","Info":{"Name":"PAN-OS","Severity":"critical"},"file_path":"http/cves/2024/CVE-2024-3400.yaml"}\n{"ID":"CVE-2024-6387","Info":{"Name":"regreSSHion","Severity":"high"},"file_path":"network/cves/2024/CVE-2024-6387.yaml"}'],
    ['modules_metadata_base.json', { m: { fullname: 'exploit/linux/http/panos_telemetry_cmd_exec', type: 'exploit', rank: 600, path: '/modules/exploits/linux/http/panos_telemetry_cmd_exec.rb', references: ['CVE-2024-3400'] } }],
    ['nuclei-templates/commits', (u) => (u.includes('CVE-2024-3400') ? [{ commit: { author: { date: '2024-04-20T00:00:00Z' } } }, { commit: { author: { date: '2024-04-16T00:00:00Z' } } }] : new Error('HTTP 403'))],
    ['metasploit-framework/commits', [{ commit: { author: { date: '2024-04-17T00:00:00Z' } } }]],
  ];
  const svc = createVenomService({ fetchImpl: fakeFetch(routes), envSource: {}, clock: () => Date.parse('2026-12-07T12:00:00Z') });
  const body = await svc.get();
  const pan = body.entries.find((e) => e.cve === 'CVE-2024-3400');
  assert.equal(pan.exploitdb.status, 'present');
  assert.equal(pan.nuclei.date, '2024-04-16');
  assert.equal(pan.metasploit.date, '2024-04-17');
  assert.equal(pan.metasploit.modules[0].rank, 'excellent');
  assert.deepEqual(pan.clock.steps.map((s) => s.id), ['disclosed', 'kev', 'poc', 'nuclei', 'exploitdb', 'metasploit', 'honeypot']);
  const ssh = body.entries.find((e) => e.cve === 'CVE-2024-6387');
  assert.equal(ssh.nuclei.status, 'present');
  assert.ok(ssh.clock.undated.some((u) => u.id === 'nuclei'), 'commit lookup failed → undated, not invented');
  assert.equal(ssh.metasploit.status, 'absent');
  assert.equal(body.summary.withNucleiTemplate, 2);
  assert.equal(body.feeds.nuclei.datesStatus, 'partial');
});

test('milestone feeds down → milestones are "unknown", never "absent"', async () => {
  const svc = createVenomService({ fetchImpl: fakeFetch(ROUTES), envSource: {}, clock: () => 0 });
  const e = (await svc.get()).entries[0];
  assert.equal(e.exploitdb.status, 'unknown');
  assert.equal(e.nuclei.status, 'unknown');
  assert.equal(e.metasploit.status, 'unknown');
  assert.equal(e.armed, false);
});

test('evidence contract: schemaVersion, timeline, whyHot, signals, health', async () => {
  const svc = createVenomService({ fetchImpl: fakeFetch(ROUTES), envSource: {}, clock: () => Date.parse('2026-12-07T12:00:00Z') });
  const body = await svc.get();
  assert.equal(body.schemaVersion, '1.0');
  assert.equal(body.observationWindow.days, 7);
  const e = body.entries[0];
  const tl = Object.fromEntries(e.timeline.map((t) => [t.id, t]));
  assert.equal(tl.honeypot.state, 'found');
  assert.equal(tl.honeypot.evidenceClass, 'observed');
  assert.equal(tl.kev.state, 'found');
  assert.equal(tl.vulncheck.state, 'not_configured');
  // milestone sources not routed in this fixture → down → "error", never "not_found"
  assert.equal(tl.nuclei.state, 'error');
  assert.ok(e.whyHot.some((r) => r.signal === 'confirmed_exploitation'));
  assert.equal(e.signals.observedPressure.shooters, 2);
  assert.equal(body.health.feeds.mirage.health, 'fresh');
  assert.equal(body.health.feeds.vulncheck.health, 'not_configured');
  assert.equal(body.health.feeds.nuclei.health, 'down');
  assert.equal(body.dataQuality.partialResults, true);
  assert.ok(body.dataQuality.degradedFeeds.includes('exploitdb'));
  assert.ok(body.health.feeds.mirage.lastSuccess.startsWith('2026-12-07'));
});

test('KEV down: entry not in KEV reads "error", not "not in KEV"', async () => {
  const routes = [['offseq.com', CSV], ['known_exploited', new Error('down')]];
  const svc = createVenomService({ fetchImpl: fakeFetch(routes), envSource: {}, clock: () => 0 });
  const body = await svc.get();
  const tl = Object.fromEntries(body.entries[0].timeline.map((t) => [t.id, t]));
  assert.equal(tl.kev.state, 'error');
  assert.equal(body.health.feeds.kev.health, 'down');
});

test('history: momentum needs a week of memory, then compares windows', async () => {
  const { createArsenalHistory } = await import('./history.js');
  let t = Date.parse('2026-11-30T12:00:00Z');
  const files = new Map();
  const mkHist = () => createArsenalHistory({ path: 'h.json', now: () => t, readFile: (p) => files.get(p) || '', writeFile: (p, v) => files.set(p, v) });
  let csv = CSV;
  const routes = [['offseq.com', () => csv], ...ROUTES.slice(1)];
  const svc1 = createVenomService({ fetchImpl: fakeFetch(routes), envSource: {}, clock: () => t, history: mkHist() });
  const first = await svc1.get();
  assert.equal(first.entries[0].momentum.state, 'insufficient_history');
  assert.equal(first.snapshot.historyDays, 1);
  // a week later, with more shooters; history survives a restart via the file
  t += 7 * 86_400_000;
  csv = CSV + '\n3.3.3.30,1,X,DE,2026-12-06T00:00:00Z,2026-12-07T00:00:00Z,https,web-exploit,CVE-2024-3400,true,T1190,1,1,5,60';
  const svc2 = createVenomService({ fetchImpl: fakeFetch(routes), envSource: {}, clock: () => t, history: mkHist() });
  const body = await svc2.get();
  const m = body.entries[0].momentum;
  assert.equal(m.state, 'rising');
  assert.equal(m.current, 3);
  assert.equal(m.previous, 2);
  assert.equal(m.scope, 'world');
  assert.ok(body.entries[0].whyHot.some((r) => r.signal === 'momentum'));
  assert.equal(body.entries[0].trend.length, 30);
  assert.equal(body.entries[0].trend.at(-1).shooters, 3);
});

test('nuclei landing dates come from git history; API lookups only fill gaps', async () => {
  const NUC = [
    JSON.stringify({ ID: 'CVE-2024-3400', Info: { Severity: 'critical' }, file_path: 'http/cves/2024/CVE-2024-3400.yaml' }),
    JSON.stringify({ ID: 'CVE-2024-6387', Info: { Severity: 'high' }, file_path: 'network/cves/2024/CVE-2024-6387.yaml' }),
  ].join('\n');
  const calls = [];
  const routes = [...ROUTES, ['cves.json', NUC]];
  const svc = createVenomService({
    fetchImpl: fakeFetch(routes, calls),
    envSource: {},
    clock: () => Date.parse('2026-12-07T12:00:00Z'),
    nucleiHistory: async () => '@2024-04-16\nhttp/cves/2024/CVE-2024-3400.yaml\n',
  });
  const body = await svc.get();
  const e = body.entries.find((x) => x.cve === 'CVE-2024-3400');
  assert.equal(e.nuclei.date, '2024-04-16');
  assert.equal(body.feeds.nuclei.historyStatus, 'ok');
  const commitCalls = calls.filter((u) => u.includes('/commits?'));
  assert.ok(commitCalls.every((u) => !u.includes('CVE-2024-3400')), 'no API call for a CVE git already dated');
});

test('git history failing falls back to per-CVE lookups and says so', async () => {
  const svc = createVenomService({
    fetchImpl: fakeFetch(ROUTES),
    envSource: {},
    clock: () => 0,
    nucleiHistory: async () => {
      throw new Error('git: not found');
    },
  });
  const body = await svc.get();
  assert.equal(body.feeds.nuclei.historyStatus, 'error');
  assert.ok(body.errors.some((x) => x.includes('using per-CVE lookups')));
  assert.equal(body.entries.length, 2);
});

test('parseStackParam + confidence in the response', async () => {
  const { parseStackParam } = await import('./venom.js');
  assert.deepEqual(parseStackParam('Palo Alto, fortinet,,<x>'), ['palo alto', 'fortinet']);
  assert.equal(parseStackParam(''), null);
  const svc = createVenomService({ fetchImpl: fakeFetch(ROUTES), envSource: {}, clock: () => Date.parse('2026-12-07T12:00:00Z') });
  const body = await svc.get({ stack: ['pan-os'] });
  assert.equal(body.entries[0].confidence.relevance.level, 'high');
  assert.ok(['act', 'monitor', 'file'].includes(body.entries[0].confidence.action));
});

test('CVE List records feed prioritization; 404 means "no record", not an error', async () => {
  const { readFileSync } = await import('node:fs');
  const rec = readFileSync(new URL('./fixtures/CVE-2024-3400.json', import.meta.url), 'utf8');
  const routes = [...ROUTES, ['cvelistV5/main/cves/2024/3xxx/CVE-2024-3400.json', rec]];
  const svc = createVenomService({ fetchImpl: fakeFetch(routes), envSource: {}, clock: () => Date.parse('2026-12-07T12:00:00Z') });
  const body = await svc.get();
  const a = body.entries.find((e) => e.cve === 'CVE-2024-3400');
  const b = body.entries.find((e) => e.cve === 'CVE-2024-6387');
  assert.equal(a.cveRecord.cvss.score, 10);
  assert.equal(a.priority.severityLikelihood.quadrant, 'severe_and_likely');
  assert.equal(a.product, 'PAN-OS');
  assert.equal(b.cveRecord, null, '404 → no record');
  assert.equal(body.feeds.cverecord.status, 'ok');
});

test('research scanners are counted separately, not as shooters', async () => {
  const svc = createVenomService({
    fetchImpl: fakeFetch(ROUTES),
    envSource: {},
    clock: () => Date.parse('2026-12-07T12:00:00Z'),
    scannerLists: async () => [{ name: 'Example research scanner', list: ['2.2.2.0/24'] }],
  });
  const body = await svc.get();
  const a = body.entries.find((e) => e.cve === 'CVE-2024-3400');
  assert.equal(a.shooters, 1, 'the 2.2.2.20 scanner is no longer a shooter');
  assert.equal(a.researchScanners.count, 1);
  assert.equal(a.researchScanners.lists[0][0], 'Example research scanner');
  assert.equal(body.entries.some((e) => e.cve === 'CVE-2024-6387'), false, 'a CVE fired only by a scanner is not "in use"');
  assert.equal(body.summary.researchScanners, 1);
  assert.equal(body.scannerFilter.lists, 1);
});

test('ATT&CK heat map + hunt starters in the response', async () => {
  const { readFileSync } = await import('node:fs');
  const mini = readFileSync(new URL('./fixtures/attack-mini.json', import.meta.url), 'utf8');
  const routes = [...ROUTES, ['attack-stix-data', mini]];
  const svc = createVenomService({ fetchImpl: fakeFetch(routes), envSource: {}, clock: () => Date.parse('2026-12-07T12:00:00Z') });
  const body = await svc.get();
  assert.ok(body.attackHeatMap.columns.some((c) => c.tactic === 'initial-access'));
  assert.equal(body.entries[0].hunt.technique.id, 'T1190');
  assert.equal(body.pyramidOfPain.length, 6);
  const down = await createVenomService({ fetchImpl: fakeFetch(ROUTES), envSource: {}, clock: () => 0 }).get();
  assert.equal(down.attackHeatMap, null, 'no catalog → no heat map, never a fake one');
  assert.equal(down.entries[0].hunt, null);
});

test('OT lens: ICS advisories fetched incrementally, cached, linked to entries', async () => {
  const { readFileSync } = await import('node:fs');
  const adv = readFileSync(new URL('./fixtures/icsa-sample.json', import.meta.url), 'utf8');
  const changes = '"2026/icsma-26-335-02.json","2026-12-01T06:00:00Z"\n"2019/icsa-19-001-01.json","2019-01-01T00:00:00Z"';
  const calls = [];
  const routes = [...ROUTES, ['CSAF/develop/csaf_files/OT/white/changes.csv', changes], ['icsma-26-335-02.json', adv]];
  let saved = null;
  const cache = { read: () => saved, write: (o) => (saved = o) };
  const mk = () => createVenomService({ fetchImpl: fakeFetch(routes, calls), envSource: {}, clock: () => Date.parse('2026-12-07T12:00:00Z'), icsCache: cache });
  const body = await mk().get();
  assert.equal(body.ot.advisories, 1, 'only the last two years');
  assert.ok(body.ot.cvesInUse.includes('CVE-2024-3400'));
  assert.equal(body.entries[0].ics[0].id, 'ICSMA-26-335-02');
  assert.ok(calls.every((u) => !u.includes('icsa-19-')), 'old advisories are never fetched');
  // a restart reuses the cache: no advisory refetch
  calls.length = 0;
  const again = await mk().get();
  assert.equal(again.ot.advisories, 1);
  assert.equal(calls.filter((u) => u.includes('icsma-26-335-02.json')).length, 0);
});

test('C2 dossiers: feeds load, ThreatFox is key-required, honeypot overlap counts', async () => {
  const feodo = [{ ip_address: '1.1.1.10', port: 443, country: 'CN', malware: 'QakBot', last_online: '2026-12-06' }];
  const routes = [...ROUTES, ['feodotracker', feodo], ['sslbl.abuse.ch', '# x\n2026-12-01,1.1.1.10,443\n'], ['C2IntelFeeds', '#ip,ioc\n9.9.9.9,Possible Cobalt Strike C2 IP\n']];
  const svc = createVenomService({ fetchImpl: fakeFetch(routes), envSource: {}, clock: () => Date.parse('2026-12-07T12:00:00Z') });
  const body = await svc.get();
  const c2 = body.c2Dossiers;
  assert.equal(c2.feeds.threatfox.status, 'key-required');
  assert.equal(c2.feeds.feodo.status, 'ok');
  assert.equal(c2.overlaps, 1);
  assert.equal(c2.dossiers[0].family, 'QakBot');
  assert.equal(c2.dossiers[0].corroborated, 1);
  assert.equal(c2.dossiers[0].vertices.adversary.attribution, 'unattributed');
  // globe payload: QakBot at the CN centroid; the country-less Cobalt Strike
  // server (geo lookup unreachable here) is counted unplaced, never guessed
  const g = body.globe;
  assert.equal(g.counts.c2Servers, 2);
  const qb = g.c2Nodes.find((n) => n.family === 'QakBot');
  assert.equal(qb.country, 'CN');
  assert.equal(qb.precision, 'country');
  assert.equal(g.unplaced.c2, 1);
  assert.ok(Array.isArray(g.strikes) && Array.isArray(g.drops));
});
