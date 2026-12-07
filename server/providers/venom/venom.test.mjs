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
  const body = await svc.get();
  assert.equal(body.status, 'stale');
  assert.equal(body.entries.length, 2);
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
