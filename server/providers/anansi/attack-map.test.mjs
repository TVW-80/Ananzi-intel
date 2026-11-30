import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildSources,
  buildCertPoints,
  mergeExposure,
  createAttackMapService,
  describeIp,
  normalizeIp,
  normalizeIpInfo,
  normalizeTopIps,
  normalizeTopPorts,
  parseRssItems,
} from './attack-map.js';

test('popups lead with an at-a-glance corroboration line fusing the new signals', () => {
  // scatter: honeypot + ipsum + community fuse into one summary at the top
  const rows = buildScatterSources(
    [{ ip: '9.9.9.9', sources: ['OffSeq Mirage (honeypot)', 'TweetFeed (community)'], ipsum: 6, community: { tag: '#Vidar', user: 'x' }, honeypot: { confidence: 84, sensors: 7, networks: 5, attack: [], services: 'rdp', tags: 'rdp' } }],
    new Map([['9.9.9.9', { lat: 1, lon: 2, city: 'Z', country: 'NL' }]]),
  );
  const glance = rows[0].ips[0].lines[1].text; // right after the header
  assert.match(glance, /At a glance:/);
  assert.match(glance, /honeypot-verified 84\/100/);
  assert.match(glance, /6 blocklists \(heavy\)/);
  assert.match(glance, /community #Vidar/);
  // top-IP popup: ipsum + infra type fuse; only shows with 2+ signals
  const di = describeIp({ ip: '1.2.3.4', ipsum: 3, ipapi: { hosting: true } });
  assert.match(di[1].text, /At a glance: 3 blocklists · datacenter/);
  // a lone signal does not earn the summary line
  assert.doesNotMatch(describeIp({ ip: '5.5.5.5', ipsum: 2 }).map((l) => l.text).join('\n'), /At a glance/);
});

test('popups surface repeat-offender history as a badge and a line', () => {
  const repeat = { days: 4, spanDays: 35, first: '2026-10-20', count: 9, persistent: true };
  const di = describeIp({ ip: '1.2.3.4', ipsum: 3, repeat });
  const text = di.map((l) => l.text).join('\n');
  assert.match(text, /At a glance:.*repeat offender 4d\/35d \(persistent\)/);
  assert.match(text, /Repeat offender — seen on 4 days over 35 days \(persistent\)/);
  // scatter popup too
  const rows = buildScatterSources(
    [{ ip: '9.9.9.9', sources: ['CINS Army'], repeat }],
    new Map([['9.9.9.9', { lat: 1, lon: 2, city: 'Z', country: 'US' }]]),
  );
  assert.ok(rows[0].ips[0].lines.some((l) => /Repeat offender — seen on 4 days/.test(l.text)));
  // no history → no repeat line
  assert.doesNotMatch(describeIp({ ip: '5.5.5.5', ipsum: 2 }).map((l) => l.text).join('\n'), /Repeat offender/);
});

test('describeIp shows the IPsum blocklist count, flagging the heavily-listed tier at >=5', () => {
  const low = describeIp({ ip: '1.2.3.4', ipsum: 3 }).map((l) => l.text).join('\n');
  assert.match(low, /On 3 threat blocklists \(IPsum\)/);
  assert.doesNotMatch(low, /heavily-listed/);
  const heavy = describeIp({ ip: '5.6.7.8', ipsum: 7 }).map((l) => l.text).join('\n');
  assert.match(heavy, /On 7 threat blocklists — heavily-listed offender \(IPsum\)/);
  // absent → no IPsum line at all
  assert.doesNotMatch(describeIp({ ip: '9.9.9.9' }).map((l) => l.text).join('\n'), /IPsum/);
});

test('describeIp shows the ip-api origin type, area location and network', () => {
  const lines = describeIp({ ip: '1.2.3.4', ipapi: {
    city: 'Frankfurt', region: 'Hesse', country: 'DE', lat: 50.1, lon: 8.7,
    isp: 'Hetzner', org: 'Hetzner Online', as: 'AS24940 Hetzner', asname: 'HETZNER',
    reverse: 'static.example.de', hosting: true, proxy: false, mobile: false,
  } });
  const text = lines.map((l) => l.text).join('\n');
  assert.match(text, /Origin type: Datacenter \/ hosting/);
  assert.match(text, /Located: Frankfurt, Hesse, DE/);
  assert.match(text, /Network: Hetzner \(AS24940\)/);
  // the location line is honest about being an area, not a precise pin
  const loc = lines.find((l) => /Located:/.test(l.text));
  assert.match(loc.plain, /area, not a pin/);
  // no ipapi → none of these lines
  assert.doesNotMatch(describeIp({ ip: '9.9.9.9' }).map((l) => l.text).join('\n'), /Origin type|Located|Network:/);
});

test('mergeExposure: Shodan stays primary + Censys cross-check; Censys alone when Shodan is empty', () => {
  const shodan = [{ id: 'rdp', label: 'RDP', plain: 'p', technical: 'Shodan rdp.', total: 1000, top: [] }];
  const censys = { rdp: { total: 1100, top: [{ country: 'US', count: 900 }] } };
  const merged = mergeExposure(shodan, censys);
  assert.equal(merged[0].total, 1000); // Shodan total stays primary
  assert.equal(merged[0].censysTotal, 1100);
  assert.match(merged[0].technical, /Censys second opinion: 1,100 hosts/);
  // no Censys → rows unchanged
  assert.equal(mergeExposure(shodan, null)[0].censysTotal, undefined);
  // Shodan absent → Censys stands alone, rows built from the exposure catalogue
  const alone = mergeExposure([], { smb: { total: 50, top: [] }, rdp: { total: 200, top: [] } });
  assert.equal(alone.length, 2);
  assert.equal(alone[0].id, 'rdp'); // sorted by total desc
  assert.match(alone[0].technical, /Censys/);
});

test('buildCertPoints groups resolved lookalikes by country, carries brands, drops the unlocated', () => {
  const pts = buildCertPoints([
    { host: 'paypal-login.com', brand: 'PayPal', country: 'ru' },
    { host: 'paypa1-verify.com', brand: 'PayPal', country: 'ru' },
    { host: 'ms-login.net', brand: 'Microsoft', country: 'us' },
    { host: 'unresolved.example', brand: 'Apple' }, // no country → excluded
  ]);
  assert.equal(pts.length, 2); // ru + us; the unlocated one is dropped
  const ru = pts.find((p) => p.country === 'ru');
  assert.equal(ru.count, 2);
  assert.deepEqual(ru.brands, [{ name: 'PayPal', count: 2 }]);
  assert.ok(ru.hosts.some((h) => h.includes('impersonates PayPal')));
  assert.ok(ru.hosts.every((h) => h.includes('[.]'))); // defanged
  assert.ok(ru.plain && ru.technical); // CERT_WATCH styling merged in
  assert.equal(pts[0].count >= pts[1].count, true); // sorted by count
});

// Synthetic fixtures shaped like the public APIs — documentation-range IPs only.
const TOP_IPS = [
  { rank: 1, source: '198.051.100.007', reports: 1440, targets: 300 },
  { rank: 2, source: '203.000.113.009', reports: 720, targets: 90 },
  { rank: 3, source: 'not-an-ip', reports: 5, targets: 1 },
];
const IP_INFO = {
  '198.51.100.7': { ip: { number: '198.51.100.7', ascountry: 'cn', asname: 'SAMPLE-AS' } },
  '203.0.113.9': { ip: { number: '203.0.113.9', ascountry: 'NL', asname: 'EXAMPLE-NET' } },
};
const TOP_PORTS = { limit: 3, date: '2026-10-31', 0: { rank: 1, targetport: 23, records: 900, targets: 50, sources: 40 }, 1: { rank: 2, targetport: 22, records: 1200, targets: 70, sources: 60 }, 2: { rank: 3, targetport: 0, records: 1 } };
const RSS = `<?xml version="1.0"?><rss><channel><title>FortiGuard</title>
  <item><title><![CDATA[Sample Outbreak &amp; Exploit]]></title><link>https://www.fortiguard.com/outbreak-alert/sample</link><pubDate>Sat, 31 Oct 2026 12:00:00 GMT</pubDate></item>
  <item><title>Older signal</title><link>javascript:alert(1)</link><pubDate>Fri, 30 Oct 2026 12:00:00 GMT</pubDate></item>
</channel></rss>`;

test('DShield padded IPs normalize; junk is dropped', () => {
  assert.equal(normalizeIp('045.148.010.240'), '45.148.10.240');
  assert.equal(normalizeIp('256.1.1.1'), '');
  assert.equal(normalizeIp('1.2.3'), '');
  assert.deepEqual(normalizeTopIps(TOP_IPS).map((r) => r.ip), ['198.51.100.7', '203.0.113.9']);
  assert.deepEqual(normalizeIpInfo(IP_INFO['198.51.100.7']), { country: 'CN', asname: 'SAMPLE-AS', as: '' });
});

test('top ports accept the object form, name services, sort by records', () => {
  const ports = normalizeTopPorts(TOP_PORTS);
  assert.deepEqual(ports.map((p) => [p.port, p.service]), [[22, 'SSH'], [23, 'Telnet']]);
});

test('RSS items decode CDATA and entities and keep only https links', () => {
  const items = parseRssItems(RSS, 'Outbreak Alert');
  assert.equal(items.length, 2);
  assert.equal(items[0].title, 'Sample Outbreak & Exploit');
  assert.equal(items[0].link, 'https://www.fortiguard.com/outbreak-alert/sample');
  assert.equal(items[1].link, '');
  assert.equal(items[0].source, 'Outbreak Alert');
});

test('sources merge DShield IPs and AbuseIPDB countries into weighted rows', () => {
  const rows = buildSources(
    [
      { ip: '198.51.100.7', reports: 1440, targets: 300, country: 'CN', asname: 'SAMPLE-AS' },
      { ip: '203.0.113.9', reports: 720, targets: 90, country: 'NL' },
      { ip: '192.0.2.1', reports: 10, targets: 1, country: '' },
    ],
    [{ id: 'abuseipdb:RU', count: 50 }, { id: 'abuseipdb:CN', count: 5 }],
  );
  assert.deepEqual(rows.map((r) => r.country).sort(), ['CN', 'NL', 'RU']);
  const cn = rows.find((r) => r.country === 'CN');
  assert.equal(cn.weight, 1);
  assert.equal(cn.abuse, 5);
  assert.equal(cn.ips[0].asname, 'SAMPLE-AS');
  assert.ok(rows.every((r) => Number.isFinite(r.lat) && Number.isFinite(r.lon) && r.weight > 0));
});

function fakeFetch(calls) {
  return async (url) => {
    calls.push(url);
    const body = (() => {
      if (url.includes('/topips/')) return JSON.stringify(TOP_IPS);
      if (url.includes('/topports/')) return JSON.stringify(TOP_PORTS);
      const m = url.match(/\/api\/ip\/([\d.]+)\?json/);
      if (m) return JSON.stringify(IP_INFO[m[1]] || {});
      if (url.endsWith('.xml')) return RSS;
      return null;
    })();
    return body === null ? { ok: false, status: 404, text: async () => '' } : { ok: true, status: 200, text: async () => body };
  };
}

test('the service builds arcs, ports, a rate and a ticker, and caches IP lookups', async () => {
  const calls = [];
  let t = 0;
  const service = createAttackMapService({
    fetchImpl: fakeFetch(calls),
    envSource: {},
    clock: () => t,
    sleep: async () => {},
    threatIntel: () => ({ get: async () => ({ status: 'key-required', points: [] }) }),
  });
  const body = await service.get();
  assert.equal(body.status, 'ok');
  assert.deepEqual(body.sources.map((s) => s.country), ['CN', 'NL']);
  assert.equal(body.ports[0].service, 'SSH');
  assert.equal(body.rate.perMinute, 1.5); // (1440 + 720) / 1440
  assert.equal(body.alerts[0].title, 'Sample Outbreak & Exploit');
  assert.equal(body.target.name, 'Hampton Roads');
  const lookups = () => calls.filter((u) => u.includes('isc.sans.edu/api/ip/')).length;
  assert.equal(lookups(), 2);

  await service.get(); // fresh snapshot: no upstream calls
  t += 31 * 60_000; // snapshot expired, IP cache still warm
  const before = calls.length;
  await service.get();
  assert.equal(lookups(), 2, 'IP countries are cached for a day');
  assert.ok(calls.length > before, 'top IPs are refreshed');
});

test('an upstream outage keeps the last good map and says it is stale', async () => {
  let down = false;
  let t = 0;
  const inner = fakeFetch([]);
  const service = createAttackMapService({
    fetchImpl: async (url) => (down ? { ok: false, status: 503, text: async () => '' } : inner(url)),
    envSource: {},
    clock: () => t,
    sleep: async () => {},
    threatIntel: () => null,
  });
  assert.equal((await service.get()).status, 'ok');
  down = true;
  t += 31 * 60_000;
  const stale = await service.get();
  assert.equal(stale.status, 'stale');
  assert.equal(stale.sources.length, 2);
  assert.ok(stale.errors.some((e) => /HTTP 503/.test(e)));
});

test('with every source configured, the picture merges arcs, tags, malware and two-voice alerts', async () => {
  const seen = [];
  const json = (o, status = 200) => ({ ok: status < 400, status, text: async () => JSON.stringify(o) });
  const text = (t) => ({ ok: true, status: 200, text: async () => t });
  const fetchImpl = async (url, init = {}) => {
    seen.push({ url, init });
    if (url.includes('/topips/')) return json(TOP_IPS);
    if (url.includes('/topports/')) return json(TOP_PORTS);
    const m = url.match(/\/api\/ip\/([\d.]+)\?json/);
    if (m) return json(IP_INFO[m[1]] || { ip: { ascountry: 'DE', asname: 'SAMPLE-DE' } });
    if (url.endsWith('.xml')) return text(RSS);
    if (url.includes('/radar/attacks/layer7/top/attacks')) return json({ result: { top_0: [{ originCountryAlpha2: 'US', originCountryName: 'United States', targetCountryAlpha2: 'BE', targetCountryName: 'Belgium', value: '3.6' }, { originCountryAlpha2: 'US', targetCountryAlpha2: 'US', value: '3.7' }] } });
    if (url.includes('/radar/attacks/layer7/top/industry')) return json({ result: { top_0: [{ name: 'Gambling', value: '12.5' }] } });
    if (url.includes('/radar/')) return json({ result: { top_0: [] } });
    if (url.includes('lists.blocklist.de/lists/ssh.txt')) return text('198.51.100.7\n192.0.2.10\n');
    if (url.includes('lists.blocklist.de/lists/strongips.txt')) return text('198.51.100.7\n');
    if (url.includes('lists.blocklist.de')) return text('');
    if (url.includes('threatfox')) return json({ data: [{ ioc: '192.0.2.50:443', threat_type: 'botnet_cc', malware_printable: 'AsyncRAT' }] });
    if (url.includes('urlhaus')) return json({ urls: [{ url: 'http://192.0.2.60/x', url_status: 'online', tags: ['mirai'] }] });
    if (url.includes('otx.alienvault')) return json({ results: [{ id: 'p1', name: 'SAMPLE pulse', adversary: 'Sample Group', modified: '2026-11-01T10:00:00' }] });
    if (url.includes('greynoise')) return json({ noise: true, riot: false, classification: 'malicious' });
    if (url.includes('drop_v4.json')) return text('{"cidr":"203.0.113.0/24","sblid":"SBL000009"}\n');
    if (url.includes('torbulkexitlist')) return text('203.0.113.9\n');
    if (url.includes('known_exploited')) return json({ vulnerabilities: [{ cveID: 'CVE-2000-0002', dateAdded: '2026-11-01', vendorProject: 'Sample', product: 'Router', vulnerabilityName: 'Sample RCE' }] });
    return { ok: false, status: 404, text: async () => '' };
  };
  const service = createAttackMapService({
    fetchImpl,
    envSource: { CLOUDFLARE_API_TOKEN: 'cf', ABUSECH_AUTH_KEY: 'ac', OTX_API_KEY: 'otx' },
    clock: () => Date.UTC(2026, 10, 2, 12),
    sleep: async () => {},
    threatIntel: () => null,
    resolve4: async () => [],
  });
  const body = await service.get();

  // Cloudflare: one drawable pair; the domestic pair is kept but flagged.
  assert.deepEqual(body.pairs.map((p) => [p.from.code, p.to.code, p.domestic]), [['US', 'BE', false], ['US', 'US', true]]);
  assert.match(body.pairs[0].plain, /Belgium/);
  assert.equal(body.ddos.industries[0].name, 'Gambling');

  // Tags on the Chinese DShield IP: SSH (blocklist.de), repeat offender, GreyNoise.
  const cn = body.sources.find((s) => s.country === 'CN');
  assert.equal(cn.dominantService, 'ssh');
  const lines = cn.ips[0].lines.map((l) => l.text).join(' | ');
  assert.match(lines, /SSH break-in attempts/);
  assert.match(lines, /Repeat offender/);
  assert.match(lines, /GreyNoise: Mass attacker/);
  assert.ok(cn.ips[0].lines.every((l, i) => i === 0 || (l.plain && l.tech)), 'every tag line has both voices');

  // The Dutch IP is a Tor exit inside a DROP netblock.
  const nl = body.sources.find((s) => s.country === 'NL');
  assert.deepEqual([nl.flags.tor, nl.flags.drop], [1, 1]);

  // Malware C2 markers, attack-type legend.
  assert.equal(body.malware[0].families[0].name, 'AsyncRAT');
  assert.deepEqual(body.attackTypes.map((a) => [a.service, a.count]), [['ssh', 2]]);

  // Alerts from every lane, each with both voices.
  const lanes = new Set(body.alerts.map((a) => a.source.split(' ')[0]));
  for (const lane of ['FortiGuard', 'OTX', 'CISA', 'ThreatFox', 'URLhaus']) assert.ok(lanes.has(lane), lane);
  assert.ok(body.alerts.every((a) => a.title && a.plain && a.technical));

  // Keys go only where they belong.
  assert.equal(seen.find((r) => r.url.includes('threatfox')).init.headers['Auth-Key'], 'ac');
  assert.ok(seen.filter((r) => !r.url.includes('cloudflare')).every((r) => !String(r.init.headers?.Authorization || '').includes('cf')));
  const original = ['dshield', 'radar', 'blocklist', 'threatfox', 'urlhaus', 'otx', 'drop', 'tor', 'kev', 'fortiguard', 'greynoise'];
  const notOk = body.feeds.filter((f) => f.status !== 'ok' && original.includes(f.id));
  assert.deepEqual(notOk, []);
});

test('missing keys switch single ingredients off, never the map', async () => {
  const service = createAttackMapService({
    resolve4: async () => [],
    fetchImpl: fakeFetch([]),
    envSource: {},
    clock: () => 0,
    sleep: async () => {},
    threatIntel: () => null,
  });
  const body = await service.get();
  assert.equal(body.status, 'ok');
  const status = Object.fromEntries(body.feeds.map((f) => [f.id, f.status]));
  for (const id of ['radar', 'threatfox', 'urlhaus', 'otx']) assert.equal(status[id], 'key-required', id);
  assert.equal(status.greynoise, 'ok', 'GreyNoise works without a key');
});

test('every Attack Map key can be entered in POWER UP', async () => {
  const { KEY_SETUP_KEYS } = await import('../../../src/keySetupCore.mjs');
  const vars = new Set(KEY_SETUP_KEYS.filter((k) => !k.hidden).flatMap((k) => k.envVars));
  for (const v of ['CLOUDFLARE_API_TOKEN', 'ABUSECH_AUTH_KEY', 'OTX_API_KEY', 'GREYNOISE_API_KEY', 'ABUSEIPDB_API_KEY']) {
    assert.ok(vars.has(v), `${v} missing from POWER UP`);
  }
});

test('GreyNoise is asked without a key when none is set, within a smaller daily cap', async () => {
  const calls = [];
  const base = fakeFetch([]);
  const service = createAttackMapService({
    fetchImpl: async (url, init = {}) => {
      if (url.includes('greynoise')) {
        calls.push(init.headers || {});
        return { ok: true, status: 200, text: async () => JSON.stringify({ noise: true, riot: false, classification: 'malicious' }) };
      }
      return base(url);
    },
    envSource: {},
    clock: () => 0,
    sleep: async () => {},
    threatIntel: () => null,
  });
  await service.get();
  assert.ok(calls.length > 0);
  assert.ok(calls.every((h) => !('key' in h)), 'no key header is sent');
});

test('world-wide extras: BGP hijacks, phishing, C2 toolkits, SSLBL, breaches, PoCs, ICS, EPSS and ATT&CK', async () => {
  const json = (o) => ({ ok: true, status: 200, text: async () => JSON.stringify(o) });
  const text = (t) => ({ ok: true, status: 200, text: async () => t });
  const geo = { '192.0.2.70': 'RU', '192.0.2.71': 'CN', '192.0.2.72': 'NL', '192.0.2.80': 'US' };
  const seen = [];
  const fetchImpl = async (url, init = {}) => {
    seen.push({ url, init });
    const m = url.match(/\/api\/ip\/([\d.]+)\?json/);
    if (m) return json({ ip: { ascountry: geo[m[1]] || 'DE' } });
    if (url.includes('/topips/')) return json([]);
    if (url.includes('/bgp/hijacks/')) return json({ result: { events: [{ id: 1, hijacker_asn: 64500, hijacker_country: 'RU', victim_asns: [64501], victim_countries: ['US'], confidence_score: 9, prefixes: ['198.51.100.0/24'], min_hijack_ts: '2026-11-02T08:00:00', on_going_count: 1 }], asn_info: [{ asn: 64500, org_name: 'Sample Transit', country_code: 'RU' }, { asn: 64501, org_name: 'Sample Bank', country_code: 'US' }] } });
    if (url.includes('/bgp/leaks/')) return json({ result: { events: [{ id: 2, leak_asn: 64502, countries: ['BR'], prefix_count: 120, origin_count: 40, detected_ts: '2026-11-02T07:00:00', finished: false }], asn_info: [] } });
    if (url.includes('/radar/')) return json({ result: { top_0: [] } });
    if (url.includes('mb-api.abuse.ch')) return json({ data: [{ signature: 'AgentTesla', file_type: 'exe', file_name: 'Invoice_2026.pdf.exe' }, { signature: 'AgentTesla', file_type: 'exe', file_name: 'x.exe' }] });
    if (url.includes('sslbl')) return text('# SSLBL\n2026-11-01 10:00:00,192.0.2.72,443\n');
    if (url.includes('haveibeenpwned')) return json([{ Name: 'SampleCo', Title: 'Sample Co', Domain: 'sample.example', BreachDate: '2026-10-01', AddedDate: '2026-11-01T00:00:00Z', PwnCount: 120000, DataClasses: ['Email addresses', 'Passwords'], IsVerified: true }]);
    if (url.includes('api.github.com/search')) return json({ items: [{ name: 'CVE-2026-1234-poc', full_name: 'someone/CVE-2026-1234-poc', created_at: '2026-11-02T01:00:00Z', stargazers_count: 12 }] });
    if (url.includes('ics-advisories')) return text('<rss><item><title>ICSA-26-306-01 Sample PLC</title><link>https://www.cisa.gov/x</link><pubDate>Mon, 02 Nov 2026 10:00:00 GMT</pubDate></item></rss>');
    if (url.includes('openphish')) return text('https://paypal-login.example/verify\nhttps://other.example/a\n');
    if (url.includes('C2IntelFeeds')) return text('#ip,ioc\n192.0.2.70,Possible Cobaltstrike C2 IP\n192.0.2.71,Possible Sliver C2 IP\n');
    if (url.includes('malpedia')) return json({ 'win.agent_tesla': { common_name: 'Agent Tesla', alt_names: [], description: 'Sample description of a keylogger. Second sentence. Third.' } });
    if (url.includes('api.first.org')) return json({ data: [{ cve: 'CVE-2026-1234', epss: '0.97', percentile: '0.999' }] });
    if (url.includes('otx.alienvault')) return json({ results: [{ id: 'p', name: 'SAMPLE pulse', attack_ids: [{ id: 'T1566.001' }, 'T1486'] }] });
    return { ok: false, status: 404, text: async () => '' };
  };
  const service = createAttackMapService({
    fetchImpl,
    envSource: { CLOUDFLARE_API_TOKEN: 'cf', ABUSECH_AUTH_KEY: 'ac', OTX_API_KEY: 'o' },
    clock: () => Date.UTC(2026, 10, 2, 12),
    sleep: async () => {},
    threatIntel: () => null,
    resolve4: async (host) => (host.startsWith('paypal') ? ['192.0.2.80'] : []),
  });
  const body = await service.get();

  assert.equal(body.hijacks[0].from.code, 'RU');
  assert.equal(body.hijacks[0].to.code, 'US');
  assert.match(body.hijacks[0].title, /Sample Transit/);
  assert.equal(body.leaks[0].country, 'BR');
  assert.deepEqual(body.phishing.map((p) => [p.country, p.brands[0]?.name]), [['US', 'PayPal']]);
  assert.match(body.phishing[0].hosts[0], /paypal-login\[\.\]example/, 'phishing hosts are defanged');
  const families = body.malware.flatMap((m) => m.families.map((f) => f.name));
  for (const f of ['Cobalt Strike', 'Sliver', 'SSLBL-listed botnet server']) assert.ok(families.includes(f), f);

  const by = (src) => body.alerts.find((a) => a.source === src);
  assert.match(by('Breach').plain, /120,000/);
  assert.match(by('PoC watch').title, /CVE-2026-1234/);
  assert.match(by('PoC watch').details[0].plain, /97%/, 'EPSS odds in plain words');
  assert.match(by('CISA ICS').plain, /industrial/);
  assert.match(by('BGP hijack').plain, /post office/);
  assert.match(by('MalwareBazaar').plain, /Invoice_2026\.pdf\.exe/);
  assert.match(by('OpenPhish').title, /PayPal/);
  assert.match(by('C2IntelFeeds').title, /Cobalt Strike|Sliver/);
  const otx = by('OTX');
  assert.deepEqual(otx.details.map((d) => d.label), ['T1566.001 · Spearphishing attachment', 'T1486 · Data encrypted for impact']);
  assert.match(otx.details[1].plain, /Ransomware/);
  assert.ok(body.alerts.every((a) => a.plain && a.technical && (a.details || []).every((d) => d.plain && d.technical)));

  const mb = seen.find((r) => r.url.includes('mb-api'));
  assert.equal(mb.init.body, 'query=get_recent&selector=time');
  assert.equal(mb.init.headers['Auth-Key'], 'ac');
});

test('Shodan InternetDB enriches attacker IPs and the free count scoreboard loads', async () => {
  const json = (o, status = 200) => ({ ok: status < 400, status, text: async () => JSON.stringify(o) });
  const fetchImpl = async (url) => {
    if (url.includes('/topips/')) return json([{ rank: 1, source: '198.051.100.007', reports: 9000, targets: 100 }]);
    if (url.includes('/topports/')) return json(TOP_PORTS);
    const m = url.match(/\/api\/ip\/([\d.]+)\?json/);
    if (m) return json({ ip: { ascountry: 'CN', asname: 'SAMPLE-AS' } });
    if (url.startsWith('https://internetdb.shodan.io/198.51.100.7')) {
      return json({ ip: '198.51.100.7', ports: [22, 3389], vulns: ['CVE-2019-0708'], cpes: ['cpe:2.3:o:microsoft:windows:*'], tags: ['rdp'], hostnames: [] });
    }
    if (url.includes('/shodan/host/count')) {
      return json({ total: 5000, facets: { country: [{ value: 'US', count: 3000 }, { value: 'CN', count: 2000 }] } });
    }
    if (url.endsWith('.xml')) return json({});
    return { ok: false, status: 404, text: async () => '' };
  };
  const service = createAttackMapService({
    fetchImpl,
    envSource: { SHODAN_API_KEY: 'SHODANKEY' },
    clock: () => Date.UTC(2026, 10, 2, 12),
    sleep: async () => {},
    threatIntel: () => null,
    resolve4: async () => [],
  });
  const body = await service.get();

  // Enrichment reached the Chinese source's single IP.
  const cn = body.sources.find((s) => s.country === 'CN');
  const lines = cn.ips[0].lines.map((l) => l.text).join(' | ');
  assert.match(lines, /Open ports: 22, 3389/);
  assert.match(lines, /Known vulnerabilities: CVE-2019-0708/);

  // Free exposure scoreboard, highest total first, with top countries.
  assert.ok(body.exposure.length >= 2);
  assert.ok(body.exposure[0].total >= body.exposure[1].total, 'sorted by total');
  assert.deepEqual(body.exposure[0].top.map((t) => t.country), ['US', 'CN']);
  const feedIds = Object.fromEntries(body.feeds.map((f) => [f.id, f.status]));
  assert.equal(feedIds.internetdb, 'ok');
  assert.equal(feedIds.exposure, 'ok');
  assert.ok(!JSON.stringify(body).includes('SHODANKEY'), 'the Shodan key never leaves the server');
});

test('with no Shodan key the exposure scoreboard is key-required, enrichment still runs', async () => {
  const json = (o, status = 200) => ({ ok: status < 400, status, text: async () => JSON.stringify(o) });
  const service = createAttackMapService({
    fetchImpl: async (url) => {
      if (url.includes('/topips/')) return json([{ source: '198.051.100.007', reports: 10, targets: 1 }]);
      if (url.includes('/topports/')) return json(TOP_PORTS);
      if (url.match(/\/api\/ip\//)) return json({ ip: { ascountry: 'CN' } });
      if (url.startsWith('https://internetdb.shodan.io/')) return json({ ip: '198.51.100.7', ports: [23], vulns: [], cpes: [], tags: [], hostnames: [] });
      return { ok: false, status: 404, text: async () => '' };
    },
    envSource: {},
    clock: () => 0,
    sleep: async () => {},
    threatIntel: () => null,
    resolve4: async () => [],
  });
  const body = await service.get();
  const feedIds = Object.fromEntries(body.feeds.map((f) => [f.id, f.status]));
  assert.equal(feedIds.exposure, 'key-required');
  assert.equal(feedIds.internetdb, 'ok', 'InternetDB is keyless');
  assert.equal(body.exposure.length, 0);
});

import { buildScatterSources } from './attack-map.js';

test('buildScatterSources groups attacker IPs by city into arc-ready source rows', () => {
  const attackerIps = [
    { ip: '198.51.100.7', sources: ['CINS Army', 'blocklist.de'], country: 'RU', malware: '' },
    { ip: '198.51.100.8', sources: ['CINS Army'], country: 'RU', malware: '' },
    { ip: '203.0.113.9', sources: ['Feodo C2'], country: 'CN', malware: 'QakBot' },
  ];
  const geo = new Map([
    ['198.51.100.7', { lat: 55.75, lon: 37.62, city: 'Moscow', country: 'RU' }],
    ['198.51.100.8', { lat: 55.75, lon: 37.62, city: 'Moscow', country: 'RU' }],
    ['203.0.113.9', { lat: 39.9, lon: 116.4, city: 'Beijing', country: 'CN' }],
  ]);
  const rows = buildScatterSources(attackerIps, geo);
  // Moscow has two IPs → ranked first, higher weight, unique key, arc-ready fields.
  assert.equal(rows[0].name, 'Moscow, RU');
  assert.equal(rows[0].blocklist, 2);
  assert.equal(rows[0].key, 'scatter:0');
  assert.ok(rows[0].weight >= rows[1].weight);
  assert.ok(Number.isFinite(rows[0].lat) && Number.isFinite(rows[0].lon));
  // Popup lines carry the corroborating lists and any malware.
  assert.match(rows[0].ips[0].lines[1].text, /Listed by: CINS Army, blocklist.de/);
  const beijing = rows.find((r) => r.name === 'Beijing, CN');
  assert.ok(beijing.ips[0].lines.some((l) => /QakBot/.test(l.text)));
  // IPs with no geolocation are skipped entirely.
  assert.equal(buildScatterSources(attackerIps, new Map()).length, 0);
});

test('buildScatterSources carries the most-precise accuracy radius for the area circle', () => {
  const rows = buildScatterSources(
    [{ ip: '1.1.1.1', sources: ['CINS Army'] }, { ip: '1.1.1.2', sources: ['CINS Army'] }],
    new Map([
      ['1.1.1.1', { lat: 10, lon: 20, city: 'X', country: 'US', accuracy: 100 }],
      ['1.1.1.2', { lat: 10, lon: 20, city: 'X', country: 'US', accuracy: 20 }], // same city, tighter
    ]),
  );
  assert.equal(rows[0].accuracy, 20); // smallest (most precise) radius in the group
  // no accuracy data → null, not Infinity
  assert.equal(buildScatterSources([{ ip: '2.2.2.2', sources: ['x'] }], new Map([['2.2.2.2', { lat: 1, lon: 2, city: 'Y', country: 'US' }]]))[0].accuracy, null);
});

test('buildScatterSources renders the OffSeq Mirage honeypot line with ATT&CK context', () => {
  const rows = buildScatterSources(
    [{ ip: '9.9.9.9', sources: ['OffSeq Mirage (honeypot)'], honeypot: { services: 'rdp', tags: 'rdp', attack: ['T1021.001', 'T1110'], confidence: 84, sensors: 7, networks: 5, asOrg: 'TechTies' } }],
    new Map([['9.9.9.9', { lat: 10, lon: 20, city: 'Z', country: 'NL' }]]),
  );
  const text = rows[0].ips[0].lines.map((l) => l.text).join('\n');
  assert.match(text, /Honeypot-verified attacker · confidence 84\/100/);
  const hp = rows[0].ips[0].lines.find((l) => /Honeypot-verified/.test(l.text));
  assert.match(hp.tech, /OffSeq Mirage honeypot fleet \(feeds\.offseq\.com\)/); // CC BY attribution
  assert.match(hp.tech, /ATT&CK T1021\.001, T1110/);
});

test('buildScatterSources renders the TweetFeed community line with tag and reporter', () => {
  const rows = buildScatterSources(
    [{ ip: '8.8.4.4', sources: ['TweetFeed (community)'], community: { tag: '#Vidar', user: 'smica83' } }],
    new Map([['8.8.4.4', { lat: 5, lon: 6, city: 'Q', country: 'US' }]]),
  );
  const line = rows[0].ips[0].lines.find((l) => /Community-reported/.test(l.text));
  assert.match(line.text, /Community-reported: #Vidar/);
  assert.match(line.plain, /@smica83/);
  assert.match(line.tech, /tweetfeed\.live/);
});
