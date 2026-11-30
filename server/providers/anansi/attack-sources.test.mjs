import test from 'node:test';
import assert from 'node:assert/strict';
import {
  findRange,
  ipToInt,
  normalizeGreyNoise,
  normalizeKev,
  normalizeOtx,
  normalizeRadarPairs,
  normalizeRadarTop,
  normalizeThreatFox,
  normalizeUrlhaus,
  parseDrop,
  parseIpList,
} from './attack-sources.js';
import { familyExplained, greyNoiseExplained, kevExplained, pulseExplained, SERVICES, SERVICE_ORDER } from './attack-glossary.js';

// Synthetic fixtures shaped like each API — documentation-range IPs only.
test('IP lists skip comments and junk', () => {
  assert.deepEqual(parseIpList('# header\n198.51.100.7\n\n203.0.113.9 ; note\nnot-an-ip\n2001:db8::1\n'), ['198.51.100.7', '203.0.113.9']);
  assert.equal(ipToInt('255.255.255.255'), 4294967295);
});

test('Spamhaus DROP parses NDJSON and legacy text, and finds containing ranges', () => {
  const json = '{"cidr":"198.51.100.0/24","sblid":"SBL000001","rir":"arin"}\n{"type":"metadata","timestamp":1}\n';
  const txt = '; Spamhaus DROP\n203.0.113.0/25 ; SBL000002\n';
  const ranges = [...parseDrop(json), ...parseDrop(txt)].sort((a, b) => a.start - b.start);
  assert.equal(findRange('198.51.100.200', ranges).sbl, 'SBL000001');
  assert.equal(findRange('203.0.113.127', ranges).sbl, 'SBL000002');
  assert.equal(findRange('203.0.113.128', ranges), null);
});

test('Cloudflare Radar pairs and top lists normalize', () => {
  const pairs = normalizeRadarPairs({ result: { top_0: [
    { originCountryAlpha2: 'us', originCountryName: 'United States', targetCountryAlpha2: 'BE', targetCountryName: 'Belgium', value: '3.6' },
    { originCountryAlpha2: '', targetCountryAlpha2: 'DE', value: '1' },
  ] } }, 'L7');
  assert.deepEqual(pairs.map((p) => [p.from.code, p.to.code, p.value, p.layer]), [['US', 'BE', 3.6, 'L7']]);
  assert.deepEqual(normalizeRadarTop({ result: { top_0: [{ name: 'Gambling', value: '12.5' }] } }), [{ name: 'Gambling', code: '', value: 12.5 }]);
});

test('ThreatFox IOCs expose ip and port for ip:port indicators', () => {
  const iocs = normalizeThreatFox({ query_status: 'ok', data: [
    { ioc: '198.51.100.7:443', ioc_type: 'ip:port', threat_type: 'botnet_cc', malware_printable: 'AsyncRAT', confidence_level: 100, tags: ['RAT'] },
    { ioc: 'evil.example', ioc_type: 'domain', threat_type: 'payload_delivery', malware_printable: 'Emotet' },
  ] });
  assert.deepEqual([iocs[0].ip, iocs[0].port, iocs[0].malware], ['198.51.100.7', 443, 'AsyncRAT']);
  assert.equal(iocs[1].ip, '');
});

test('URLhaus summary counts online links and tags', () => {
  const u = normalizeUrlhaus({ urls: [
    { url: 'http://198.51.100.7/x', url_status: 'online', tags: ['mirai', 'elf'] },
    { url: 'http://203.0.113.9/y', url_status: 'offline', tags: ['mirai'] },
  ] });
  assert.deepEqual([u.total, u.online, u.topTags[0]], [2, 1, { tag: 'mirai', count: 2 }]);
});

test('OTX pulses and KEV entries become two-voice alerts', () => {
  const [p] = normalizeOtx({ results: [{ id: 'abc', name: 'SAMPLE campaign', adversary: 'Sample Group', malware_families: [{ display_name: 'Lumma' }], industries: ['Healthcare'] }] });
  const a = pulseExplained(p);
  assert.match(a.plain, /Sample Group/);
  assert.match(a.plain, /Healthcare/);
  const [k] = normalizeKev({ vulnerabilities: [
    { cveID: 'CVE-2000-0001', dateAdded: '2026-10-01', vendorProject: 'Old', product: 'Thing' },
    { cveID: 'CVE-2000-0002', dateAdded: '2026-11-01', vendorProject: 'Sample', product: 'Router', vulnerabilityName: 'Sample RCE', knownRansomwareCampaignUse: 'Known', dueDate: '2026-11-22' },
  ] });
  const e = kevExplained(k);
  assert.match(e.plain, /ransomware/);
  assert.match(e.plain, /2026-11-22/);
  assert.match(e.technical, /CVE-2000-0002/);
});

test('GreyNoise answers both "seen" and "not seen", and explains them', () => {
  const seen = normalizeGreyNoise({ noise: true, riot: false, classification: 'malicious' }, 200);
  assert.match(greyNoiseExplained(seen).plain, /everyone/);
  const unseen = normalizeGreyNoise({ noise: false, riot: false, message: 'IP not observed' }, 404);
  assert.match(greyNoiseExplained(unseen).label, /targeted/);
  assert.equal(normalizeGreyNoise({ message: 'rate limited' }, 429), null);
});

test('every attack type and common malware family has both voices', () => {
  for (const s of SERVICE_ORDER) assert.ok(SERVICES[s].plain && SERVICES[s].technical && SERVICES[s].color, s);
  const known = familyExplained('AsyncRAT', 'botnet_cc');
  assert.match(known.plain, /remote control/);
  assert.match(known.technical, /C2/);
  assert.ok(familyExplained('Brand New Family').plain);
});

import { EXPOSURE_QUERIES, normalizeInternetDb, normalizeShodanCount, prettyCpe } from './attack-sources.js';

test('InternetDB payloads normalize to ports, vulns, products — junk dropped', () => {
  const idb = normalizeInternetDb({
    ip: '198.51.100.7',
    ports: [22, 3389, 70000, -1, 'x'],
    vulns: ['CVE-2021-1234', 'cve-2019-0708', 'not-a-cve'],
    cpes: ['cpe:2.3:a:apache:http_server:2.4.49:*:*', 'cpe:2.3:o:microsoft:windows:*'],
    tags: ['rdp'],
    hostnames: ['host.example'],
  });
  assert.deepEqual(idb.ports, [22, 3389]);
  assert.deepEqual(idb.vulns, ['CVE-2021-1234', 'CVE-2019-0708']);
  assert.equal(prettyCpe(idb.cpes[0]), 'apache http server');
  assert.equal(normalizeInternetDb(null), null);
});

test('Shodan count facets normalize to a total and top countries', () => {
  const c = normalizeShodanCount({ total: 1234, facets: { country: [{ value: 'US', count: 900 }, { value: 'zz', count: 0 }, { value: 'CN', count: 334 }] } });
  assert.equal(c.total, 1234);
  assert.deepEqual(c.top.map((t) => t.country), ['US', 'CN']);
  assert.ok(EXPOSURE_QUERIES.every((q) => q.id && q.query && q.plain && q.technical));
});

import { parseFeodoIps, buildAttackerIps, parseMirage, parseMirageUrls, normalizeTweetFeed, parsePhishunt, normalizeCfIntelIp, parseNadsecThreats } from './attack-sources.js';

test('parseNadsecThreats normalizes honeypot top-threats and merges into attacker IPs', () => {
  const rows = parseNadsecThreats({
    generated: '2026-11-30T00:17:19Z', window_hours: 24, count: 2,
    threats: [
      { ip: '194.50.16.198', events: 598290, threat_score_estimate: 100, country: 'The Netherlands', org: 'Alsycon B.V.', honeypots: ['Suricata', 'Dionaea'], ports: [9100, 80, 443] },
      { ip: 'not-an-ip', events: 5, threat_score_estimate: 50, country: 'X', org: '', honeypots: [], ports: [] },
      { ip: '77.91.71.24', events: 4711, threat_score_estimate: 88, country: 'Russia', org: 'Alferov', honeypots: ['Cowrie'], ports: [22, -1, 0] },
    ],
  });
  assert.equal(rows.length, 2); // the bad IP is dropped
  assert.deepEqual(rows[0], { ip: '194.50.16.198', countryName: 'The Netherlands', org: 'Alsycon B.V.', score: 100, honeypots: ['Suricata', 'Dionaea'], ports: [9100, 80, 443] });
  assert.deepEqual(rows[1].ports, [22]); // invalid ports filtered
  assert.deepEqual(parseNadsecThreats(null), []);
  // merges into the attacker-IP set with honeypot provenance (country pre-coded by caller)
  const merged = buildAttackerIps({ nadsec: [{ ip: '77.91.71.24', country: 'RU', org: 'Alferov', score: 88, honeypots: ['Cowrie'], ports: [22] }] });
  const rec = merged.find((m) => m.ip === '77.91.71.24');
  assert.ok(rec.sources.includes('NadSec honeypot'));
  assert.equal(rec.country, 'RU');
  assert.equal(rec.honeypot.confidence, 88);
  assert.equal(rec.honeypot.asOrg, 'Alferov');
});

test('normalizeCfIntelIp reads Cloudflare IP Intelligence threat categories + infra', () => {
  const out = normalizeCfIntelIp({
    success: true,
    result: [{
      ip: '193.106.191.8',
      belongs_to_ref: { country: 'ru', description: 'CHANG WAY TECHNOLOGIES', type: 'hosting_provider', value: '57523' },
      risk_types: [{ id: 131, name: 'Phishing', super_category_id: 21 }, { id: 133, name: 'Malware', super_category_id: 21 }, { id: 131, name: 'Phishing', super_category_id: 21 }],
    }],
  });
  assert.equal(out.country, 'RU');
  assert.equal(out.asOrg, 'CHANG WAY TECHNOLOGIES');
  assert.equal(out.infraType, 'hosting_provider');
  assert.equal(out.infraLabel, 'hosting provider'); // humanized
  assert.deepEqual(out.risks, ['Phishing', 'Malware']); // deduped, order kept
  // a bare network reference with no risk tags still counts (infra is useful)
  assert.deepEqual(normalizeCfIntelIp({ result: [{ belongs_to_ref: { type: 'isp' } }] }), { country: '', asOrg: '', infraType: 'isp', infraLabel: 'ISP', risks: [] });
  // empty / nothing useful → null (honest miss)
  assert.equal(normalizeCfIntelIp({ result: [] }), null);
  assert.equal(normalizeCfIntelIp({ result: [{ belongs_to_ref: {}, risk_types: [] }] }), null);
  assert.equal(normalizeCfIntelIp(null), null);
});

test('parseMirageUrls keeps IP-hosted payload/C2 URLs with their staging IP', () => {
  const rows = parseMirageUrls([
    'http://196.251.121.142/a3f8d2/kaizen.arm',
    'http://37.16.74.102:8001/sign?t=apache', // port stripped from host
    'https://217.60.102.5/sh',
    'http://evil.example.com/drop.sh', // domain-hosted → skipped (needs DNS)
    '# comment',
    '',
  ].join('\n'));
  assert.deepEqual(rows.map((r) => r.ip), ['196.251.121.142', '37.16.74.102', '217.60.102.5']);
  assert.equal(rows[1].url, 'http://37.16.74.102:8001/sign?t=apache');
  assert.deepEqual(parseMirageUrls(''), []);
});

test('parsePhishunt extracts host, targeted brand and hosting-country name', () => {
  const rows = parsePhishunt([
    { url: 'https://binance-red-packet.vercel.app', domain: 'binance-red-packet.vercel.app', company: 'binance', country: 'United States', ip: '64.29.17.195' },
    { domain: 'office365.internal-alerts.com', company: 'microsoft', country: 'Germany' },
    { company: 'x', country: 'France' }, // no host → dropped
  ]);
  assert.equal(rows.length, 2);
  assert.equal(rows[0].host, 'binance-red-packet.vercel.app');
  assert.equal(rows[0].brand, 'binance');
  assert.equal(rows[0].countryName, 'United States');
  assert.deepEqual(parsePhishunt(null), []);
});

test('normalizeTweetFeed keeps ip-type IOCs with their tag + reporter, drops the rest', () => {
  const rows = normalizeTweetFeed([
    { date: '2026-11-29 12:26:31', user: 'smica83', type: 'ip', value: '200.234.120.24', tags: ['#Vidar'] },
    { date: '2026-11-29 08:00:41', user: 'phishunt_io', type: 'ip', value: '130.12.182.58', tags: ['#phishing'] },
    { date: '2026-11-29', user: 'x', type: 'domain', value: 'evil.com', tags: ['#x'] }, // not an ip → dropped
    { type: 'ip', value: 'not-an-ip', tags: [] }, // bad ip → dropped
  ]);
  assert.equal(rows.length, 2);
  assert.equal(rows[0].ip, '200.234.120.24');
  assert.equal(rows[0].tag, '#Vidar');
  assert.equal(rows[0].user, 'smica83');
  assert.deepEqual(normalizeTweetFeed(null), []);
});

test('buildAttackerIps merges TweetFeed community context onto an IP', () => {
  const merged = buildAttackerIps({
    cins: '45.9.148.192',
    tweetfeed: [{ ip: '45.9.148.192', tag: '#phishing', user: 'phishunt_io' }],
  });
  const r = merged.find((m) => m.ip === '45.9.148.192');
  assert.ok(r.sources.includes('TweetFeed (community)'));
  assert.equal(r.community.tag, '#phishing');
  assert.equal(r.community.user, 'phishunt_io');
});

test('parseMirage reads the honeypot CSV (quoted orgs, ATT&CK list), ranked by confidence', () => {
  const csv = [
    'ip,asn,as_org,country,first_seen,last_seen,services,tags,cves,kev,attack,sensors,networks,hits,confidence',
    '1.12.70.96,45090,"Tencent cloud computing (Beijing) Co., Ltd.",cn,2026-11-03T04:00:00Z,2026-11-25T16:00:00Z,http,web-exploit,,false,T1110;T1190;T1595,4,2,18,36',
    '176.65.132.141,197170,TechTies Inc.,NL,2026-11-04T12:00:00Z,2026-11-28T09:00:00Z,mongodb,db-ransom,,false,T1190;T1485;T1486,7,5,1011,84',
    'not-an-ip,1,Bad,US,,,,,,,,,,,50', // dropped
  ].join('\r\n');
  const rows = parseMirage(csv);
  assert.equal(rows.length, 2);
  assert.equal(rows[0].ip, '176.65.132.141'); // confidence 84 > 36 → first
  assert.equal(rows[0].country, 'NL');
  assert.deepEqual(rows[0].attack, ['T1190', 'T1485', 'T1486']);
  assert.equal(rows[0].sensors, 7);
  assert.equal(rows[0].networks, 5);
  // the quoted org with embedded comma parses as one field (country stays CN)
  const tencent = rows.find((r) => r.ip === '1.12.70.96');
  assert.equal(tencent.asOrg, 'Tencent cloud computing (Beijing) Co., Ltd.');
  assert.equal(tencent.country, 'CN');
  assert.deepEqual(parseMirage(''), []);
});

test('buildAttackerIps merges Mirage honeypot context onto an IP', () => {
  const merged = buildAttackerIps({
    cins: '203.0.113.9',
    mirage: [{ ip: '203.0.113.9', country: 'CN', services: 'rdp', tags: 'rdp', attack: ['T1021.001'], confidence: 70, sensors: 4, networks: 3, asOrg: 'EvilCloud' }],
  });
  const r = merged.find((m) => m.ip === '203.0.113.9');
  assert.ok(r.sources.includes('CINS Army') && r.sources.includes('OffSeq Mirage (honeypot)'));
  assert.equal(r.honeypot.confidence, 70);
  assert.deepEqual(r.honeypot.attack, ['T1021.001']);
  assert.equal(r.country, 'CN');
});

test('Feodo ipblocklist JSON → C2 source IPs with country and malware; junk dropped', () => {
  const rows = parseFeodoIps([
    { ip_address: '198.51.100.7', port: 443, country: 'ru', malware: 'Emotet', last_online: '2026-11-17' },
    { ip_address: 'not-an-ip', country: 'US' },
    { ip_address: '203.0.113.9', port: 8080, country: 'cn', malware: 'QakBot' },
  ]);
  assert.deepEqual(rows.map((r) => [r.ip, r.country, r.malware, r.port]), [
    ['198.51.100.7', 'RU', 'Emotet', 443],
    ['203.0.113.9', 'CN', 'QakBot', 8080],
  ]);
  assert.deepEqual(parseFeodoIps(null), []);
});

test('buildAttackerIps merges + dedupes feeds, ranks by corroboration, caps', () => {
  const merged = buildAttackerIps({
    cins: '198.51.100.7\n203.0.113.9\n# comment\n',
    et: '198.51.100.7\n192.0.2.4',
    blocklistAll: '198.51.100.7',
    feodo: [{ ip: '203.0.113.9', country: 'CN', malware: 'QakBot', port: 8080 }],
    digitalside: '198.51.100.7\n# header\n',
  });
  // 198.51.100.7 is on four lists → ranked first, DigitalSide among its sources.
  assert.equal(merged[0].ip, '198.51.100.7');
  assert.deepEqual(merged[0].sources, ['CINS Army', 'Emerging Threats', 'blocklist.de', 'DigitalSide OSINT']);
  // Feodo metadata flows onto the deduped 203.0.113.9 entry.
  const q = merged.find((m) => m.ip === '203.0.113.9');
  assert.equal(q.malware, 'QakBot');
  assert.equal(q.country, 'CN');
  assert.ok(q.sources.includes('CINS Army') && q.sources.includes('Feodo C2'));
  // Cap is honored.
  assert.ok(buildAttackerIps({ cins: Array.from({ length: 50 }, (_, i) => `10.0.0.${i}`).join('\n') }, { limit: 10 }).length <= 10);
  assert.deepEqual(buildAttackerIps({}), []);
});

import { normalizeVirusTotalIp, normalizeCrowdsec, normalizeVulncheckKev, normalizeCensysAggregate, parseIpsum, normalizeIpApi, classifyInfra } from './attack-sources.js';

test('normalizeIpApi maps a success payload and rejects failures', () => {
  const info = normalizeIpApi({
    status: 'success', city: 'Frankfurt', regionName: 'Hesse', countryCode: 'de',
    lat: 50.11, lon: 8.68, isp: 'Hetzner', org: 'Hetzner Online', as: 'AS24940 Hetzner',
    asname: 'HETZNER', reverse: 'static.1.2.3.4.clients.your-server.de', hosting: true, proxy: false, mobile: false,
  });
  assert.equal(info.city, 'Frankfurt');
  assert.equal(info.country, 'DE');
  assert.equal(info.hosting, true);
  assert.equal(info.reverse, 'static.1.2.3.4.clients.your-server.de');
  assert.equal(normalizeIpApi({ status: 'fail', message: 'reserved range' }), null);
  assert.equal(normalizeIpApi(null), null);
});

test('classifyInfra gives the honest origin-type verdict, proxy winning over hosting', () => {
  assert.equal(classifyInfra({ hosting: true }).type, 'datacenter');
  assert.equal(classifyInfra({ mobile: true }).type, 'mobile');
  assert.equal(classifyInfra({}).type, 'residential');
  // a hosted VPN is still an anonymiser — proxy is checked first
  assert.equal(classifyInfra({ proxy: true, hosting: true }).type, 'anon');
  assert.match(classifyInfra({}).plain, /victim, not the attacker/);
  assert.equal(classifyInfra(null), null);
});

test('IPsum feed → ip→blocklist-count map; comments and junk dropped', () => {
  const m = parseIpsum([
    '# IPsum Threat Intelligence Feed',
    '# IP\tnumber of (black)lists',
    '64.62.197.32\t9',
    '103.159.199.43\t5',
    '1.2.3.4 2', // space-separated also valid
    'not-an-ip\t4', // bad IP dropped
    '5.6.7.8\t0', // zero count dropped
    '9.9.9.9', // no count dropped
    '', // blank dropped
  ].join('\n'));
  assert.equal(m.get('64.62.197.32'), 9);
  assert.equal(m.get('103.159.199.43'), 5);
  assert.equal(m.get('1.2.3.4'), 2);
  assert.equal(m.has('not-an-ip'), false);
  assert.equal(m.has('5.6.7.8'), false);
  assert.equal(m.has('9.9.9.9'), false);
  assert.equal(m.size, 3);
  assert.deepEqual(parseIpsum(''), new Map());
  assert.deepEqual(parseIpsum(null), new Map());
});

test('Censys v2 aggregate → total + per-country top; junk buckets dropped', () => {
  const c = normalizeCensysAggregate({ result: { total: 1234, buckets: [
    { key: 'US', count: 800 }, { key: 'cn', count: 300 }, { key: 'ZZ9', count: 10 }, { key: 'RU', count: 0 },
  ] } });
  assert.equal(c.total, 1234);
  assert.deepEqual(c.top, [{ country: 'US', count: 800 }, { country: 'CN', count: 300 }]);
  // no total given → summed from buckets
  assert.equal(normalizeCensysAggregate({ result: { buckets: [{ key: 'US', count: 5 }] } }).total, 5);
  assert.deepEqual(normalizeCensysAggregate({}).top, []);
  assert.deepEqual(normalizeCensysAggregate(null).top, []);
});

test('VulnCheck KEV index → recent exploited CVEs, newest first; bad rows dropped', () => {
  const rows = normalizeVulncheckKev({ data: [
    { cve: ['cve-2024-1111'], vulnerabilityName: 'RCE', vendorProject: 'Acme', product: 'Gateway', date_added: '2026-11-20T00:00:00Z', knownRansomwareCampaignUse: 'Known', vulncheck_reported_exploitation: [{ url: 'https://ref/1' }, { url: 'https://ref/2' }] },
    { cve: ['CVE-2023-2222'], vulnerabilityName: 'Auth bypass', vendorProject: 'Globex', product: 'VPN', date_added: '2026-11-25', knownRansomwareCampaignUse: 'Unknown' },
    { cve: ['not-a-cve'], date_added: '2026-11-27' }, // dropped
  ] }, 10);
  assert.equal(rows.length, 2);
  assert.equal(rows[0].cve, 'CVE-2023-2222'); // newest date_added first
  assert.equal(rows[0].ransomware, false); // "Unknown" must NOT flag as ransomware (it contains "known")
  const acme = rows.find((r) => r.cve === 'CVE-2024-1111');
  assert.equal(acme.ransomware, true);
  assert.deepEqual(acme.reportedBy, ['https://ref/1', 'https://ref/2']);
  assert.equal(acme.vendor, 'Acme');
  assert.deepEqual(normalizeVulncheckKev({}), []);
  assert.deepEqual(normalizeVulncheckKev(null), []);
});

test('CrowdSec CTI smoke → behavior-labeled reputation; bad payloads → null', () => {
  const cs = normalizeCrowdsec({
    reputation: 'malicious', confidence: 'high', as_name: 'EVIL-AS',
    location: { country: 'ru' },
    behaviors: [{ name: 'http:scan', label: 'HTTP Scan' }, { name: 'ssh:bruteforce', label: 'SSH Bruteforce' }],
    classifications: { classifications: [{ name: 'community-blocklist', label: 'CrowdSec Community Blocklist' }], false_positives: [] },
    history: { last_seen: '2026-11-27T00:00:00Z' },
    scores: { overall: { aggressiveness: 5 } },
  });
  assert.equal(cs.reputation, 'malicious');
  assert.equal(cs.confidence, 'high');
  assert.deepEqual(cs.behaviors, ['HTTP Scan', 'SSH Bruteforce']);
  assert.deepEqual(cs.classifications, ['CrowdSec Community Blocklist']);
  assert.equal(cs.falsePositive, false);
  assert.equal(cs.country, 'RU');
  assert.equal(cs.lastSeen, '2026-11-27T00:00:00Z');
  // false-positive flag surfaces honestly
  assert.equal(normalizeCrowdsec({ reputation: 'suspicious', classifications: { false_positives: [{ name: 'seo' }] } }).falsePositive, true);
  assert.equal(normalizeCrowdsec(null), null);
  assert.equal(normalizeCrowdsec('nope'), null);
});

test('VirusTotal v3 IP report → compact reputation; bad payloads → null', () => {
  const vt = normalizeVirusTotalIp({
    data: { attributes: {
      last_analysis_stats: { malicious: 12, suspicious: 3, harmless: 40, undetected: 30, timeout: 1 },
      reputation: -40, as_owner: 'EVIL-AS', country: 'ru',
    } },
  });
  assert.equal(vt.malicious, 12);
  assert.equal(vt.suspicious, 3);
  assert.equal(vt.total, 86); // 12+3+40+30+1
  assert.equal(vt.asOwner, 'EVIL-AS');
  assert.equal(vt.country, 'RU');
  assert.equal(vt.reputation, -40);
  assert.equal(normalizeVirusTotalIp({}), null);
  assert.equal(normalizeVirusTotalIp(null), null);
});
