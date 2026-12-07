import test from 'node:test';
import assert from 'node:assert/strict';
import { parseMirage } from '../anansi/attack-sources.js';
import {
  kevIndex,
  vulncheckIndex,
  pocFromSearch,
  disclosureFromGhsa,
  firingByCve,
  weaponizationClock,
  buildArsenal,
  filterArsenalByCountries,
  arsenalSummary,
} from './arsenal.js';

const HEADER = 'ip,asn,as_org,country,first_seen,last_seen,services,tags,cves,kev,attack,sensors,networks,hits,confidence';
const MIRAGE_CSV = [
  HEADER,
  '1.1.1.10,4134,China Telecom,CN,2026-12-01T04:00:00Z,2026-12-06T10:00:00Z,https,web-exploit,CVE-2024-3400;cve-2021-44228,true,T1190;T1059,5,3,40,90',
  '2.2.2.20,16276,"OVH SAS, FR",FR,2026-12-02T00:00:00Z,2026-12-05T00:00:00Z,https,web-exploit,CVE-2024-3400,true,T1190,3,2,10,70',
  '3.3.3.30,14061,DigitalOcean,US,2026-12-03T00:00:00Z,2026-12-04T00:00:00Z,ssh,,CVE-2024-6387,false,T1110,2,1,5,50',
  '4.4.4.40,14061,DigitalOcean,US,2026-12-03T00:00:00Z,2026-12-04T00:00:00Z,ssh,bruteforce,,false,T1110,2,1,99,60',
].join('\n');

const NOW = Date.parse('2026-12-07T12:00:00Z');

test('parseMirage now also keeps cves, kev and sighting window (additive)', () => {
  const rows = parseMirage(MIRAGE_CSV);
  const a = rows.find((r) => r.ip === '1.1.1.10');
  assert.deepEqual(a.cves, ['CVE-2024-3400', 'CVE-2021-44228'], 'normalized to upper case');
  assert.equal(a.kev, true);
  assert.equal(a.firstSeen, '2026-12-01T04:00:00Z');
  assert.equal(rows.find((r) => r.ip === '2.2.2.20').asOrg, 'OVH SAS, FR', 'quoted comma org still parses');
  assert.deepEqual(rows.find((r) => r.ip === '4.4.4.40').cves, []);
});

test('kevIndex reads the whole CISA catalog with exact ransomware match', () => {
  const m = kevIndex({ vulnerabilities: [
    { cveID: 'CVE-2024-3400', dateAdded: '2024-04-12', vulnerabilityName: 'PAN-OS Command Injection', vendorProject: 'Palo Alto Networks', product: 'PAN-OS', knownRansomwareCampaignUse: 'Known' },
    { cveID: 'CVE-2021-44228', dateAdded: '2021-12-10', knownRansomwareCampaignUse: 'Unknown' },
    { cveID: 'garbage' },
  ] });
  assert.equal(m.size, 2);
  assert.equal(m.get('CVE-2024-3400').ransomware, true);
  assert.equal(m.get('CVE-2021-44228').ransomware, false, '"Unknown" must not match "known"');
});

test('pocFromSearch keeps exact-CVE, non-fork repos; earliest creation date', () => {
  const p = pocFromSearch('CVE-2024-3400', { items: [
    { name: 'CVE-2024-3400-poc', full_name: 'a/x', created_at: '2024-04-16T00:00:00Z', stargazers_count: 50, html_url: 'https://github.com/a/x' },
    { name: 'scanner', description: 'checks CVE-2024-3400', full_name: 'b/y', created_at: '2024-04-15T00:00:00Z', stargazers_count: 5 },
    { name: 'CVE-2024-34001', full_name: 'c/z', created_at: '2024-01-01T00:00:00Z' },
    { name: 'CVE-2024-3400-fork', full_name: 'd/w', created_at: '2024-04-01T00:00:00Z', fork: true },
  ] });
  assert.equal(p.checked, true);
  assert.equal(p.count, 2);
  assert.equal(p.firstCreated, '2024-04-15');
  assert.equal(p.top[0].repo, 'a/x', 'top sorted by stars');
});

test('pocFromSearch rejects a longer CVE id that merely starts with the wanted one', () => {
  const p = pocFromSearch('CVE-2024-3400', { items: [{ name: 'CVE-2024-34001', full_name: 'c/z', created_at: '2024-01-01T00:00:00Z' }] });
  assert.equal(p.count, 0);
});

test('disclosureFromGhsa picks the earliest publish day', () => {
  assert.equal(disclosureFromGhsa([{ published_at: '2024-04-13T00:00:00Z' }, { published_at: '2024-04-12T10:00:00Z' }]), '2024-04-12');
  assert.equal(disclosureFromGhsa(null), '');
});

test('firingByCve counts distinct shooters per CVE with country/ASN/technique tallies', () => {
  const by = firingByCve(parseMirage(MIRAGE_CSV));
  const e = by.get('CVE-2024-3400');
  assert.equal(e.shooters.size, 2);
  assert.equal(e.hits, 50);
  assert.equal(e.countries.get('CN'), 1);
  assert.equal(e.firstSeen, '2026-12-01T04:00:00Z');
  assert.ok(!by.has(''), 'attackers with no CVE add nothing');
});

test('weaponizationClock orders known milestones and lists unknowns honestly', () => {
  const c = weaponizationClock({ disclosed: '2024-04-12', pocFirst: '2024-04-16', kevAdded: '2024-04-12', honeypotFirst: '2026-12-01T04:00:00Z', pocChecked: true });
  assert.deepEqual(c.steps.map((s) => [s.id, s.day]), [['disclosed', 0], ['kev', 0], ['poc', 4], ['honeypot', 963]]);
  assert.equal(c.daysToPoc, 4);
  assert.deepEqual(c.unknown.map((u) => u.id), ['exploitdb', 'nuclei', 'metasploit', 'vulncheck']);
  assert.equal(c.honeypotIsWindowBound, true);

  const none = weaponizationClock({ honeypotFirst: '2026-12-01T00:00:00Z' });
  assert.equal(none.anchor.id, 'honeypot', 'no disclosure → anchor on earliest known');
  assert.equal(none.daysToPoc, null);
  assert.ok(none.unknown.some((u) => u.id === 'poc'), 'unchecked PoC is unknown, not "none"');
  assert.equal(none.noPublicPoc, false);

  const checkedNone = weaponizationClock({ pocChecked: true });
  assert.equal(checkedNone.noPublicPoc, true);
  assert.ok(!checkedNone.unknown.some((u) => u.id === 'poc'));
});

test('buildArsenal ranks by shooters then hits and attaches every flag with provenance', () => {
  const mirage = parseMirage(MIRAGE_CSV);
  const kev = kevIndex({ vulnerabilities: [{ cveID: 'CVE-2024-3400', dateAdded: '2024-04-12', vulnerabilityName: 'PAN-OS', knownRansomwareCampaignUse: 'Known' }] });
  const epss = new Map([['CVE-2024-3400', { epss: 0.97, percentile: 0.999 }]]);
  const poc = new Map([['CVE-2024-3400', { checked: true, count: 2, firstCreated: '2024-04-15', top: [] }]]);
  const disclosure = new Map([['CVE-2024-3400', '2024-04-12']]);
  const list = buildArsenal({ mirage, kev, epss, poc, disclosure, vulncheck: vulncheckIndex([]) });

  assert.deepEqual(list.map((e) => e.cve), ['CVE-2024-3400', 'CVE-2021-44228', 'CVE-2024-6387']);
  const top = list[0];
  assert.equal(top.shooters, 2);
  assert.equal(top.kev.listed, true);
  assert.equal(top.ransomware, true);
  assert.equal(top.epss.score, 0.97);
  assert.equal(top.poc.count, 2);
  assert.equal(top.clock.daysToPoc, 3);
  const log4 = list.find((e) => e.cve === 'CVE-2021-44228');
  assert.equal(log4.kev.listed, false, 'not in the KEV map we were given');
  assert.equal(log4.epss, null, 'unknown EPSS stays null');
  assert.equal(log4.poc.checked, false);
});

test('region filter recomputes shooters for a region only', () => {
  const mirage = parseMirage(MIRAGE_CSV);
  const eu = buildArsenal({ mirage: filterArsenalByCountries(mirage, ['fr']) });
  assert.deepEqual(eu.map((e) => [e.cve, e.shooters]), [['CVE-2024-3400', 1]]);
});

test('arsenalSummary counts in-use CVEs, KEV, ransomware, PoCs and exploit shooters', () => {
  const mirage = parseMirage(MIRAGE_CSV);
  const kev = kevIndex({ vulnerabilities: [{ cveID: 'CVE-2024-3400', dateAdded: '2024-04-12', knownRansomwareCampaignUse: 'Known' }] });
  const poc = new Map([['CVE-2024-6387', { checked: true, count: 1, firstCreated: '2026-12-05', top: [] }]]);
  const s = arsenalSummary(buildArsenal({ mirage, kev, poc }), { now: NOW, mirage });
  assert.deepEqual(s, { cvesInUse: 3, kevInUse: 1, ransomwareInUse: 1, withPublicPoc: 1, withExploitDb: 0, withNucleiTemplate: 0, withMetasploitModule: 0, newlyArmed: 1, shooters: 3 });
});

// ── milestone sources ──────────────────────────────────────────────────────
import { parseCsv, exploitdbIndex, nucleiIndex, metasploitIndex, firstCommitDate, milestoneFor } from './arsenal.js';

test('parseCsv handles quotes, escaped quotes, embedded commas and newlines', () => {
  const rows = parseCsv('a,b,c\r\n1,"x, ""y""",3\n2,"multi\nline",4\n');
  assert.deepEqual(rows, [['a', 'b', 'c'], ['1', 'x, "y"', '3'], ['2', 'multi\nline', '4']]);
});

test('exploitdbIndex maps CVE codes to earliest entry, by header name', () => {
  const csv = [
    'id,file,description,date_published,author,type,platform,port,date_added,date_updated,verified,codes,tags,aliases,screenshot_url,application_url,source_url',
    '51234,exploits/x.py,"Palo Alto PAN-OS 11 - RCE, unauthenticated",2024-04-19,someone,remote,hardware,443,2024-04-19,2024-04-19,1,CVE-2024-3400,,,,,',
    '51199,exploits/y.py,PAN-OS earlier,2024-04-17,other,webapps,hardware,,2024-04-17,2024-04-17,0,CVE-2024-3400;OSVDB-1,,,,,',
    '50000,exploits/z.txt,Log4j,2021-12-14,a,remote,java,,2021-12-14,2021-12-14,1,CVE-2021-44228;CVE-2021-45046,,,,,',
  ].join('\n');
  const m = exploitdbIndex(csv);
  assert.equal(m.get('CVE-2024-3400').date, '2024-04-17');
  assert.equal(m.get('CVE-2024-3400').count, 2);
  assert.equal(m.get('CVE-2024-3400').items[0].description, 'Palo Alto PAN-OS 11 - RCE, unauthenticated');
  assert.equal(m.get('CVE-2021-45046').count, 1, 'every CVE in codes is indexed');
  assert.equal(exploitdbIndex('totally,different\n1,2').size, 0, 'unknown layout → nothing, not a guess');
});

test('nucleiIndex reads the JSON-lines CVE index (as published upstream)', () => {
  const text = [
    '{"ID":"CVE-2024-3400","Info":{"Name":"PAN-OS GlobalProtect - Command Injection","Severity":"critical"},"file_path":"http/cves/2024/CVE-2024-3400.yaml"}',
    'not json',
    '{"ID":"cve-2021-44228","Info":{"Name":"Log4j","Severity":"Critical"},"file_path":"http/cves/2021/CVE-2021-44228.yaml"}',
  ].join('\n');
  const m = nucleiIndex(text);
  assert.equal(m.size, 2);
  assert.equal(m.get('CVE-2024-3400').path, 'http/cves/2024/CVE-2024-3400.yaml');
  assert.equal(m.get('CVE-2021-44228').severity, 'critical');
});

test('metasploitIndex reads module metadata; exploits sort before auxiliary', () => {
  const m = metasploitIndex({
    aux: { fullname: 'auxiliary/scanner/http/log4shell_scanner', name: 'Log4Shell scanner', type: 'auxiliary', rank: 300, path: '/modules/auxiliary/scanner/http/log4shell_scanner.rb', references: ['CVE-2021-44228', 'URL-x'] },
    exp: { fullname: 'exploit/multi/http/log4shell_header_injection', name: 'Log4Shell HTTP Header Injection', type: 'exploit', rank: 600, check: true, path: '/modules/exploits/multi/http/log4shell_header_injection.rb', references: ['CVE-2021-44228'] },
    none: { fullname: 'post/x', references: ['OSVDB-1'] },
  });
  const list = m.get('CVE-2021-44228');
  assert.equal(list.length, 2);
  assert.equal(list[0].type, 'exploit');
  assert.equal(list[0].rank, 'excellent');
  assert.equal(list[0].path, 'modules/exploits/multi/http/log4shell_header_injection.rb');
  assert.equal(m.size, 1);
});

test('firstCommitDate takes the oldest commit', () => {
  assert.equal(firstCommitDate([{ commit: { author: { date: '2024-05-01T00:00:00Z' } } }, { commit: { author: { date: '2024-04-16T09:00:00Z' } } }]), '2024-04-16');
  assert.equal(firstCommitDate({ message: 'rate limited' }), '');
});

test('milestoneFor: unknown when not loaded, absent when missing, undated when date pending', () => {
  assert.equal(milestoneFor(null, 'CVE-1999-0001').status, 'unknown');
  const idx = new Map([['CVE-2024-3400', { path: 'x' }]]);
  assert.equal(milestoneFor(idx, 'CVE-2024-9999').status, 'absent');
  assert.deepEqual([milestoneFor(idx, 'CVE-2024-3400').status, milestoneFor(idx, 'CVE-2024-3400').date], ['present', '']);
  assert.equal(milestoneFor(idx, 'CVE-2024-3400', { dates: new Map([['CVE-2024-3400', '2024-04-17T00:00:00Z']]) }).date, '2024-04-17');
});

test('full clock: Exploit-DB, Nuclei and Metasploit slot in; undated and absent are reported, not invented', () => {
  const mirage = parseMirage(MIRAGE_CSV);
  const list = buildArsenal({
    mirage,
    disclosure: new Map([['CVE-2024-3400', '2024-04-12']]),
    poc: new Map([['CVE-2024-3400', { checked: true, count: 3, firstCreated: '2024-04-16', top: [] }]]),
    kev: kevIndex({ vulnerabilities: [{ cveID: 'CVE-2024-3400', dateAdded: '2024-04-12' }] }),
    exploitdb: new Map([['CVE-2024-3400', { date: '2024-04-17', count: 1, items: [] }]]),
    nuclei: new Map([['CVE-2024-3400', { path: 'http/cves/2024/CVE-2024-3400.yaml', severity: 'critical' }], ['CVE-2021-44228', { path: 'p' }]]),
    nucleiDates: new Map([['CVE-2024-3400', '2024-04-16']]),
    metasploit: new Map([['CVE-2024-3400', [{ fullname: 'exploit/linux/http/panos_telemetry_cmd_exec', type: 'exploit', rank: 'excellent', path: 'modules/exploits/linux/http/panos_telemetry_cmd_exec.rb' }]]]),
    metasploitDates: new Map([['CVE-2024-3400', '2024-04-17']]),
  });
  const pan = list.find((e) => e.cve === 'CVE-2024-3400');
  assert.deepEqual(pan.clock.steps.map((s) => s.id), ['disclosed', 'kev', 'poc', 'nuclei', 'exploitdb', 'metasploit', 'honeypot']);
  assert.equal(pan.clock.daysToNuclei, 4);
  assert.equal(pan.clock.daysToMetasploit, 5);
  assert.equal(pan.armed, true);
  assert.ok(pan.clock.nucleiToHoneypotDays > 0);

  const log4 = list.find((e) => e.cve === 'CVE-2021-44228');
  assert.equal(log4.nuclei.status, 'present');
  assert.ok(log4.clock.undated.some((u) => u.id === 'nuclei'), 'template exists but commit date pending → undated');
  assert.ok(log4.clock.absent.some((u) => u.id === 'metasploit'), 'checked index, no module → absent');
  assert.ok(log4.clock.absent.some((u) => u.id === 'exploitdb'));
});
