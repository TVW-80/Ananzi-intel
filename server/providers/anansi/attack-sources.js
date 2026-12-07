// Ananzi attack-map sources: endpoints, parsers and normalizers.
//
// Everything here is pure (no network, no clock) so it is unit-tested with
// fixtures; attack-map.js does the fetching, caching and merging.
//
//   Cloudflare Radar   DDoS / web-attack origin→target country pairs, hit industries
//   blocklist.de       IPs that attacked its members' servers in 48h, per service
//   abuse.ch           ThreatFox IOCs (malware family) + URLhaus malware URLs
//   AlienVault OTX     community threat "pulses" (campaign reports)
//   GreyNoise          mass scanner vs. targeted, per IP
//   Spamhaus DROP      criminal / hijacked netblocks
//   Tor Project        current Tor exit relays
//   CISA KEV           vulnerabilities exploited in the wild

export const URLS = Object.freeze({
  radar: 'https://api.cloudflare.com/client/v4/radar/attacks',
  blocklist: (service) => `https://lists.blocklist.de/lists/${service}.txt`,
  greynoise: (ip) => `https://api.greynoise.io/v3/community/${ip}`,
  // ip-api.com: keyless (HTTP only, 45/min, non-commercial) geolocation + the
  // infrastructure flags that say WHAT kind of address this is (hosting/proxy/mobile).
  ipApi: (ip) => `http://ip-api.com/json/${ip}?fields=status,message,country,countryCode,regionName,city,lat,lon,isp,org,as,asname,reverse,mobile,proxy,hosting,query`,
  crowdsec: (ip) => `https://cti.api.crowdsec.net/v2/smoke/${ip}`,
  // Cloudflare Security Center IP Intelligence: Cloudflare's own threat-category
  // verdict + infrastructure type for an IP. Account-scoped — needs CLOUDFLARE_ACCOUNT_ID
  // and a token with Account › Intel:Read (plus the plan entitlement). A second
  // opinion from a source that sees a huge slice of global traffic.
  cfIntelIp: (account, ip) => `https://api.cloudflare.com/client/v4/accounts/${account}/intel/ip?ipv4=${encodeURIComponent(ip)}`,
  vulncheckKev: (limit = 100) => `https://api.vulncheck.com/v3/index/vulncheck-kev?limit=${limit}`,
  censysAggregate: (query, field = 'location.country_code', buckets = 20) =>
    `https://search.censys.io/api/v2/hosts/aggregate?q=${encodeURIComponent(query)}&field=${encodeURIComponent(field)}&num_buckets=${buckets}`,
  // IPsum: ~146k malicious IPs aggregated from 30+ public blocklists, each
  // scored by how many lists flag it (keyless, GitHub, rebuilt daily).
  ipsum: 'https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt',
  // DigitalSide OSINT Threat-Intel: malicious IPs from analysed malware samples
  // and honeypots over the last 7 days (keyless, GitHub mirror of osint.digitalside.it).
  digitalside: 'https://raw.githubusercontent.com/davidonzo/Threat-Intel/master/lists/latestips.txt',
  // OffSeq Mirage: handshake-verified honeypot attackers, rebuilt daily, with ASN,
  // country, targeted service, ATT&CK techniques and a confidence score. Keyless,
  // CC BY 4.0 (credit "OffSeq Mirage" + link). The honeypot-telemetry dimension.
  mirage: 'https://feeds.offseq.com/mirage-feed/latest/attackers-7d.csv',
  mirageUrls: 'https://feeds.offseq.com/mirage-feed/latest/urls-7d.txt', // honeypot-captured payload/C2 URLs
  // NadSec-Online: a public T-Pot honeypot network (Sydney) exposing a keyless
  // REST API. top-threats is its highest-volume source IPs with its own 0–100
  // threat score, hosting org, sensors hit and ports — honeypot-verified attackers.
  nadsecThreats: 'https://api.nadsec.online/api/ip/top-threats?hours=24&limit=150',
  // TweetFeed: community IOCs curated by security researchers on X/Twitter, each
  // tagged with a named malware family or #phishing, with the reporter. Keyless JSON.
  tweetfeed: 'https://api.tweetfeed.live/v1/week/ip',
  // phishunt.io: active phishing sites, each pre-geolocated with the targeted
  // brand, hosting country, ASN and cross-feed verdicts. Keyless, CC0 (GitHub mirror).
  phishunt: 'https://raw.githubusercontent.com/0xDanielLopez/phishunt-feed/main/feed.json',
  // High-volume attacker-IP lists for the worldwide scatter (all keyless).
  cins: 'https://cinsscore.com/list/ci-badguys.txt',
  etCompromised: 'https://rules.emergingthreats.net/blockrules/compromised-ips.txt',
  blocklistAll: 'https://lists.blocklist.de/lists/all.txt',
  feodoIps: 'https://feodotracker.abuse.ch/downloads/ipblocklist.json',
  threatfox: 'https://threatfox-api.abuse.ch/api/v1/',
  urlhaus: 'https://urlhaus-api.abuse.ch/v1/urls/recent/limit/200/',
  otx: 'https://otx.alienvault.com/api/v1/pulses/subscribed?limit=20&page=1',
  dropJson: 'https://www.spamhaus.org/drop/drop_v4.json',
  dropTxt: 'https://www.spamhaus.org/drop/drop.txt',
  tor: 'https://check.torproject.org/torbulkexitlist',
  kev: 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
  bgpHijacks: 'https://api.cloudflare.com/client/v4/radar/bgp/hijacks/events?dateRange=7d&per_page=15&sortBy=TIME&sortOrder=DESC&minConfidence=7&format=json',
  bgpLeaks: 'https://api.cloudflare.com/client/v4/radar/bgp/leaks/events?dateRange=7d&per_page=10&sortBy=TIME&sortOrder=DESC&format=json',
  malwarebazaar: 'https://mb-api.abuse.ch/api/v1/',
  sslbl: 'https://sslbl.abuse.ch/blacklist/sslipblacklist.csv',
  hibp: 'https://haveibeenpwned.com/api/v3/breaches',
  epss: (cves) => `https://api.first.org/data/v1/epss?cve=${cves.map(encodeURIComponent).join(',')}`,
  poc: (year) => `https://api.github.com/search/repositories?q=${encodeURIComponent(`CVE-${year} in:name`)}&sort=updated&order=desc&per_page=30`,
  icsAdvisories: 'https://www.cisa.gov/cybersecurity-advisories/ics-advisories.xml',
  openphish: 'https://raw.githubusercontent.com/openphish/public_feed/main/feed.txt',
  c2intel: 'https://raw.githubusercontent.com/drb-ra/C2IntelFeeds/master/feeds/IPC2s-30day.csv',
  malpedia: 'https://malpedia.caad.fkie.fraunhofer.de/api/get/families',
  // Shodan InternetDB: keyless, free, no query credits — per-IP open ports,
  // detected software (CPEs), hostnames, tags and known vulnerabilities (CVEs).
  internetdb: (ip) => `https://internetdb.shodan.io/${ip}`,
  // VirusTotal v3 IP reputation (free public key, x-apikey header, 4 req/min).
  virustotalIp: (ip) => `https://www.virustotal.com/api/v3/ip_addresses/${ip}`,
  // Shodan free count API (facets): how many hosts expose a service, never
  // which hosts. No query credits.
  shodanCount: (key, query, facets) =>
    `https://api.shodan.io/shodan/host/count?${new URLSearchParams({ key, query, facets })}`,
});

/** The exposure scoreboard's services — each a free Shodan count query. */
/** Censys host-search queries matching EXPOSURE_QUERIES by id — Censys's own
 *  syntax, so it's a genuine second opinion, not a re-run of the Shodan query. */
export const CENSYS_EXPOSURE_QUERIES = Object.freeze([
  { id: 'rdp', query: 'services.port: 3389' },
  { id: 'telnet', query: 'services.port: 23' },
  { id: 'smb', query: 'services.port: 445' },
  { id: 'databases', query: 'services.service_name: {MONGODB, ELASTICSEARCH, REDIS}' },
  { id: 'ics', query: 'labels: ics' },
  { id: 'cameras', query: 'labels: camera' },
]);

export const EXPOSURE_QUERIES = Object.freeze([
  { id: 'rdp', label: 'Remote Desktop (RDP)', query: 'port:3389', plain: 'Windows Remote Desktop open to the internet — a top way ransomware crews break in.', technical: 'Shodan host/count port:3389.' },
  { id: 'telnet', label: 'Telnet', query: 'port:23', plain: 'Old, unencrypted remote logins — the doorway IoT botnets like Mirai walk through.', technical: 'Shodan host/count port:23.' },
  { id: 'smb', label: 'Windows file sharing (SMB)', query: 'port:445', plain: 'Windows file sharing exposed — how WannaCry spread.', technical: 'Shodan host/count port:445.' },
  { id: 'databases', label: 'Open databases', query: 'product:MongoDB,Elastic,Redis', plain: 'Databases (MongoDB, Elasticsearch, Redis) reachable from the internet, often with no password.', technical: 'Shodan host/count product:MongoDB,Elastic,Redis.' },
  { id: 'ics', label: 'Industrial control systems', query: 'tag:ics', plain: 'Factory, utility and port control systems answering openly online.', technical: 'Shodan host/count tag:ics.' },
  { id: 'cameras', label: 'Cameras', query: 'screenshot.label:webcam', plain: 'Internet-exposed cameras, often on default passwords.', technical: 'Shodan host/count screenshot.label:webcam.' },
]);

const str = (v) => (v === null || v === undefined ? '' : String(v).trim());
const num = (v) => {
  const n = Number(str(v).replace(/,/g, ''));
  return Number.isFinite(n) ? n : 0;
};

// ── IPv4 helpers ─────────────────────────────────────────────────────────────
export function ipToInt(ip) {
  const p = str(ip).split('.');
  if (p.length !== 4 || p.some((x) => !/^\d{1,3}$/.test(x) || Number(x) > 255)) return null;
  return ((Number(p[0]) << 24) >>> 0) + (Number(p[1]) << 16) + (Number(p[2]) << 8) + Number(p[3]);
}

/** Plain IP-per-line lists (blocklist.de, Tor bulk exit list). */
export function parseIpList(text) {
  const out = [];
  for (const line of String(text || '').split(/\r?\n/)) {
    const ip = line.trim().split(/[\s;#]/)[0];
    if (ipToInt(ip) !== null) out.push(ip);
  }
  return out;
}

/** Spamhaus DROP: NDJSON (drop_v4.json) or the legacy "cidr ; SBL" text. Sorted ranges. */
export function parseDrop(text) {
  const ranges = [];
  for (const raw of String(text || '').split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith(';')) continue;
    let cidr = '';
    let sbl = '';
    if (line.startsWith('{')) {
      try {
        const o = JSON.parse(line);
        cidr = str(o.cidr);
        sbl = str(o.sblid);
      } catch {
        continue;
      }
    } else {
      [cidr, sbl] = line.split(';').map((s) => s.trim());
    }
    const [base, bits] = cidr.split('/');
    const start = ipToInt(base);
    const b = Number(bits);
    if (start === null || !Number.isInteger(b) || b < 0 || b > 32) continue;
    const size = 2 ** (32 - b);
    const s = Math.floor(start / size) * size;
    ranges.push({ start: s, end: s + size - 1, cidr, sbl });
  }
  return ranges.sort((a, b) => a.start - b.start);
}

/** Binary search a sorted range list. */
export function findRange(ip, ranges) {
  const n = ipToInt(ip);
  if (n === null) return null;
  let lo = 0;
  let hi = ranges.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    const r = ranges[mid];
    if (n < r.start) hi = mid - 1;
    else if (n > r.end) lo = mid + 1;
    else return r;
  }
  return null;
}

// ── High-volume attacker-IP feeds (for the worldwide scatter) ────────────────
// CINS Army, Emerging Threats and blocklist.de/all are plain IP-per-line lists;
// Feodo Tracker is JSON and already carries country + malware family. Merged,
// deduped and ranked by how many lists corroborate each IP, then geolocated
// per-IP so the globe fills with city-level sources instead of one dot per
// country.

/** Feodo Tracker ipblocklist.json → botnet C2 source IPs with country + malware. */
export function parseFeodoIps(payload) {
  const rows = Array.isArray(payload) ? payload : [];
  const out = [];
  for (const r of rows) {
    const ip = str(r?.ip_address);
    if (ipToInt(ip) === null) continue;
    out.push({
      ip,
      port: num(r.port) || null,
      country: str(r.country).toUpperCase().slice(0, 2),
      malware: str(r.malware),
      lastOnline: str(r.last_online),
    });
  }
  return out;
}

/**
 * Merge the attacker-IP feeds into one deduped, ranked set. Each IP is tagged
 * with which lists named it (more lists = more corroborated = ranked higher);
 * country/port/malware flow through when a source supplies them.
 * @returns {Array<{ip, sources: string[], country, port, malware}>}
 */
export function buildAttackerIps(feeds = {}, { limit = 800 } = {}) {
  const { cins = '', et = '', blocklistAll = '', feodo = [], digitalside = '', mirage = [], tweetfeed = [], nadsec = [] } = feeds;
  const byIp = new Map();
  const add = (ip, source, extra = {}) => {
    if (ipToInt(ip) === null) return;
    const cur = byIp.get(ip) || { ip, sources: [], country: '', port: null, malware: '', honeypot: null, community: null };
    if (!cur.sources.includes(source)) cur.sources.push(source);
    if (extra.country && !cur.country) cur.country = extra.country;
    if (extra.port && !cur.port) cur.port = extra.port;
    if (extra.malware && !cur.malware) cur.malware = extra.malware;
    if (extra.honeypot && !cur.honeypot) cur.honeypot = extra.honeypot;
    if (extra.community && !cur.community) cur.community = extra.community;
    byIp.set(ip, cur);
  };
  for (const ip of parseIpList(cins)) add(ip, 'CINS Army');
  for (const ip of parseIpList(et)) add(ip, 'Emerging Threats');
  for (const ip of parseIpList(blocklistAll)) add(ip, 'blocklist.de');
  for (const ip of parseIpList(digitalside)) add(ip, 'DigitalSide OSINT');
  for (const m of Array.isArray(mirage) ? mirage : []) {
    add(m?.ip, 'OffSeq Mirage (honeypot)', {
      country: m?.country,
      honeypot: { services: m?.services, tags: m?.tags, attack: m?.attack || [], confidence: m?.confidence, sensors: m?.sensors, networks: m?.networks, asn: m?.asn, asOrg: m?.asOrg },
    });
  }
  for (const t of Array.isArray(tweetfeed) ? tweetfeed : []) {
    add(t?.ip, 'TweetFeed (community)', { community: { tag: t?.tag, user: t?.user } });
  }
  for (const n of Array.isArray(nadsec) ? nadsec : []) {
    add(n?.ip, 'NadSec honeypot', {
      country: n?.country, // already a 2-letter code at merge time
      honeypot: { services: (n?.honeypots || []).join(', '), confidence: n?.score, ports: n?.ports, asOrg: n?.org },
    });
  }
  for (const f of Array.isArray(feodo) ? feodo : []) {
    add(f?.ip, 'Feodo C2', { country: f?.country, port: f?.port, malware: f?.malware });
  }
  return [...byIp.values()]
    .sort((a, b) => b.sources.length - a.sources.length || a.ip.localeCompare(b.ip))
    .slice(0, limit);
}

/**
 * phishunt.io feed → active phishing sites with the targeted brand and hosting
 * country (already resolved, so no DNS/geo lookup needed). Country is a full
 * name here; the caller maps it to an ISO code. Pure.
 */
export function parsePhishunt(payload, { limit = 600 } = {}) {
  const rows = Array.isArray(payload) ? payload : [];
  const out = [];
  for (const r of rows) {
    const host = str(r?.domain || r?.url);
    if (!host) continue;
    out.push({ host, brand: str(r?.company), countryName: str(r?.country) });
  }
  return out.slice(0, limit);
}

/**
 * TweetFeed community IOC feed → malicious-IP records with their named-threat
 * tag and the researcher who reported it. Shape: [{date,user,type,value,tags[],
 * tweet}]; we keep type==="ip" rows only. Pure.
 */
export function normalizeTweetFeed(payload, { limit = 300 } = {}) {
  const rows = Array.isArray(payload) ? payload : [];
  const out = [];
  for (const r of rows) {
    if (str(r?.type) !== 'ip') continue;
    const ip = str(r?.value);
    if (ipToInt(ip) === null) continue;
    const tags = Array.isArray(r?.tags) ? r.tags.map(str).filter(Boolean) : [];
    out.push({ ip, tag: tags.join(' '), user: str(r?.user), date: str(r?.date).slice(0, 10) });
  }
  return out.slice(0, limit);
}

/** One CSV line → fields, honouring double-quoted fields with embedded commas. */
function csvRow(line) {
  const out = [];
  let cur = '';
  let q = false;
  for (let i = 0; i < line.length; i += 1) {
    const c = line[i];
    if (q) {
      if (c === '"') { if (line[i + 1] === '"') { cur += '"'; i += 1; } else q = false; }
      else cur += c;
    } else if (c === '"') q = true;
    else if (c === ',') { out.push(cur); cur = ''; }
    else cur += c;
  }
  out.push(cur);
  return out;
}

/**
 * OffSeq Mirage attackers-7d.csv → honeypot-verified attacker records. Every row
 * is an IP caught attacking decoy systems across multiple sensors/networks, so
 * it's observed behaviour, not just a listing. Columns:
 * ip,asn,as_org,country,first_seen,last_seen,services,tags,cves,kev,attack,
 * sensors,networks,hits,confidence  (attack = ATT&CK technique ids, ';'-joined).
 * Sorted by confidence (then hits), capped. Pure.
 */
export function parseMirage(text, { limit = 500 } = {}) {
  const rows = [];
  for (const line of str(text).split(/\r?\n/)) {
    if (!line || line.startsWith('ip,')) continue; // blank or header
    const f = csvRow(line);
    if (f.length < 15) continue;
    const ip = str(f[0]);
    if (ipToInt(ip) === null) continue;
    rows.push({
      ip,
      asn: Number(f[1]) || null,
      asOrg: str(f[2]),
      country: str(f[3]).toUpperCase().slice(0, 2),
      services: str(f[6]),
      tags: str(f[7]),
      // first/last sighting and the CVEs this attacker fired at the decoys
      // (V.E.N.O.M ARSENAL reads these; the attack map ignores them).
      firstSeen: str(f[4]),
      lastSeen: str(f[5]),
      cves: [...new Set(str(f[8]).split(/[;\s]+/).map((c) => c.trim().toUpperCase()).filter((c) => /^CVE-\d{4}-\d{4,7}$/.test(c)))],
      kev: str(f[9]).toLowerCase() === 'true',
      attack: str(f[10]).split(';').map((t) => t.trim()).filter(Boolean),
      sensors: Number(f[11]) || 0,
      networks: Number(f[12]) || 0,
      hits: Number(f[13]) || 0,
      confidence: Number(f[14]) || 0,
    });
  }
  return rows.sort((a, b) => b.confidence - a.confidence || b.hits - a.hits).slice(0, limit);
}

/**
 * OffSeq Mirage urls-7d.txt → honeypot-captured payload/C2 URLs. Keeps the
 * IP-hosted ones (the majority) so the staging server can be geolocated with no
 * DNS lookup. One URL per line. Pure. @returns {{url, ip}[]}
 */
export function parseMirageUrls(text, { limit = 200 } = {}) {
  const out = [];
  for (const line of str(text).split('\n')) {
    const url = str(line);
    if (!url || url[0] === '#') continue;
    const host = (url.match(/^[a-z]+:\/\/([^/:]+)/i) || [])[1] || '';
    if (ipToInt(host) === null) continue; // IP-hosted only — no DNS needed
    out.push({ url, ip: host });
  }
  return out.slice(0, limit);
}

/**
 * NadSec-Online /api/ip/top-threats → honeypot-verified attacker IPs. Pure.
 * country is a full name here (converted to a code at merge time). @returns
 * {{ip, countryName, org, score, honeypots:string[], ports:number[]}[]}
 */
export function parseNadsecThreats(payload, { limit = 150 } = {}) {
  const list = Array.isArray(payload?.threats) ? payload.threats : [];
  const out = [];
  for (const t of list) {
    const ip = str(t?.ip);
    if (ipToInt(ip) === null) continue;
    out.push({
      ip,
      countryName: str(t?.country),
      org: str(t?.org),
      score: Math.max(0, Math.min(100, Number(t?.threat_score_estimate) || 0)),
      honeypots: Array.isArray(t?.honeypots) ? t.honeypots.map((h) => str(h)).filter(Boolean).slice(0, 8) : [],
      ports: Array.isArray(t?.ports) ? t.ports.map((p) => Number(p)).filter((p) => Number.isInteger(p) && p > 0).slice(0, 10) : [],
    });
  }
  return out.slice(0, limit);
}

/**
 * ip-api.com /json response → compact geolocation + network identity. Pure.
 * @returns {{city,region,country,lat,lon,isp,org,as,asname,reverse,mobile,proxy,hosting}|null}
 */
export function normalizeIpApi(payload) {
  if (!payload || payload.status !== 'success') return null;
  return {
    city: str(payload.city), region: str(payload.regionName), country: str(payload.countryCode).toUpperCase(),
    lat: Number(payload.lat), lon: Number(payload.lon),
    isp: str(payload.isp), org: str(payload.org), as: str(payload.as), asname: str(payload.asname),
    reverse: str(payload.reverse),
    mobile: Boolean(payload.mobile), proxy: Boolean(payload.proxy), hosting: Boolean(payload.hosting),
  };
}

const CF_INFRA_LABEL = Object.freeze({ hosting_provider: 'hosting provider', isp: 'ISP', organization: 'organization' });

/**
 * Cloudflare IP Intelligence overview → compact second-opinion verdict. Pure.
 * Shape (from Cloudflare's OpenAPI spec): result[].belongs_to_ref{country,
 * description,type} + result[].risk_types[]{name}. @returns {{country, asOrg,
 * infraType, infraLabel, risks:string[]}|null}
 */
export function normalizeCfIntelIp(payload) {
  const row = Array.isArray(payload?.result) ? payload.result[0] : null;
  if (!row) return null;
  const ref = row.belongs_to_ref || {};
  const type = str(ref.type);
  const risks = Array.isArray(row.risk_types)
    ? [...new Set(row.risk_types.map((r) => str(r?.name)).filter(Boolean))]
    : [];
  const out = {
    country: str(ref.country).toUpperCase(),
    asOrg: str(ref.description),
    infraType: type,
    infraLabel: CF_INFRA_LABEL[type] || type,
    risks,
  };
  // Nothing useful came back (no network identity, no risk tags) → treat as a miss.
  if (!out.asOrg && !out.infraType && !risks.length) return null;
  return out;
}

/**
 * Classify what KIND of place an IP is — the honest answer to "where is the
 * attacker". An IP locates infrastructure, not a person: datacenters are rented
 * or compromised servers, residential lines are usually hijacked victim machines,
 * VPN/proxy addresses hide the true origin, and mobile addresses are city-level at
 * best. This verdict is what makes the geolocation meaningful (or warns it isn't).
 * Pure. @returns {{type,label,plain,technical}|null}
 */
export function classifyInfra(info) {
  if (!info) return null;
  if (info.proxy) return {
    type: 'anon', label: 'VPN / proxy / anonymiser',
    plain: 'A VPN, proxy or Tor exit — the real origin is hidden behind it, so the location is the relay, not the attacker.',
    technical: 'ip-api proxy flag set.',
  };
  if (info.hosting) return {
    type: 'datacenter', label: 'Datacenter / hosting',
    plain: 'A server in a hosting datacenter — almost always a rented or compromised machine, not where a person sits.',
    technical: 'ip-api hosting flag set.',
  };
  if (info.mobile) return {
    type: 'mobile', label: 'Mobile network',
    plain: 'A mobile-carrier address shared by many users behind carrier NAT — locatable to a city at best, never a person.',
    technical: 'ip-api mobile flag set.',
  };
  return {
    type: 'residential', label: 'Residential / business ISP',
    plain: 'A home or business connection — usually a compromised PC, router or IoT device whose owner is a victim, not the attacker.',
    technical: 'ip-api: not hosting/proxy/mobile → fixed-line access network.',
  };
}

/**
 * IPsum feed → Map(ip → number of public blocklists that flag it). Lines are
 * "<ip>\t<count>", with leading "#" comment lines. The count is a strong
 * corroboration signal: an IP on many independent lists is far more certain to
 * be a real offender than one on a single list. Pure.
 */
export function parseIpsum(text) {
  const map = new Map();
  for (const line of str(text).split('\n')) {
    if (!line || line[0] === '#') continue;
    const [ip, n] = line.split(/\s+/);
    const count = Number(n);
    if (ipToInt(ip) !== null && Number.isInteger(count) && count > 0) map.set(ip, count);
  }
  return map;
}

/**
 * VirusTotal v3 IP-address report → a compact reputation summary. Pure.
 * @returns {{malicious, suspicious, harmless, undetected, total, reputation, asOwner, country}|null}
 */
/**
 * CrowdSec CTI "smoke" response → compact IP reputation. CrowdSec is a crowd-
 * sourced network: its verdict comes from what its community of sensors has
 * actually seen this IP DO (behaviors), not just a static list. Shape per the
 * CTI API docs: { reputation, confidence, as_name, location.country,
 * behaviors[], classifications.classifications[], history.last_seen, scores }.
 */
export function normalizeCrowdsec(payload) {
  if (!payload || typeof payload !== 'object') return null;
  const labels = (arr) => (Array.isArray(arr) ? arr.map((b) => str(b?.label || b?.name)).filter(Boolean) : []);
  const reputation = str(payload.reputation).toLowerCase() || 'unknown';
  const behaviors = labels(payload.behaviors).slice(0, 6);
  const classifications = labels(payload.classifications?.classifications).slice(0, 4);
  const falsePositive = (payload.classifications?.false_positives || []).length > 0;
  return {
    reputation, // malicious | suspicious | known | safe | unknown
    confidence: str(payload.confidence).toLowerCase() || null,
    behaviors,
    classifications,
    falsePositive,
    asName: str(payload.as_name) || null,
    country: str(payload.location?.country).toUpperCase().slice(0, 2) || null,
    lastSeen: str(payload.history?.last_seen) || null,
    aggressiveness: Number(payload.scores?.overall?.aggressiveness) || null,
  };
}

export function normalizeVirusTotalIp(payload) {
  const a = payload?.data?.attributes;
  if (!a || typeof a !== 'object') return null;
  const s = a.last_analysis_stats || {};
  const n = (v) => (Number.isFinite(Number(v)) ? Number(v) : 0);
  const malicious = n(s.malicious);
  const suspicious = n(s.suspicious);
  const harmless = n(s.harmless);
  const undetected = n(s.undetected);
  const total = malicious + suspicious + harmless + undetected + n(s.timeout);
  return {
    malicious,
    suspicious,
    harmless,
    undetected,
    total,
    reputation: n(a.reputation),
    asOwner: str(a.as_owner),
    country: str(a.country).toUpperCase().slice(0, 2),
  };
}

// ── Cloudflare Radar ─────────────────────────────────────────────────────────
export function radarUrl(path, params = {}) {
  const q = new URLSearchParams({ dateRange: '1d', format: 'json', ...params });
  return `${URLS.radar}/${path}?${q}`;
}

/** top/attacks → origin→target pairs. */
export function normalizeRadarPairs(payload, layer) {
  const rows = payload?.result?.top_0 || [];
  return rows
    .map((r) => ({
      layer,
      from: { code: str(r.originCountryAlpha2).toUpperCase(), name: str(r.originCountryName) },
      to: { code: str(r.targetCountryAlpha2).toUpperCase(), name: str(r.targetCountryName) },
      value: num(r.value),
    }))
    .filter((r) => r.from.code && r.to.code && r.value > 0);
}

/** top/industry, top/vertical, top/locations/* → [{name, code?, value}] */
export function normalizeRadarTop(payload) {
  const rows = payload?.result?.top_0 || [];
  return rows
    .map((r) => ({
      name: str(r.name || r.targetCountryName || r.originCountryName || r.clientCountryName),
      code: str(r.targetCountryAlpha2 || r.originCountryAlpha2 || r.clientCountryAlpha2).toUpperCase(),
      value: num(r.value),
    }))
    .filter((r) => r.name && r.value > 0);
}

// ── abuse.ch ─────────────────────────────────────────────────────────────────
/** ThreatFox get_iocs → IOCs; ip:port IOCs carry `ip` for geolocation. */
export function normalizeThreatFox(payload) {
  const rows = Array.isArray(payload?.data) ? payload.data : [];
  return rows
    .filter((r) => r && r.ioc)
    .map((r) => {
      const ioc = str(r.ioc);
      const m = ioc.match(/^(\d{1,3}(?:\.\d{1,3}){3})(?::(\d+))?$/);
      return {
        ioc,
        ip: m && ipToInt(m[1]) !== null ? m[1] : '',
        port: m?.[2] ? Number(m[2]) : null,
        iocType: str(r.ioc_type),
        threatType: str(r.threat_type),
        malware: str(r.malware_printable || r.malware),
        confidence: num(r.confidence_level),
        firstSeen: str(r.first_seen),
        tags: Array.isArray(r.tags) ? r.tags.map(str).filter(Boolean) : [],
      };
    });
}

/** URLhaus recent URLs → per-threat counts and the freshest examples. */
export function normalizeUrlhaus(payload) {
  const rows = Array.isArray(payload?.urls) ? payload.urls : [];
  const urls = rows
    .filter((r) => r && r.url)
    .map((r) => ({
      url: str(r.url),
      host: str(r.host),
      status: str(r.url_status),
      threat: str(r.threat),
      tags: Array.isArray(r.tags) ? r.tags.map(str).filter(Boolean) : [],
      dateAdded: str(r.date_added),
      reference: str(r.urlhaus_reference),
    }));
  const tagCounts = new Map();
  for (const u of urls) for (const t of u.tags) tagCounts.set(t, (tagCounts.get(t) || 0) + 1);
  return {
    total: urls.length,
    online: urls.filter((u) => u.status === 'online').length,
    topTags: [...tagCounts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 8).map(([tag, count]) => ({ tag, count })),
    latest: urls.slice(0, 10),
  };
}

// ── AlienVault OTX ───────────────────────────────────────────────────────────
export function normalizeOtx(payload) {
  const rows = Array.isArray(payload?.results) ? payload.results : [];
  return rows
    .filter((p) => p && p.name)
    .map((p) => ({
      id: str(p.id),
      name: str(p.name),
      description: str(p.description),
      author_name: str(p.author_name),
      adversary: str(p.adversary),
      malware_families: Array.isArray(p.malware_families) ? p.malware_families : [],
      industries: Array.isArray(p.industries) ? p.industries.map(str) : [],
      targeted_countries: Array.isArray(p.targeted_countries) ? p.targeted_countries.map(str) : [],
      attack_ids: Array.isArray(p.attack_ids) ? p.attack_ids : [],
      tags: Array.isArray(p.tags) ? p.tags.map(str) : [],
      time: str(p.modified || p.created),
    }));
}

// ── GreyNoise Community ──────────────────────────────────────────────────────
/** 200 and 404 both answer the question ("not observed" is an answer). */
export function normalizeGreyNoise(payload, httpStatus = 200) {
  if (!payload || (httpStatus !== 200 && httpStatus !== 404)) return null;
  return {
    noise: Boolean(payload.noise),
    riot: Boolean(payload.riot),
    classification: str(payload.classification) || (httpStatus === 404 ? 'not-observed' : 'unknown'),
    name: str(payload.name),
    link: /^https:\/\//.test(str(payload.link)) ? str(payload.link) : '',
    lastSeen: str(payload.last_seen),
  };
}

// ── CISA KEV ─────────────────────────────────────────────────────────────────
/**
 * VulnCheck KEV index → recent exploited CVEs. VulnCheck's community KEV is a
 * superset of CISA's — it tracks ~3× as many actively-exploited CVEs and adds
 * exploitation sources and ransomware-campaign use. Shape per the v3 API:
 * { data: [{ cve:[], vulnerabilityName, vendorProject, product, date_added,
 *   knownRansomwareCampaignUse, vulncheck_reported_exploitation:[{url,date_added}] }] }.
 */
export function normalizeVulncheckKev(payload, limit = 10) {
  const rows = Array.isArray(payload?.data) ? payload.data : [];
  return rows
    .map((v) => ({
      cve: str((v?.cve || [])[0]).toUpperCase(),
      name: str(v?.vulnerabilityName),
      vendor: str(v?.vendorProject),
      product: str(v?.product),
      // "Unknown" contains "known" — match the exact value, not a substring.
      ransomware: str(v?.knownRansomwareCampaignUse).trim().toLowerCase() === 'known',
      reportedBy: (v?.vulncheck_reported_exploitation || []).map((r) => str(r?.url)).filter(Boolean).slice(0, 3),
      dateAdded: str(v?.date_added).slice(0, 10),
    }))
    .filter((v) => /^CVE-\d{4}-\d+$/.test(v.cve))
    .sort((a, b) => b.dateAdded.localeCompare(a.dateAdded))
    .slice(0, limit);
}

export function normalizeKev(payload, limit = 8) {
  const rows = Array.isArray(payload?.vulnerabilities) ? payload.vulnerabilities : [];
  return [...rows]
    .filter((v) => v && v.cveID)
    .sort((a, b) => str(b.dateAdded).localeCompare(str(a.dateAdded)))
    .slice(0, limit);
}

// ── Cloudflare Radar BGP ─────────────────────────────────────────────────────
function asnOrgs(payload) {
  const m = new Map();
  for (const a of payload?.result?.asn_info || []) m.set(Number(a.asn), { org: str(a.org_name), country: str(a.country_code).toUpperCase() });
  return m;
}
export function normalizeBgpHijacks(payload) {
  const orgs = asnOrgs(payload);
  return (payload?.result?.events || [])
    .map((e) => {
      const victims = (e.victim_countries || []).map((c) => str(c).toUpperCase()).filter(Boolean);
      const victimAsn = Number((e.victim_asns || [])[0]);
      return {
        id: str(e.id),
        hijackerAsn: Number(e.hijacker_asn) || null,
        hijackerOrg: orgs.get(Number(e.hijacker_asn))?.org || '',
        hijackerCountry: str(e.hijacker_country).toUpperCase() || orgs.get(Number(e.hijacker_asn))?.country || '',
        victimAsn: victimAsn || null,
        victimOrg: orgs.get(victimAsn)?.org || '',
        victimCountries: victims.length ? victims : [orgs.get(victimAsn)?.country].filter(Boolean),
        confidence: num(e.confidence_score),
        prefixes: (e.prefixes || []).map(str).slice(0, 5),
        start: str(e.min_hijack_ts),
        end: str(e.max_hijack_ts),
        ongoing: num(e.on_going_count) > 0,
      };
    })
    .filter((e) => e.hijackerCountry && e.victimCountries.length);
}
export function normalizeBgpLeaks(payload) {
  const orgs = asnOrgs(payload);
  return (payload?.result?.events || [])
    .map((e) => ({
      id: str(e.id),
      leakAsn: Number(e.leak_asn) || null,
      leakOrg: orgs.get(Number(e.leak_asn))?.org || '',
      countries: (e.countries || []).map((c) => str(c).toUpperCase()).filter(Boolean),
      prefixes: num(e.prefix_count),
      origins: num(e.origin_count),
      detected: str(e.detected_ts || e.min_ts),
      finished: Boolean(e.finished),
    }))
    .filter((e) => e.countries.length);
}

// ── abuse.ch MalwareBazaar + SSLBL ───────────────────────────────────────────
export function normalizeMalwareBazaar(payload) {
  const rows = Array.isArray(payload?.data) ? payload.data : [];
  const count = (key) => {
    const m = new Map();
    for (const r of rows) {
      const v = str(r[key]);
      if (v) m.set(v, (m.get(v) || 0) + 1);
    }
    return [...m.entries()].sort((a, b) => b[1] - a[1]).slice(0, 5).map(([name, n]) => ({ name, count: n }));
  };
  // Double extensions and document-ish names are the classic disguises.
  const disguises = rows
    .map((r) => str(r.file_name))
    .filter((n) => /\.(pdf|docx?|xlsx?|jpg|png|txt|zip|rar|iso|img)\.(exe|scr|js|vbs|bat|cmd|lnk|hta)$/i.test(n) || /(invoice|order|payment|receipt|shipping|quotation|statement|scan)/i.test(n))
    .slice(0, 5);
  return { total: rows.length, topSignatures: count('signature'), topTypes: count('file_type'), disguises };
}
/** sslipblacklist.csv: "# comments" then "Firstseen,DstIP,DstPort". */
export function parseSslbl(text) {
  const out = [];
  for (const line of String(text || '').split(/\r?\n/)) {
    if (!line || line.startsWith('#')) continue;
    const ip = line.split(',')[1]?.trim();
    if (ip && ipToInt(ip) !== null) out.push(ip);
  }
  return [...new Set(out)];
}

// ── Have I Been Pwned (breach catalogue, no key) ─────────────────────────────
export function normalizeHibp(payload, limit = 6) {
  const rows = Array.isArray(payload) ? payload : [];
  return rows
    .filter((b) => b && b.Name && !b.IsSpamList && !b.IsFabricated)
    .sort((a, b) => str(b.AddedDate).localeCompare(str(a.AddedDate)))
    .slice(0, limit)
    .map((b) => ({
      name: str(b.Name),
      title: str(b.Title),
      domain: str(b.Domain),
      breachDate: str(b.BreachDate),
      addedDate: str(b.AddedDate),
      pwnCount: num(b.PwnCount),
      dataClasses: Array.isArray(b.DataClasses) ? b.DataClasses.map(str) : [],
      isVerified: Boolean(b.IsVerified),
    }));
}

// ── EPSS ─────────────────────────────────────────────────────────────────────
export function normalizeEpss(payload) {
  const m = new Map();
  for (const r of payload?.data || []) {
    const epss = Number(r.epss);
    const percentile = Number(r.percentile);
    if (r.cve && Number.isFinite(epss)) m.set(str(r.cve).toUpperCase(), { epss, percentile: Number.isFinite(percentile) ? percentile : 0 });
  }
  return m;
}

// ── PoC-in-GitHub style: newest repos named after a CVE ──────────────────────
export function normalizePocSearch(payload, limit = 8) {
  const seen = new Set();
  const out = [];
  for (const r of payload?.items || []) {
    const cve = (str(r.name).match(/CVE-\d{4}-\d{4,7}/i) || str(r.description).match(/CVE-\d{4}-\d{4,7}/i) || [])[0];
    if (!cve) continue;
    const id = cve.toUpperCase();
    if (seen.has(id)) continue;
    seen.add(id);
    out.push({ cve: id, repo: str(r.full_name), created: str(r.created_at), stars: num(r.stargazers_count) });
    if (out.length >= limit) break;
  }
  return out;
}

// ── OpenPhish community feed ─────────────────────────────────────────────────
const BRANDS = [
  ['microsoft', /microsoft|office ?365|outlook|onedrive|sharepoint|hotmail|live\.com/i],
  ['PayPal', /paypal/i],
  ['Apple', /apple|icloud/i],
  ['Amazon', /amazon/i],
  ['Netflix', /netflix/i],
  ['Facebook / Meta', /facebook|meta|instagram/i],
  ['Google', /google|gmail/i],
  ['a bank', /bank|chase|wellsfargo|wells-fargo|citi|hsbc|santander|barclays|boa|bankofamerica/i],
  ['a delivery company', /usps|dhl|fedex|ups|royalmail|parcel|delivery|tracking/i],
  ['a crypto wallet', /metamask|coinbase|binance|wallet|ledger|trust-?wallet/i],
  ['a telecom', /att|verizon|t-?mobile|orange|vodafone/i],
];
export function brandFor(url) {
  for (const [name, re] of BRANDS) if (re.test(url)) return name === 'microsoft' ? 'Microsoft' : name;
  return '';
}
export function parseOpenPhish(text) {
  const urls = String(text || '')
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => /^https?:\/\//i.test(l));
  const byHost = new Map();
  for (const u of urls) {
    let host = '';
    try {
      host = new URL(u).hostname.toLowerCase();
    } catch {
      continue;
    }
    const h = byHost.get(host) || { host, urls: 0, brand: '' };
    h.urls += 1;
    h.brand ||= brandFor(u);
    byHost.set(host, h);
  }
  return { total: urls.length, hosts: [...byHost.values()] };
}
/** Show phishing hosts without making them clickable: example[.]com */
export const defang = (host) => String(host || '').replace(/\./g, '[.]');

// ── C2IntelFeeds ─────────────────────────────────────────────────────────────
export function parseC2Intel(text) {
  const out = [];
  for (const line of String(text || '').split(/\r?\n/)) {
    if (!line || line.startsWith('#')) continue;
    const [ip, ioc = ''] = line.split(',');
    if (ipToInt(ip?.trim()) === null) continue;
    const tool = (ioc.match(/Possible\s+(.+?)\s+C2/i)?.[1] || ioc || 'C2 framework').trim();
    out.push({ ip: ip.trim(), malware: tool.replace(/^cobaltstrike$/i, 'Cobalt Strike'), threatType: 'botnet_cc' });
  }
  return out;
}

// ── Malpedia family descriptions (technical voice for unknown families) ─────
const normName = (n) => str(n).toLowerCase().replace(/[^a-z0-9]/g, '');
export function normalizeMalpedia(payload) {
  const m = new Map();
  for (const [id, f] of Object.entries(payload || {})) {
    const desc = str(f?.description).replace(/\s+/g, ' ');
    if (!desc) continue;
    const short = desc.split(/(?<=\.)\s/).slice(0, 2).join(' ').slice(0, 320);
    for (const n of [f.common_name, ...(f.alt_names || []), id.split('.').pop()]) {
      const k = normName(n);
      if (k && !m.has(k)) m.set(k, { id, description: short });
    }
  }
  return m;
}
export function malpediaLookup(map, name) {
  return map?.get(normName(name)) || null;
}

// ── Shodan InternetDB (keyless per-IP enrichment) ────────────────────────────
const CVE_RE = /^CVE-\d{4}-\d{4,}$/i;
export function normalizeInternetDb(payload) {
  if (!payload || typeof payload !== 'object') return null;
  const arr = (v) => (Array.isArray(v) ? v : []);
  const ports = arr(payload.ports).map((p) => Number(p)).filter((p) => Number.isInteger(p) && p > 0 && p <= 65535).slice(0, 24);
  const vulns = arr(payload.vulns).map((v) => String(v).toUpperCase()).filter((v) => CVE_RE.test(v)).slice(0, 24);
  const cpes = arr(payload.cpes).map((c) => String(c).trim()).filter(Boolean).slice(0, 12);
  const tags = arr(payload.tags).map((t) => String(t).trim()).filter(Boolean).slice(0, 12);
  const hostnames = arr(payload.hostnames).map((h) => String(h).trim()).filter(Boolean).slice(0, 6);
  return { ports, vulns, cpes, tags, hostnames };
}

/** Human product names out of noisy CPE strings: cpe:2.3:a:apache:http_server:... → "apache http server". */
export function prettyCpe(cpe) {
  const parts = String(cpe).split(':');
  const vendor = parts[3];
  const product = parts[4];
  if (!product || product === '*') return '';
  return [vendor, product].filter((x) => x && x !== '*').join(' ').replace(/_/g, ' ');
}

// ── Shodan free count facets (exposure scoreboard) ───────────────────────────
/** Censys v2 hosts/aggregate → { total, top:[{country,count}] }. Shape:
 *  { result: { total, buckets:[{key,count}] } } with key = country code. */
export function normalizeCensysAggregate(payload) {
  const r = payload?.result || {};
  const total = Number(r.total);
  const top = (Array.isArray(r.buckets) ? r.buckets : [])
    .map((b) => ({ country: String(b?.key || '').toUpperCase(), count: Number(b?.count) || 0 }))
    .filter((b) => /^[A-Z]{2}$/.test(b.country) && b.count > 0)
    .slice(0, 8);
  return { total: Number.isFinite(total) ? total : top.reduce((s, f) => s + f.count, 0), top };
}

export function normalizeShodanCount(payload) {
  const total = Number(payload?.total);
  const facets = payload?.facets?.country;
  const top = Array.isArray(facets)
    ? facets
        .map((f) => ({ country: String(f?.value || '').toUpperCase(), count: Number(f?.count) || 0 }))
        .filter((f) => /^[A-Z]{2}$/.test(f.country) && f.count > 0)
        .slice(0, 8)
    : [];
  return { total: Number.isFinite(total) ? total : top.reduce((s, f) => s + f.count, 0), top };
}
