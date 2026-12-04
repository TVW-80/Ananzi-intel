// Ananzi: Attack Map — who is attacking, how, and with what.
//
//   GET /api/attackmap
//
// Arcs into Hampton Roads (the viewer's vantage point, not a claim these
// sources hit Hampton Roads specifically):
//   SANS ISC / DShield     top attacking IPs from its worldwide honeypot sensors
//   AbuseIPDB              reported attackers per country (shared threat-intel cache)
//   blocklist.de           IPs that attacked members' servers in 48h, per service —
//                          arcs are coloured by the dominant attack type
// Country-to-country arcs:
//   Cloudflare Radar       DDoS / web-attack origin→target pairs (L7 + L3), hit industries
// Markers and tags:
//   abuse.ch ThreatFox     malware command servers, labelled by family
//   Spamhaus DROP, Tor     "criminal netblock" / "via Tor" flags on source IPs
//   GreyNoise Community    mass scanner vs. possibly targeted, per top IP
// Alerts (ticker + BRIEF), each in plain English AND technical terms:
//   FortiGuard RSS, AlienVault OTX pulses, CISA KEV, URLhaus and ThreatFox
//   summaries.
//
// Every source is cached on its own schedule and fails on its own: a missing
// key or an outage removes one ingredient, never the map. Keys come from
// POWER UP (.env) and never leave the server.
import { countryCentroid, countryCodeFromName } from './threat-feeds.js';
import { sharedThreatIntel } from './threat-intel.js';
import {
  URLS,
  findRange,
  normalizeGreyNoise,
  normalizeKev,
  normalizeOtx,
  normalizeRadarPairs,
  normalizeRadarTop,
  normalizeThreatFox,
  normalizeUrlhaus,
  parseDrop,
  parseIpList,
  radarUrl,
  normalizeBgpHijacks,
  normalizeBgpLeaks,
  normalizeMalwareBazaar,
  parseSslbl,
  normalizeHibp,
  normalizeEpss,
  normalizePocSearch,
  parseOpenPhish,
  parseC2Intel,
  normalizeMalpedia,
  malpediaLookup,
  defang,
  EXPOSURE_QUERIES,
  CENSYS_EXPOSURE_QUERIES,
  normalizeCensysAggregate,
  normalizeInternetDb,
  normalizeShodanCount,
  prettyCpe,
  parseFeodoIps,
  buildAttackerIps,
  normalizeVirusTotalIp,
  normalizeCrowdsec,
  normalizeVulncheckKev,
  parseIpsum,
  normalizeIpApi,
  normalizeCfIntelIp,
  classifyInfra,
  parseMirage,
  parseMirageUrls,
  parseNadsecThreats,
  normalizeTweetFeed,
  parsePhishunt,
} from './attack-sources.js';
import { enrichHijacksWithRipe } from './ripestat.js';
import { enrichTechniquesWithD3fend } from './d3fend.js';
import { parseWatchConfig, crtShUrl, parseCrtShResults, extractLookalikes, mergeFindings, buildCertWatchAlerts } from './cert-transparency.js';
import { createIpGeo } from './ip-geo.js';
import { createHistoryStore } from './attacker-history.js';
import { resolve4 as dnsResolve4 } from 'node:dns/promises';
import { readFileSync as fsReadFileSync, writeFileSync as fsWriteFileSync } from 'node:fs';
import {
  DDOS,
  FLAGS,
  FORTIGUARD_KINDS,
  SERVICES as SERVICE_INFO,
  SERVICE_ORDER,
  familyExplained,
  greyNoiseExplained,
  kevExplained,
  vulncheckExplained,
  portExplained,
  pulseExplained,
  techniqueExplained,
  epssExplained,
  BGP,
  PHISHING,
  CERT_WATCH,
  C2_TOOLS,
  SSLBL,
  breachExplained,
  pocExplained,
  icsAdvisoryExplained,
  malwareBazaarExplained,
} from './attack-glossary.js';

const MIN = 60_000;
const TTL = 10 * MIN; // whole-picture snapshot; each source has its own TTL below
const IP_TTL = 24 * 60 * MIN;
const TIMEOUT_MS = 20_000;
const TOP_IPS = 40; // DShield asks for restraint; 40 lookups a day per new IP at most
const LOOKUP_GAP_MS = 250;
const USER_AGENT = 'Ananzi/1.0 (personal threat-intel research dashboard)';
const MAX_NEW_LOOKUPS = 100; // country lookups per refresh across all sources (cached a day per IP)
const PHISH_SAMPLE = 20;
const C2INTEL_SAMPLE = 15;
const SSLBL_SAMPLE = 10;
const EPSS_TTL = 24 * 60 * MIN;
const BLOCKLIST_SAMPLE = 8; // IPs per blocklist.de service placed on the map
const GREYNOISE_TTL = 7 * 24 * 60 * MIN;
const GREYNOISE_PER_REFRESH = 5;
const IPAPI_TTL = 7 * 24 * 60 * MIN;
const IPAPI_PER_REFRESH = 12; // keyless, 45/min — enrich the top shown IPs
const CF_INTEL_TTL = 24 * 60 * MIN;
const CF_INTEL_PER_REFRESH = 8; // account-scoped, one IP per call — the busiest few
const VT_TTL = 24 * 60 * MIN;
const VT_PER_REFRESH = 4; // VirusTotal free public key: 4 lookups/minute
const CROWDSEC_TTL = 24 * 60 * MIN;
const CROWDSEC_PER_REFRESH = 5; // CrowdSec CTI free tier is daily-quota limited

/** Per-source refresh intervals. */
const SOURCE_TTL = Object.freeze({
  radar: 30 * MIN,
  blocklist: 60 * MIN,
  threatfox: 30 * MIN,
  urlhaus: 30 * MIN,
  otx: 30 * MIN,
  drop: 24 * 60 * MIN,
  tor: 6 * 60 * MIN,
  kev: 6 * 60 * MIN,
  vulncheck: 6 * 60 * MIN,
  fortiguard: 60 * MIN,
  bgp: 30 * MIN,
  certs: 20 * MIN, // one watched brand per refresh; crt.sh is slow + keyless
  malwarebazaar: 60 * MIN,
  sslbl: 6 * 60 * MIN,
  hibp: 6 * 60 * MIN,
  poc: 60 * MIN,
  ics: 6 * 60 * MIN,
  openphish: 6 * 60 * MIN, // the community feed updates every 12 hours
  phishunt: 60 * MIN, // brand-targeted phishing, pre-geolocated, hourly
  c2intel: 6 * 60 * MIN,
  malpedia: 7 * 24 * 60 * MIN,
  exposure: 6 * 60 * MIN, // free Shodan count facets
  censys: 6 * 60 * MIN, // Censys exposure second opinion
  ipsum: 12 * 60 * MIN, // rebuilt once daily; refresh twice a day
  // Worldwide-scatter attacker-IP feeds.
  cins: 60 * MIN,
  digitalside: 3 * 60 * MIN,
  mirage: 6 * 60 * MIN, // honeypot feed rebuilt daily (24h delayed)
  mirageUrls: 6 * 60 * MIN, // honeypot payload/C2 URLs
  nadsec: 15 * MIN, // NadSec honeypot top-threats, refreshed every ~5min upstream
  tweetfeed: 60 * MIN, // community IOCs, continuously updated
  et: 60 * MIN,
  blocklistAll: 60 * MIN,
  feodo: 60 * MIN,
});
const INTERNETDB_TTL = 24 * 60 * MIN;
const INTERNETDB_PER_REFRESH = 20; // keyless and rate-limited; enrich the top IPs
const RETRY_MS = 5 * MIN;
const KEY_REQUIRED = Symbol('key-required');

export const TARGET = Object.freeze({ lat: 36.8508, lon: -76.2859, name: 'Hampton Roads' });

export const DEFAULT_FORTIGUARD_FEEDS = Object.freeze([
  { label: 'Outbreak Alert', url: 'https://filestore.fortinet.com/fortiguard/rss/outbreakalert.xml' },
  { label: 'Threat Signal', url: 'https://filestore.fortinet.com/fortiguard/rss/threatsignal.xml' },
  { label: 'PSIRT', url: 'https://filestore.fortinet.com/fortiguard/rss/ir.xml' },
]);

/** Well-known services for the "most targeted ports" readout. */
const SERVICES = Object.freeze({
  21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS', 80: 'HTTP', 110: 'POP3', 123: 'NTP',
  135: 'MS-RPC', 139: 'NetBIOS', 143: 'IMAP', 161: 'SNMP', 389: 'LDAP', 443: 'HTTPS', 445: 'SMB',
  502: 'Modbus', 1433: 'MSSQL', 1723: 'PPTP', 1883: 'MQTT', 2222: 'SSH-alt', 2323: 'Telnet-alt',
  3306: 'MySQL', 3389: 'RDP', 5060: 'SIP', 5432: 'Postgres', 5555: 'ADB', 5900: 'VNC', 6379: 'Redis',
  7547: 'TR-069', 8080: 'HTTP-alt', 8443: 'HTTPS-alt', 8888: 'HTTP-alt', 9200: 'Elastic', 11211: 'Memcached',
  20000: 'DNP3', 27017: 'MongoDB', 37215: 'Huawei-HG', 52869: 'UPnP',
});

const str = (v) => (v === null || v === undefined ? '' : String(v).trim());
const num = (v) => {
  const n = Number(str(v).replace(/,/g, ''));
  return Number.isFinite(n) ? n : 0;
};

/** DShield pads octets ("045.148.010.240"); return a normal dotted quad or ''. */
export function normalizeIp(value) {
  const parts = str(value).split('.');
  if (parts.length !== 4 || parts.some((p) => !/^\d{1,3}$/.test(p) || Number(p) > 255)) return '';
  return parts.map((p) => String(Number(p))).join('.');
}

/** Accept a JSON array or DShield's {"0": {...}, "1": {...}, date, limit} object form. */
function rowsOf(payload) {
  if (Array.isArray(payload)) return payload;
  if (payload && typeof payload === 'object') return Object.values(payload).filter((v) => v && typeof v === 'object' && !Array.isArray(v));
  return [];
}

/** /api/topips/records/N?json → [{ip, reports, targets}] */
export function normalizeTopIps(payload) {
  return rowsOf(payload)
    .map((r) => ({ ip: normalizeIp(r.source ?? r.ip), reports: num(r.reports ?? r.count), targets: num(r.targets ?? r.attacks) }))
    .filter((r) => r.ip)
    .sort((a, b) => b.reports - a.reports);
}

/** /api/ip/<ip>?json → {country, asname} */
export function normalizeIpInfo(payload) {
  const r = payload?.ip && typeof payload.ip === 'object' ? payload.ip : payload || {};
  return { country: str(r.ascountry || r.country).toUpperCase().slice(0, 2), asname: str(r.asname), as: str(r.as) };
}

/** /api/topports/records/N?json → [{port, service, records, targets, sources}] */
export function normalizeTopPorts(payload) {
  return rowsOf(payload)
    .map((r) => {
      const port = num(r.targetport ?? r.port);
      return { port, service: SERVICES[port] || '', records: num(r.records), targets: num(r.targets), sources: num(r.sources) };
    })
    .filter((r) => r.port > 0)
    .sort((a, b) => b.records - a.records)
    .slice(0, 10);
}

function decodeXml(s) {
  return str(s)
    .replace(/^<!\[CDATA\[([\s\S]*?)\]\]>$/, '$1')
    .replace(/<[^>]+>/g, '')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;|&apos;/g, "'")
    .replace(/&#(\d+);/g, (_, d) => String.fromCodePoint(Number(d)))
    .replace(/&amp;/g, '&')
    .replace(/\s+/g, ' ')
    .trim();
}

/** Minimal RSS 2.0 / Atom item reader for the ticker. */
export function parseRssItems(xml, label) {
  const out = [];
  const items = String(xml || '').match(/<(item|entry)\b[\s\S]*?<\/\1>/gi) || [];
  for (const item of items) {
    const tag = (name) => item.match(new RegExp(`<${name}\\b[^>]*>([\\s\\S]*?)</${name}>`, 'i'))?.[1] ?? '';
    const title = decodeXml(tag('title'));
    if (!title) continue;
    const href = item.match(/<link\b[^>]*href="([^"]+)"/i)?.[1];
    const link = decodeXml(href || tag('link'));
    const date = Date.parse(decodeXml(tag('pubDate') || tag('updated') || tag('published')));
    out.push({
      source: label,
      title,
      link: /^https:\/\//.test(link) ? link : '',
      time: Number.isFinite(date) ? new Date(date).toISOString() : null,
    });
  }
  return out;
}

/**
 * One row per source country (arcs into the vantage point): DShield top IPs,
 * AbuseIPDB country counts and geolocated blocklist.de samples, with each
 * IP's tags (attack services, Tor, DROP, GreyNoise, malware).
 */
export function buildSources(dshieldIps, abusePoints = [], blocklistIps = []) {
  const byCountry = new Map();
  const row = (code) => {
    if (!byCountry.has(code)) {
      const c = countryCentroid(code);
      if (!c) return null;
      byCountry.set(code, {
        key: code, country: code, name: c.name, lat: c.lat, lon: c.lon,
        reports: 0, targets: 0, abuse: 0, blocklist: 0,
        services: {}, flags: { tor: 0, drop: 0, strong: 0 }, ips: [],
      });
    }
    return byCountry.get(code);
  };
  const addIp = (r, ip) => {
    for (const s of ip.services || []) r.services[s] = (r.services[s] || 0) + 1;
    if (ip.tor) r.flags.tor += 1;
    if (ip.drop) r.flags.drop += 1;
    if (ip.strong) r.flags.strong += 1;
    if (r.ips.length < 8 && !r.ips.some((x) => x.ip === ip.ip)) r.ips.push(ip);
  };
  for (const ip of dshieldIps) {
    const r = ip.country && row(ip.country);
    if (!r) continue;
    r.reports += ip.reports || 0;
    r.targets += ip.targets || 0;
    addIp(r, ip);
  }
  for (const ip of blocklistIps) {
    const r = ip.country && row(ip.country);
    if (!r) continue;
    r.blocklist += 1;
    addIp(r, ip);
  }
  for (const p of abusePoints) {
    const code = str(p.id).split(':')[1];
    const r = code && row(code);
    if (r) r.abuse += num(p.count);
  }
  const rows = [...byCountry.values()];
  const max = (k) => Math.max(1, ...rows.map((r) => r[k]));
  const maxR = max('reports');
  const maxA = max('abuse');
  const maxB = max('blocklist');
  for (const r of rows) {
    // 0..1 weight: the strongest of the three signals, each on a log scale.
    const w = Math.max(
      Math.log1p(r.reports) / Math.log1p(maxR),
      Math.log1p(r.abuse) / Math.log1p(maxA),
      0.85 * (Math.log1p(r.blocklist) / Math.log1p(maxB)),
    );
    r.weight = Math.round(w * 1000) / 1000;
    const top = Object.entries(r.services).sort((a, b) => b[1] - a[1])[0];
    r.dominantService = top ? top[0] : null;
  }
  return rows.sort((a, b) => b.weight - a.weight).slice(0, 36);
}

/** One popup line for an IPsum reputation score (shared by both popups). */
/**
 * At-a-glance corroboration badges, fused from whichever enrichment signals this
 * origin has. The point is legibility: one line tells you how strongly confirmed
 * it is and what kind of place it is, before the detailed lines below.
 */
/** One popup line for an IP's repeat-offender history (shared by both popups). */
function repeatLine(r) {
  return {
    text: `↳ Repeat offender — seen on ${r.days} day${r.days === 1 ? '' : 's'} over ${r.spanDays} days${r.persistent ? ' (persistent)' : ''}`,
    plain: `This exact address has come back: observed on ${r.days} separate day${r.days === 1 ? '' : 's'} since ${r.first}. A returning attacker, not a one-off.`,
    tech: `Attacker history: ${r.count} sightings across ${r.days} distinct days, ${r.spanDays}-day span (first seen ${r.first}).`,
  };
}

function provenanceBadges(o) {
  const b = [];
  if (o.repeat) b.push(`repeat offender ${o.repeat.days}d/${o.repeat.spanDays}d${o.repeat.persistent ? ' (persistent)' : ''}`);
  if (o.honeypot) b.push(`honeypot-verified ${o.honeypot.confidence}/100`);
  if (o.ipsum) b.push(`${o.ipsum} blocklist${o.ipsum === 1 ? '' : 's'}${o.ipsum >= 5 ? ' (heavy)' : ''}`);
  if (o.community?.tag) b.push(`community ${o.community.tag}`);
  const infra = o.ipapi && classifyInfra(o.ipapi);
  if (infra) b.push(infra.label.toLowerCase());
  else if (Array.isArray(o.sources) && o.sources.length > 1) b.push(`${o.sources.length} feeds agree`);
  return b;
}
function provenanceLine(o) {
  const b = provenanceBadges(o);
  if (b.length < 2) return null; // a summary earns its place only when 2+ signals fuse
  return {
    text: `↳ At a glance: ${b.join(' · ')}`,
    plain: 'A quick read of how strongly this origin is corroborated and what kind of place it is — the detail is below.',
    tech: 'Fused from the enrichment sources shown beneath (honeypot, blocklists, community, infrastructure type).',
  };
}

function ipsumLine(n) {
  const heavy = n >= 5; // on ~5+ independent lists → IPsum's high-confidence tier
  return {
    text: `↳ On ${n} threat blocklists${heavy ? ' — heavily-listed offender' : ''} (IPsum)`,
    plain: heavy
      ? 'Flagged by many independent blocklists at once — a near-certain, persistent bad actor, not a one-off report.'
      : `Flagged by ${n} independent public blocklists — the more agree, the more certain it is a real attacker.`,
    tech: `IPsum aggregate of 30+ public blocklists (rebuilt daily): this IP appears on ${n}.`,
  };
}

/** Popup lines for one scattered attacker IP (city-level source). */
function describeScatterIp(a) {
  const lines = [{ text: `${a.ip}${a.country ? ` · ${a.country}` : ''}` }];
  const prov = provenanceLine(a);
  if (prov) lines.push(prov);
  if (a.repeat) lines.push(repeatLine(a.repeat));
  if (a.sources?.length) {
    lines.push({
      text: `↳ Listed by: ${a.sources.join(', ')}`,
      plain: 'Named as a current attack source by community blocklists — the more lists agree, the more certain.',
      tech: `Appears on ${a.sources.join(', ')} (last-24–48h attacker-IP feeds).`,
    });
  }
  if (a.ipsum) lines.push(ipsumLine(a.ipsum));
  if (a.honeypot) {
    const hp = a.honeypot;
    lines.push({
      text: `↳ Honeypot-verified attacker · confidence ${hp.confidence}/100`,
      plain: `Actually caught attacking decoy systems across ${hp.networks} network${hp.networks === 1 ? '' : 's'} (${hp.sensors} sensors) — observed doing it, not just listed${hp.services ? `, hitting ${hp.services}` : ''}.`,
      tech: `OffSeq Mirage honeypot fleet (feeds.offseq.com)${hp.tags ? ` · ${hp.tags}` : ''}${hp.attack?.length ? ` · ATT&CK ${hp.attack.join(', ')}` : ''}${hp.asOrg ? ` · ${hp.asOrg}` : ''}.`,
    });
  }
  if (a.community) {
    const c = a.community;
    lines.push({
      text: `↳ Community-reported${c.tag ? `: ${c.tag}` : ''}`,
      plain: `Flagged by a security researcher on X/Twitter${c.user ? ` (@${c.user})` : ''} — usually a named malware family or an active phishing host.`,
      tech: `TweetFeed community IOC feed (tweetfeed.live)${c.user ? ` · reporter @${c.user}` : ''}.`,
    });
  }
  if (a.malware) {
    lines.push({
      text: `↳ Malware: ${a.malware}`,
      plain: 'Tied to a known malware or botnet family.',
      tech: `abuse.ch Feodo Tracker: ${a.malware} C2.`,
    });
  }
  return lines;
}

/**
 * City-level attack sources from the high-volume feeds, geolocated per IP.
 * Same row shape as buildSources so the renderer draws an arc into the vantage
 * point for each — the globe fills with worldwide origins. Grouped by city,
 * ranked by how many attacker IPs resolve there, and capped for the map.
 */
export function buildScatterSources(attackerIps = [], geoMap = new Map(), { maxCities = 80, maxPerCity = 6 } = {}) {
  const byCity = new Map();
  for (const a of attackerIps) {
    const g = geoMap.get(a.ip);
    if (!g || !Number.isFinite(g.lat) || !Number.isFinite(g.lon)) continue;
    const cc = a.country || g.country || '';
    const key = `${g.city || '?'}|${cc}|${g.lat.toFixed(1)}|${g.lon.toFixed(1)}`;
    let grp = byCity.get(key);
    if (!grp) {
      grp = { city: g.city, country: cc, lat: g.lat, lon: g.lon, count: 0, ips: [], accuracy: Infinity };
      byCity.set(key, grp);
    }
    grp.count += 1;
    if (Number.isFinite(g.accuracy)) grp.accuracy = Math.min(grp.accuracy, g.accuracy); // most precise seen here
    if (grp.ips.length < maxPerCity) grp.ips.push({ ...a, country: cc });
  }
  const groups = [...byCity.values()].sort((x, y) => y.count - x.count).slice(0, maxCities);
  const maxCount = Math.max(1, ...groups.map((g) => g.count));
  return groups.map((g, i) => ({
    key: `scatter:${i}`,
    country: g.country,
    name: g.city ? `${g.city}${g.country ? `, ${g.country}` : ''}` : g.country || 'Unknown origin',
    lat: g.lat,
    lon: g.lon,
    reports: 0, targets: 0, abuse: 0, blocklist: g.count,
    services: {}, flags: { tor: 0, drop: 0, strong: 0 },
    weight: Math.round((Math.log1p(g.count) / Math.log1p(maxCount)) * 1000) / 1000,
    dominantService: null,
    scatter: true,
    accuracy: Number.isFinite(g.accuracy) ? g.accuracy : null, // km uncertainty, for the "area" circle
    ips: g.ips.map((a) => ({ ip: a.ip, lines: describeScatterIp(a) })),
  }));
}

/** Popup lines for one IP: what we know, in both voices. */
export function describeIp(ip) {
  const lines = [];
  const head = `${ip.ip}${ip.asname ? ` · ${ip.asname}` : ''}${ip.reports ? ` · ${ip.reports.toLocaleString('en-US')} DShield reports` : ''}`;
  lines.push({ text: head });
  const prov = provenanceLine(ip);
  if (prov) lines.push(prov);
  if (ip.repeat) lines.push(repeatLine(ip.repeat));
  for (const s of ip.services || []) {
    const info = SERVICE_INFO[s];
    if (info) lines.push({ text: `↳ ${info.label}`, plain: info.plain, tech: `${info.technical} (blocklist.de, last 48h)` });
  }
  if (ip.malware) {
    const f = familyExplained(ip.malware, ip.threatType);
    lines.push({ text: `↳ Malware: ${ip.malware}`, plain: f.plain, tech: `${f.technical} (ThreatFox)` });
  }
  for (const flag of ['tor', 'drop', 'strong']) {
    if (ip[flag]) {
      const f = FLAGS[flag];
      lines.push({ text: `↳ ${f.label}${flag === 'drop' && ip.dropRef ? ` (${ip.dropRef})` : ''}`, plain: f.plain, tech: f.technical });
    }
  }
  if (ip.ipsum) lines.push(ipsumLine(ip.ipsum));
  const g = greyNoiseExplained(ip.greynoise);
  if (g) lines.push({ text: `↳ GreyNoise: ${g.label}`, plain: g.plain, tech: g.technical });
  // VirusTotal: how many security vendors currently flag this address.
  const vt = ip.virustotal;
  if (vt && vt.total) {
    const flagged = vt.malicious + vt.suspicious;
    lines.push({
      text: `↳ VirusTotal: ${flagged}/${vt.total} vendors flag it`,
      plain: flagged
        ? 'Multiple antivirus and security vendors list this address as malicious.'
        : 'No security vendors currently flag this address — but it is still attacking.',
      tech: `VirusTotal last_analysis_stats: ${vt.malicious} malicious, ${vt.suspicious} suspicious${vt.asOwner ? ` · ${vt.asOwner}` : ''}.`,
    });
  }
  // CrowdSec CTI: the crowd's behavior-labeled verdict on this address.
  const cs = ip.crowdsec;
  if (cs && cs.reputation && cs.reputation !== 'unknown') {
    const bits = [cs.behaviors[0], cs.classifications[0]].filter(Boolean).join(', ');
    lines.push({
      text: `↳ CrowdSec: ${cs.reputation}${cs.confidence ? ` (${cs.confidence} confidence)` : ''}`,
      plain: cs.falsePositive
        ? 'CrowdSec’s community flags this, but also notes it can be a false positive (e.g. a shared scanner).'
        : `The CrowdSec community reports this address as ${cs.reputation}${bits ? `, seen: ${bits}` : ''}.`,
      tech: `CrowdSec CTI reputation=${cs.reputation}${cs.behaviors.length ? ` · behaviors: ${cs.behaviors.join(', ')}` : ''}${cs.classifications.length ? ` · ${cs.classifications.join(', ')}` : ''}${cs.lastSeen ? ` · last seen ${cs.lastSeen}` : ''}.`,
    });
  }
  // Cloudflare IP Intelligence: a second opinion from a source that sees a huge
  // slice of global traffic — its threat categories + what kind of network this is.
  const cf = ip.cfintel;
  if (cf && (cf.risks.length || cf.infraLabel)) {
    const infra = cf.infraLabel ? `${cf.infraLabel}${cf.asOrg ? ` · ${cf.asOrg}` : ''}` : cf.asOrg;
    lines.push({
      text: `↳ Cloudflare: ${cf.risks.length ? cf.risks.join(', ') : 'no threat category'}${infra ? ` (${infra})` : ''}`,
      plain: cf.risks.length
        ? `Cloudflare's own intelligence tags this address as: ${cf.risks.join(', ').toLowerCase()}.`
        : 'Cloudflare knows this network but has not tagged the address with a threat category.',
      tech: `Cloudflare Security Center IP Intelligence${cf.risks.length ? ` risk_types: ${cf.risks.join(', ')}` : ''}${cf.infraType ? ` · ${cf.infraType}` : ''}${cf.asOrg ? ` · ${cf.asOrg}` : ''}.`,
    });
  }
  // Shodan InternetDB (free, keyless): what the attacker's own box looks like.
  const idb = ip.internetdb;
  if (idb) {
    const products = [...new Set((idb.cpes || []).map(prettyCpe).filter(Boolean))].slice(0, 4);
    if (idb.ports?.length) {
      lines.push({
        text: `↳ Open ports: ${idb.ports.slice(0, 10).join(', ')}`,
        plain: 'Doors standing open on the attacker’s own machine — often itself a hacked, exposed box.',
        tech: `Shodan InternetDB ports${products.length ? ` · ${products.join(', ')}` : ''}.`,
      });
    }
    if (idb.vulns?.length) {
      lines.push({
        text: `↳ Known vulnerabilities: ${idb.vulns.slice(0, 6).join(', ')}${idb.vulns.length > 6 ? ` +${idb.vulns.length - 6}` : ''}`,
        plain: 'Security holes already known in the attacker’s own machine — a sign it was hacked and is being reused to attack others.',
        tech: `Shodan InternetDB vulns (${idb.vulns.length} CVEs).`,
      });
    }
  }
  // ip-api: WHERE this address is and WHAT KIND of place — the honest answer to
  // "where is the attacker". An IP locates infrastructure, not a person.
  const geo = ip.ipapi;
  if (geo) {
    const infra = classifyInfra(geo);
    if (infra) lines.push({ text: `↳ Origin type: ${infra.label}`, plain: infra.plain, tech: infra.technical });
    const place = [geo.city, geo.region, geo.country].filter(Boolean).join(', ');
    if (place) lines.push({
      text: `↳ Located: ${place}`,
      plain: 'Where this address is registered — the ISP or datacenter area, not a street address. Read it as an area, not a pin.',
      tech: `ip-api geolocation: ${geo.lat}, ${geo.lon} (city-level).`,
    });
    const net = geo.isp || geo.org || geo.asname;
    if (net) lines.push({
      text: `↳ Network: ${net}${geo.as ? ` (${geo.as.split(' ')[0]})` : ''}`,
      plain: 'The internet provider or hosting company that owns this address block.',
      tech: `ip-api: ISP ${geo.isp || '—'} · org ${geo.org || '—'} · ${geo.as || ''}${geo.reverse ? ` · rDNS ${geo.reverse}` : ''}.`,
    });
  }
  return lines;
}

/** Cloudflare pairs → arcs between countries (same-country pairs are listed, not drawn). */
export function buildPairs(pairs) {
  return pairs
    .map((p) => {
      const a = countryCentroid(p.from.code);
      const b = countryCentroid(p.to.code);
      if (!a || !b) return null;
      const info = DDOS[p.layer] || DDOS.L7;
      return {
        layer: p.layer,
        value: p.value,
        from: { code: p.from.code, name: p.from.name || a.name, lat: a.lat, lon: a.lon },
        to: { code: p.to.code, name: p.to.name || b.name, lat: b.lat, lon: b.lon },
        domestic: p.from.code === p.to.code,
        label: info.label,
        plain: `${info.plain} ${p.value.toFixed(1)}% of what Cloudflare blocked went from ${p.from.name || a.name} to ${p.to.name || b.name}.`,
        technical: `${info.technical} Pair ${p.from.code}→${p.to.code}: ${p.value.toFixed(2)}% (last 24h).`,
      };
    })
    .filter(Boolean);
}

/** ThreatFox IOCs with a country → malware infrastructure markers per country. */
/** Family explanation, with Malpedia's description as the technical voice for families we don't know. */
export function explainFamily(name, threatType, malpedia) {
  const f = familyExplained(name, threatType);
  const m = malpediaLookup(malpedia, name);
  if (m && !f.technical.includes('·') && f.technical.startsWith(String(name || ''))) {
    return { ...f, technical: `${m.description} (Malpedia ${m.id})` };
  }
  return f;
}

export function buildMalwarePoints(iocs, malpedia = null) {
  const byCountry = new Map();
  for (const i of iocs) {
    if (!i.country) continue;
    const c = countryCentroid(i.country);
    if (!c) continue;
    if (!byCountry.has(i.country)) byCountry.set(i.country, { country: i.country, name: c.name, lat: c.lat, lon: c.lon, count: 0, families: new Map(), examples: [] });
    const r = byCountry.get(i.country);
    r.count += 1;
    const key = i.malware || 'Unknown';
    r.families.set(key, { count: (r.families.get(key)?.count || 0) + 1, threatType: i.threatType });
    if (r.examples.length < 4) r.examples.push(i);
  }
  return [...byCountry.values()]
    .map((r) => ({
      ...r,
      families: [...r.families.entries()]
        .sort((a, b) => b[1].count - a[1].count)
        .map(([name, v]) => ({ name, count: v.count, threatType: v.threatType, ...explainFamily(name, v.threatType, malpedia) })),
    }))
    .sort((a, b) => b.count - a.count);
}

/** Phishing hosts (resolved + geolocated) → one green marker per hosting country. */
export function buildPhishPoints(hosts) {
  const byCountry = new Map();
  for (const h of hosts) {
    const c = h.country && countryCentroid(h.country);
    if (!c) continue;
    const r = byCountry.get(h.country) || { country: h.country, name: c.name, lat: c.lat, lon: c.lon, count: 0, brands: new Map(), hosts: [] };
    r.count += 1;
    if (h.brand) r.brands.set(h.brand, (r.brands.get(h.brand) || 0) + 1);
    if (r.hosts.length < 5) r.hosts.push(`${defang(h.host)}${h.brand ? ` — pretends to be ${h.brand}` : ''}`);
    byCountry.set(h.country, r);
  }
  return [...byCountry.values()]
    .map((r) => ({ ...r, brands: [...r.brands.entries()].sort((a, b) => b[1] - a[1]).map(([name, count]) => ({ name, count })), ...PHISHING }))
    .sort((a, b) => b.count - a.count);
}

/** CT lookalike hosts geolocated to the country they resolve to (suspected impersonation). */
export function buildCertPoints(hosts) {
  const byCountry = new Map();
  for (const h of hosts) {
    const c = h.country && countryCentroid(h.country);
    if (!c) continue;
    const r = byCountry.get(h.country) || { country: h.country, name: c.name, lat: c.lat, lon: c.lon, count: 0, brands: new Map(), hosts: [] };
    r.count += 1;
    if (h.brand) r.brands.set(h.brand, (r.brands.get(h.brand) || 0) + 1);
    if (r.hosts.length < 5) r.hosts.push(`${defang(h.host)}${h.brand ? ` — impersonates ${h.brand}` : ''}`);
    byCountry.set(h.country, r);
  }
  return [...byCountry.values()]
    .map((r) => ({ ...r, brands: [...r.brands.entries()].sort((a, b) => b[1] - a[1]).map(([name, count]) => ({ name, count })), ...CERT_WATCH }))
    .sort((a, b) => b.count - a.count);
}

/**
 * Merge the Shodan exposure rows with Censys's second opinion (id -> {total,top}).
 * Shodan stays primary; each row gains Censys's count as a cross-check. When
 * Shodan is absent, Censys stands alone as the exposure source.
 */
export function mergeExposure(shodanRows, censys) {
  if (!censys) return shodanRows;
  if (shodanRows.length) {
    return shodanRows.map((r) => {
      const c = censys[r.id];
      return c ? { ...r, censysTotal: c.total, technical: `${r.technical} Censys second opinion: ${c.total.toLocaleString('en-US')} hosts.` } : r;
    });
  }
  // Shodan unavailable → build rows from Censys alone.
  return EXPOSURE_QUERIES
    .filter((q) => censys[q.id])
    .map((q) => ({ id: q.id, label: q.label, plain: q.plain, technical: `Censys hosts/aggregate (${q.id}).`, total: censys[q.id].total, top: censys[q.id].top }))
    .sort((a, b) => b.total - a.total);
}

/** BGP hijacks → arcs from the hijacker's country to the victim's. */
export function buildHijacks(events) {
  return events
    .map((e) => {
      const a = countryCentroid(e.hijackerCountry);
      const b = countryCentroid(e.victimCountries[0]);
      if (!a || !b) return null;
      const who = e.hijackerOrg ? `${e.hijackerOrg} (AS${e.hijackerAsn})` : `AS${e.hijackerAsn}`;
      const victim = e.victimOrg ? `${e.victimOrg}${e.victimAsn ? ` (AS${e.victimAsn})` : ''}` : e.victimAsn ? `AS${e.victimAsn}` : 'another network';
      return {
        id: e.id,
        from: { code: e.hijackerCountry, name: a.name, lat: a.lat, lon: a.lon },
        to: { code: e.victimCountries[0], name: b.name, lat: b.lat, lon: b.lon },
        domestic: e.hijackerCountry === e.victimCountries[0],
        confidence: e.confidence,
        ongoing: e.ongoing,
        title: `${who} claimed ${victim}’s addresses`,
        plain: BGP.hijack.plain,
        technical: `${BGP.hijack.technical} Hijacker ${who} (${e.hijackerCountry}) → victim ${victim} (${e.victimCountries.join(', ')}); prefixes ${e.prefixes.join(', ') || 'n/a'}; confidence ${e.confidence}/10; ${e.ongoing ? 'ongoing' : `ended ${e.end || '?'}`}.${e.rpki ? ` ${e.rpki.technical}` : ''}`,
        // RIPEstat RPKI corroboration (keyless), null when unavailable.
        rpki: e.rpki ? { status: e.rpki.status, label: e.rpki.label, hijackEvidence: e.rpki.hijackEvidence, plain: e.rpki.plain, technical: e.rpki.technical } : null,
        time: e.start || null,
      };
    })
    .filter(Boolean);
}

export function buildLeaks(events) {
  return events
    .map((e) => {
      const c = countryCentroid(e.countries[0]);
      if (!c) return null;
      const who = e.leakOrg ? `${e.leakOrg} (AS${e.leakAsn})` : `AS${e.leakAsn}`;
      return {
        id: e.id,
        country: e.countries[0],
        name: c.name,
        lat: c.lat,
        lon: c.lon,
        title: `${who} leaked ${e.prefixes} internet routes`,
        plain: BGP.leak.plain,
        technical: `${BGP.leak.technical} Leaker ${who}; countries ${e.countries.join(', ')}; ${e.prefixes} prefixes from ${e.origins} origins; ${e.finished ? 'finished' : 'ongoing'}; detected ${e.detected || '?'}.`,
        time: e.detected || null,
      };
    })
    .filter(Boolean);
}

function spacedSample(list, n) {
  if (list.length <= n) return [...list];
  const out = [];
  for (let i = 0; i < n; i++) out.push(list[Math.floor((i * list.length) / n)]);
  return out;
}

export function createAttackMapService({
  fetchImpl = (...a) => fetch(...a),
  envSource = process.env,
  clock = Date.now,
  sleep = (ms) => new Promise((r) => setTimeout(r, ms)),
  threatIntel = () => sharedThreatIntel(),
  resolve4 = (host) => dnsResolve4(host),
  history = null,
} = {}) {
  // Persistent attacker history (repeat offenders + trends). File-backed by
  // default; a failure to read/write never breaks the map (degrades in-memory).
  const historyStore = history || createHistoryStore({
    path: str(envSource.ATTACK_HISTORY_DB) || '.anansi-attacker-history.json',
    now: clock,
    readFile: (p) => { try { return fsReadFileSync(p, 'utf8'); } catch { return null; } },
    writeFile: (p, txt) => fsWriteFileSync(p, txt),
  });
  const ipCache = new Map(); // ip -> { at, info }
  const hostCache = new Map(); // phishing host -> { at, ip }
  const epssCache = new Map(); // CVE -> { at, value }
  const gnCache = new Map(); // ip -> { at, info }
  const ipApiCache = new Map(); // ip -> { at, info } for ip-api geolocation + infra
  const cfIntelCache = new Map(); // ip -> { at, info } for Cloudflare IP Intelligence
  const geoCache = new Map(); // ip -> { at, geo } for the worldwide scatter
  const gnBudget = { day: '', used: 0 };
  const idbCache = new Map(); // ip -> { at, info } (Shodan InternetDB)
  const vtCache = new Map(); // ip -> { at, info } (VirusTotal reputation)
  const csCache = new Map(); // ip -> { at, info } (CrowdSec CTI reputation)
  const ripeCache = new Map(); // "rpki:asn:prefix" | "holder:asn" -> { at, value } (RIPEstat)
  const d3fendCache = new Map(); // ATT&CK techId -> { at, value } (D3FEND countermeasures, week-TTL)
  const certStore = []; // accumulating CT lookalike findings, newest first
  let certTermIdx = 0; // which watched brand to query this refresh (rotates)
  const sources = new Map(); // id -> { at, ok, status, value, error }
  let snapshot = null; // { at, body }
  let inflight = null;
  const env = (name) => str(envSource[name]);

  async function request(url, { method = 'GET', headers = {}, body } = {}) {
    let res;
    try {
      res = await fetchImpl(url, {
        method,
        body,
        headers: { 'User-Agent': USER_AGENT, Accept: '*/*', ...headers },
        signal: AbortSignal.timeout(TIMEOUT_MS),
      });
    } catch (err) {
      throw new Error(`${new URL(url).host}: ${err?.cause?.code || err?.name || 'fetch failed'}`);
    }
    return res;
  }
  async function getText(url, options) {
    const res = await request(url, options);
    if (!res.ok) throw new Error(`${new URL(url).host}: HTTP ${res.status}${res.status === 401 || res.status === 403 ? ' (check the key / access)' : ''}`);
    return res.text();
  }
  const getJson = async (url, options) => JSON.parse(await getText(url, options));

  // Per-IP city geolocation for the worldwide scatter: local GeoLite2 when
  // GEOLITE2_CITY_DB is set, else ip-api.com's keyless batch (shares fetchImpl).
  const ipGeo = createIpGeo({ getJson, env: envSource, clock, cache: geoCache });

  /** Per-source cache: fresh value, last good on failure, key-required without calling out. */
  async function cached(id, ttl, fn) {
    const c = sources.get(id);
    if (c && clock() - c.at < (c.ok ? ttl : RETRY_MS) && c.status !== 'key-required') return c;
    let entry;
    try {
      const value = await fn();
      entry = value === KEY_REQUIRED
        ? { at: clock(), ok: false, status: 'key-required', value: null, error: null }
        : { at: clock(), ok: true, status: 'ok', value, error: null };
    } catch (err) {
      const message = err?.message || String(err);
      entry = { at: clock(), ok: false, status: c?.value ? 'stale' : 'error', value: c?.value ?? null, error: message };
    }
    sources.set(id, entry);
    return entry;
  }

  async function lookupCountries(ips, budget, errors) {
    for (const ip of ips) {
      const hit = ipCache.get(ip.ip);
      if (hit && clock() - hit.at < IP_TTL) {
        Object.assign(ip, hit.info);
        continue;
      }
      if (budget.left <= 0 || budget.failed) continue;
      budget.left -= 1;
      try {
        const info = normalizeIpInfo(await getJson(`https://isc.sans.edu/api/ip/${ip.ip}?json`));
        ipCache.set(ip.ip, { at: clock(), info });
        Object.assign(ip, info);
      } catch (err) {
        errors.push(`DShield IP lookup: ${err.message}`);
        budget.failed = true; // don't hammer a struggling API; the rest resolve next refresh
      }
      await sleep(LOOKUP_GAP_MS);
    }
  }


  async function greyNoise(ips, errors) {
    // The Community API also answers without a key (a smaller daily allowance),
    // so a key is optional: GreyNoise only issues them to work-email accounts.
    const key = env('GREYNOISE_API_KEY');
    const today = new Date(clock()).toISOString().slice(0, 10);
    if (gnBudget.day !== today) Object.assign(gnBudget, { day: today, used: 0 });
    const dailyCap = Number(env('GREYNOISE_DAILY_LIMIT')) || (key ? 40 : 25);
    let asked = 0;
    for (const ip of ips) {
      const hit = gnCache.get(ip.ip);
      if (hit && clock() - hit.at < GREYNOISE_TTL) {
        ip.greynoise = hit.info;
        continue;
      }
      if (asked >= GREYNOISE_PER_REFRESH || gnBudget.used >= dailyCap) continue;
      asked += 1;
      gnBudget.used += 1;
      try {
        const res = await request(URLS.greynoise(ip.ip), { headers: key ? { key, Accept: 'application/json' } : { Accept: 'application/json' } });
        if (res.status === 429) {
          errors.push('GreyNoise: daily limit reached');
          gnBudget.used = dailyCap;
          break;
        }
        const info = normalizeGreyNoise(JSON.parse((await res.text()) || '{}'), res.status);
        if (info) {
          gnCache.set(ip.ip, { at: clock(), info });
          ip.greynoise = info;
        } else if (res.status === 401 || res.status === 403) {
          errors.push(`GreyNoise: HTTP ${res.status} (check the key)`);
          break;
        }
      } catch (err) {
        errors.push(`GreyNoise: ${err.message}`);
        break;
      }
    }
    return 'ok';
  }

  /** Enrich the top attacking IPs from Shodan InternetDB (keyless, free). */
  async function internetDb(ips, errors) {
    let asked = 0;
    for (const ip of ips) {
      const hit = idbCache.get(ip.ip);
      if (hit && clock() - hit.at < INTERNETDB_TTL) {
        if (hit.info) ip.internetdb = hit.info;
        continue;
      }
      if (asked >= INTERNETDB_PER_REFRESH) continue;
      asked += 1;
      try {
        const res = await request(URLS.internetdb(ip.ip), { headers: { Accept: 'application/json' } });
        if (res.status === 404) {
          idbCache.set(ip.ip, { at: clock(), info: null }); // not in Shodan — a real answer
          continue;
        }
        if (res.status === 429) {
          errors.push('InternetDB: rate limited');
          try {
            await res.body?.cancel();
          } catch {
            /* no-op */
          }
          break;
        }
        if (!res.ok) {
          errors.push(`InternetDB: HTTP ${res.status}`);
          break;
        }
        const info = normalizeInternetDb(JSON.parse((await res.text()) || '{}'));
        idbCache.set(ip.ip, { at: clock(), info });
        if (info) ip.internetdb = info;
      } catch (err) {
        errors.push(`InternetDB: ${err.message}`);
        break;
      }
    }
  }

  /**
   * Enrich the busiest attacking IPs with VirusTotal's reputation (how many
   * security vendors flag the address). Key-gated: without VIRUSTOTAL_API_KEY it
   * calls nothing and reports 'key-required'. Free public keys allow ~4/min, so
   * only a handful are looked up per refresh and each is cached for a day.
   */
  async function virusTotal(ips, errors) {
    const key = env('VIRUSTOTAL_API_KEY');
    if (!key) return 'key-required';
    let asked = 0;
    let status = 'ok';
    for (const ip of ips) {
      const hit = vtCache.get(ip.ip);
      if (hit && clock() - hit.at < VT_TTL) {
        if (hit.info) ip.virustotal = hit.info;
        continue;
      }
      if (asked >= VT_PER_REFRESH) continue;
      asked += 1;
      try {
        const res = await request(URLS.virustotalIp(ip.ip), { headers: { 'x-apikey': key, Accept: 'application/json' } });
        if (res.status === 429) {
          errors.push('VirusTotal: rate limited');
          try { await res.body?.cancel(); } catch { /* no-op */ }
          break;
        }
        if (res.status === 401 || res.status === 403) {
          errors.push(`VirusTotal: HTTP ${res.status} (check the key)`);
          status = 'error';
          break;
        }
        if (res.status === 404) {
          vtCache.set(ip.ip, { at: clock(), info: null }); // unknown to VT — a real answer
          continue;
        }
        if (!res.ok) {
          errors.push(`VirusTotal: HTTP ${res.status}`);
          status = 'error';
          break;
        }
        const info = normalizeVirusTotalIp(JSON.parse((await res.text()) || '{}'));
        vtCache.set(ip.ip, { at: clock(), info });
        if (info) ip.virustotal = info;
      } catch (err) {
        errors.push(`VirusTotal: ${err.message}`);
        status = 'error';
        break;
      }
    }
    return status;
  }

  /** CrowdSec CTI: crowd-sourced, behavior-labeled reputation for the busiest IPs. */
  async function crowdsec(ips, errors) {
    const key = env('CROWDSEC_API_KEY');
    if (!key) return 'key-required';
    let asked = 0;
    let status = 'ok';
    for (const ip of ips) {
      const hit = csCache.get(ip.ip);
      if (hit && clock() - hit.at < CROWDSEC_TTL) {
        if (hit.info) ip.crowdsec = hit.info;
        continue;
      }
      if (asked >= CROWDSEC_PER_REFRESH) continue;
      asked += 1;
      try {
        const res = await request(URLS.crowdsec(ip.ip), { headers: { 'x-api-key': key, Accept: 'application/json' } });
        if (res.status === 404) { csCache.set(ip.ip, { at: clock(), info: null }); continue; } // unknown to CrowdSec — a real answer
        if (res.status === 429) { errors.push('CrowdSec: rate limited'); try { await res.body?.cancel(); } catch { /* no-op */ } break; }
        if (res.status === 401 || res.status === 403) { errors.push(`CrowdSec: HTTP ${res.status} (check the key)`); status = 'error'; break; }
        if (!res.ok) { errors.push(`CrowdSec: HTTP ${res.status}`); status = 'error'; break; }
        const info = normalizeCrowdsec(JSON.parse((await res.text()) || '{}'));
        csCache.set(ip.ip, { at: clock(), info });
        if (info) ip.crowdsec = info;
      } catch (err) {
        errors.push(`CrowdSec: ${err.message}`);
        status = 'error';
        break;
      }
    }
    return status;
  }

  /**
   * ip-api.com enrichment: geolocation + the infrastructure type (datacenter /
   * residential / VPN-proxy / mobile) for the top attacker IPs. Keyless, HTTP,
   * 45/min; stops cleanly on rate-limit. Attaches ip.ipapi.
   */
  async function ipApi(ips, errors) {
    let asked = 0;
    let status = 'ok';
    for (const ip of ips) {
      const hit = ipApiCache.get(ip.ip);
      if (hit && clock() - hit.at < IPAPI_TTL) {
        if (hit.info) ip.ipapi = hit.info;
        continue;
      }
      if (asked >= IPAPI_PER_REFRESH) continue;
      asked += 1;
      try {
        const res = await request(URLS.ipApi(ip.ip), { headers: { Accept: 'application/json' } });
        if (res.status === 429) { errors.push('ip-api: rate limited'); try { await res.body?.cancel(); } catch { /* no-op */ } break; }
        if (!res.ok) { errors.push(`ip-api: HTTP ${res.status}`); status = 'error'; break; }
        const info = normalizeIpApi(JSON.parse((await res.text()) || '{}'));
        ipApiCache.set(ip.ip, { at: clock(), info });
        if (info) ip.ipapi = info;
      } catch (err) {
        errors.push(`ip-api: ${err.message}`);
        status = 'error';
        break;
      }
      await sleep(LOOKUP_GAP_MS);
    }
    return status;
  }

  /**
   * Cloudflare Security Center IP Intelligence — a second opinion on the busiest
   * attacker IPs from a source that sees a huge slice of global traffic: its own
   * threat categories + infrastructure type. Account-scoped, so it needs both the
   * Radar token (CLOUDFLARE_API_TOKEN) AND CLOUDFLARE_ACCOUNT_ID, with the token
   * carrying Account › Intel:Read. Degrades honestly: no account id → key-required;
   * 401/403 (token lacks Intel scope, or the plan lacks the entitlement) → off.
   */
  async function cloudflareIntel(ips, errors) {
    const token = env('CLOUDFLARE_API_TOKEN');
    const account = env('CLOUDFLARE_ACCOUNT_ID');
    if (!token || !account) return 'key-required';
    let asked = 0;
    let status = 'ok';
    for (const ip of ips) {
      const hit = cfIntelCache.get(ip.ip);
      if (hit && clock() - hit.at < CF_INTEL_TTL) {
        if (hit.info) ip.cfintel = hit.info;
        continue;
      }
      if (asked >= CF_INTEL_PER_REFRESH) continue;
      asked += 1;
      try {
        const res = await request(URLS.cfIntelIp(account, ip.ip), { headers: { Authorization: `Bearer ${token}`, Accept: 'application/json' } });
        if (res.status === 429) { errors.push('Cloudflare Intel: rate limited'); try { await res.body?.cancel(); } catch { /* no-op */ } break; }
        if (res.status === 401 || res.status === 403) {
          // Token lacks Account › Intel:Read, or the plan has no Intel entitlement.
          errors.push(`Cloudflare Intel: HTTP ${res.status} (token needs Account › Intel:Read + plan entitlement)`);
          try { await res.body?.cancel(); } catch { /* no-op */ }
          return 'off';
        }
        if (!res.ok) { errors.push(`Cloudflare Intel: HTTP ${res.status}`); status = 'error'; break; }
        const info = normalizeCfIntelIp(JSON.parse((await res.text()) || '{}'));
        cfIntelCache.set(ip.ip, { at: clock(), info });
        if (info) ip.cfintel = info;
      } catch (err) {
        errors.push(`Cloudflare Intel: ${err.message}`);
        status = 'error';
        break;
      }
      await sleep(LOOKUP_GAP_MS);
    }
    return status;
  }

  /** Free Shodan exposure scoreboard: how many hosts expose each risky service. */
  async function exposureScoreboard() {
    const key = env('SHODAN_API_KEY');
    if (!key) return KEY_REQUIRED;
    const results = await Promise.allSettled(
      EXPOSURE_QUERIES.map(async (q) => {
        const body = normalizeShodanCount(await getJson(URLS.shodanCount(key, q.query, 'country:100')));
        return { id: q.id, label: q.label, plain: q.plain, technical: q.technical, total: body.total, top: body.top };
      }),
    );
    const rows = results.filter((r) => r.status === 'fulfilled').map((r) => r.value);
    if (!rows.length) throw results[0]?.reason || new Error('no exposure data');
    return rows.sort((a, b) => b.total - a.total);
  }

  /** Censys exposure counts — a second opinion on the same risky services. */
  async function censysExposure() {
    const id = env('CENSYS_API_ID');
    const secret = env('CENSYS_API_SECRET');
    if (!id || !secret) return KEY_REQUIRED;
    const auth = `Basic ${Buffer.from(`${id}:${secret}`).toString('base64')}`;
    const results = await Promise.allSettled(
      CENSYS_EXPOSURE_QUERIES.map(async (q) => {
        const body = normalizeCensysAggregate(await getJson(URLS.censysAggregate(q.query), { headers: { Authorization: auth, Accept: 'application/json' } }));
        return [q.id, { total: body.total, top: body.top }];
      }),
    );
    const out = {};
    for (const r of results) if (r.status === 'fulfilled') out[r.value[0]] = r.value[1];
    if (!Object.keys(out).length) throw results[0]?.reason || new Error('no Censys data');
    return out; // { id -> { total, top } }
  }

  async function dshield(errors) {
    let ips = [];
    try {
      ips = normalizeTopIps(await getJson(`https://isc.sans.edu/api/topips/records/${TOP_IPS}?json`)).slice(0, TOP_IPS);
    } catch (err) {
      errors.push(`DShield top IPs: ${err.message}`);
      return { ips: [], ports: [], ok: false };
    }
    let ports = [];
    try {
      ports = normalizeTopPorts(await getJson('https://isc.sans.edu/api/topports/records/10?json'));
    } catch (err) {
      errors.push(`DShield top ports: ${err.message}`);
    }
    return { ips, ports, ok: true };
  }

  function fortiguardFeeds() {
    const custom = env('FORTIGUARD_RSS');
    return custom
      ? custom.split(',').map((url) => ({ label: 'FortiGuard', url: url.trim() })).filter((f) => /^https:\/\//.test(f.url))
      : DEFAULT_FORTIGUARD_FEEDS;
  }

  const fetchers = {
    radar: () => {
      const token = env('CLOUDFLARE_API_TOKEN');
      if (!token) return KEY_REQUIRED;
      const headers = { Authorization: `Bearer ${token}`, Accept: 'application/json' };
      const get = (path, params) => getJson(radarUrl(path, params), { headers });
      return Promise.allSettled([
        get('layer7/top/attacks', { limit: '20' }),
        get('layer3/top/attacks', { limit: '15' }),
        get('layer7/top/industry', { limit: '8' }),
        get('layer7/top/locations/target', { limit: '8' }),
      ]).then(([l7, l3, industry, targets]) => {
        if ([l7, l3, industry, targets].every((r) => r.status === 'rejected')) throw l7.reason;
        return {
          pairs: [
            ...(l7.status === 'fulfilled' ? normalizeRadarPairs(l7.value, 'L7') : []),
            ...(l3.status === 'fulfilled' ? normalizeRadarPairs(l3.value, 'L3') : []),
          ],
          industries: industry.status === 'fulfilled' ? normalizeRadarTop(industry.value) : [],
          targets: targets.status === 'fulfilled' ? normalizeRadarTop(targets.value) : [],
        };
      });
    },
    blocklist: async () => {
      const lists = {};
      const results = await Promise.allSettled(
        [...SERVICE_ORDER, 'strongips'].map(async (s) => [s, parseIpList(await getText(URLS.blocklist(s)))]),
      );
      for (const r of results) if (r.status === 'fulfilled') lists[r.value[0]] = r.value[1];
      if (!Object.keys(lists).length) throw results[0].reason;
      return lists;
    },
    threatfox: async () => {
      const key = env('ABUSECH_AUTH_KEY');
      if (!key) return KEY_REQUIRED;
      return normalizeThreatFox(
        await getJson(URLS.threatfox, {
          method: 'POST',
          headers: { 'Auth-Key': key, 'Content-Type': 'application/json', Accept: 'application/json' },
          body: JSON.stringify({ query: 'get_iocs', days: 1 }),
        }),
      );
    },
    urlhaus: async () => {
      const key = env('ABUSECH_AUTH_KEY');
      if (!key) return KEY_REQUIRED;
      return normalizeUrlhaus(await getJson(URLS.urlhaus, { headers: { 'Auth-Key': key, Accept: 'application/json' } }));
    },
    otx: async () => {
      const key = env('OTX_API_KEY');
      if (!key) return KEY_REQUIRED;
      return normalizeOtx(await getJson(URLS.otx, { headers: { 'X-OTX-API-KEY': key, Accept: 'application/json' } }));
    },
    drop: async () => {
      try {
        return parseDrop(await getText(URLS.dropJson));
      } catch {
        return parseDrop(await getText(URLS.dropTxt));
      }
    },
    tor: async () => new Set(parseIpList(await getText(URLS.tor))),
    kev: async () => normalizeKev(await getJson(URLS.kev)),
    // VulnCheck KEV: ~3× CISA's exploited-CVE set + exploitation sources/ransomware.
    vulncheck: async () => {
      const key = env('VULNCHECK_API_KEY');
      if (!key) return KEY_REQUIRED;
      return normalizeVulncheckKev(await getJson(URLS.vulncheckKev(), { headers: { Authorization: `Bearer ${key}`, Accept: 'application/json' } }));
    },
    fortiguard: async () => {
      const items = [];
      const errs = [];
      await Promise.all(
        fortiguardFeeds().map(async (f) => {
          try {
            items.push(...parseRssItems(await getText(f.url), f.label).slice(0, 12));
          } catch (err) {
            errs.push(`${f.label}: ${err.message}`);
          }
        }),
      );
      if (!items.length && errs.length) throw new Error(errs.join('; '));
      return items;
    },
    bgp: async () => {
      const token = env('CLOUDFLARE_API_TOKEN');
      if (!token) return KEY_REQUIRED;
      const headers = { Authorization: `Bearer ${token}`, Accept: 'application/json' };
      const [h, l] = await Promise.allSettled([getJson(URLS.bgpHijacks, { headers }), getJson(URLS.bgpLeaks, { headers })]);
      if (h.status === 'rejected' && l.status === 'rejected') throw h.reason;
      const hijacks = h.status === 'fulfilled' ? normalizeBgpHijacks(h.value) : [];
      // Keyless second opinion: corroborate each hijack with RIPEstat RPKI
      // validation. Best-effort — a RIPEstat hiccup never fails the BGP source.
      await enrichHijacksWithRipe(hijacks, { fetchImpl, cache: ripeCache, now: clock });
      return {
        hijacks,
        leaks: l.status === 'fulfilled' ? normalizeBgpLeaks(l.value) : [],
      };
    },
    // Certificate Transparency lookalike watch (keyless, crt.sh). crt.sh is slow
    // and flaky, so query ONE watched brand per refresh and accumulate findings
    // across refreshes; a crt.sh failure keeps the prior findings, never throws.
    certs: async () => {
      const watch = parseWatchConfig(env('CT_WATCH'));
      if (!watch.length) return certStore.slice();
      const item = watch[certTermIdx % watch.length];
      certTermIdx += 1;
      try {
        const res = await fetchImpl(crtShUrl(item.label), {
          headers: { 'User-Agent': USER_AGENT, Accept: 'application/json' },
          signal: AbortSignal.timeout(18_000),
        });
        if (res.ok) {
          const found = extractLookalikes(parseCrtShResults(await res.json()), item);
          mergeFindings(certStore, found, { now: clock });
        }
      } catch { /* crt.sh slow/down — keep what we have */ }
      return certStore.slice();
    },
    malwarebazaar: async () => {
      const key = env('ABUSECH_AUTH_KEY');
      if (!key) return KEY_REQUIRED;
      return normalizeMalwareBazaar(
        await getJson(URLS.malwarebazaar, {
          method: 'POST',
          headers: { 'Auth-Key': key, 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
          body: new URLSearchParams({ query: 'get_recent', selector: 'time' }).toString(),
        }),
      );
    },
    sslbl: async () => {
      const key = env('ABUSECH_AUTH_KEY');
      return parseSslbl(await getText(URLS.sslbl, { headers: key ? { 'Auth-Key': key } : {} }));
    },
    hibp: async () => normalizeHibp(await getJson(URLS.hibp, { headers: { Accept: 'application/json' } })),
    poc: async () => {
      const token = env('GITHUB_TOKEN');
      const year = new Date(clock()).getUTCFullYear();
      const headers = { Accept: 'application/vnd.github+json', ...(token ? { Authorization: `Bearer ${token}` } : {}) };
      return normalizePocSearch(await getJson(URLS.poc(year), { headers }));
    },
    ics: async () => parseRssItems(await getText(URLS.icsAdvisories), 'ICS').slice(0, 8),
    openphish: async () => parseOpenPhish(await getText(URLS.openphish)),
    c2intel: async () => parseC2Intel(await getText(URLS.c2intel)),
    malpedia: async () => normalizeMalpedia(await getJson(URLS.malpedia)),
    exposure: exposureScoreboard,
    censys: censysExposure,
    // IPsum reputation scores (keyless): ip → how many blocklists flag it.
    ipsum: async () => parseIpsum(await getText(URLS.ipsum)),
    // Worldwide-scatter attacker-IP feeds (all keyless); geolocated per-IP below.
    digitalside: async () => await getText(URLS.digitalside),
    mirage: async () => parseMirage(await getText(URLS.mirage)),
    mirageUrls: async () => parseMirageUrls(await getText(URLS.mirageUrls)),
    // NadSec honeypot: convert its full country names to codes here so the pure
    // merge in buildAttackerIps stays code-based like the other feeds.
    nadsec: async () => parseNadsecThreats(await getJson(URLS.nadsecThreats)).map((n) => ({ ...n, country: countryCodeFromName(n.countryName) })),
    tweetfeed: async () => normalizeTweetFeed(await getJson(URLS.tweetfeed)),
    phishunt: async () => parsePhishunt(await getJson(URLS.phishunt)),
    cins: async () => await getText(URLS.cins),
    et: async () => await getText(URLS.etCompromised),
    blocklistAll: async () => await getText(URLS.blocklistAll),
    feodo: async () => parseFeodoIps(await getJson(URLS.feodoIps)),
  };

  async function resolveHosts(hosts, errors) {
    let asked = 0;
    for (const h of hosts) {
      const hit = hostCache.get(h.host);
      if (hit && clock() - hit.at < IP_TTL) {
        h.ip = hit.ip;
        continue;
      }
      if (asked >= PHISH_SAMPLE) continue;
      asked += 1;
      try {
        const ips = await Promise.race([resolve4(h.host), new Promise((_, rej) => setTimeout(() => rej(new Error('timeout')), 3000).unref?.())]);
        h.ip = Array.isArray(ips) ? ips[0] || '' : '';
      } catch {
        h.ip = '';
      }
      hostCache.set(h.host, { at: clock(), ip: h.ip });
    }
    return hosts.filter((h) => h.ip);
  }

  async function epssFor(cves, errors) {
    const want = [...new Set(cves.filter((c) => /^CVE-\d{4}-\d+$/.test(c)))].slice(0, 40);
    const missing = want.filter((c) => !(epssCache.get(c) && clock() - epssCache.get(c).at < EPSS_TTL));
    if (missing.length) {
      try {
        const m = normalizeEpss(await getJson(URLS.epss(missing)));
        for (const c of missing) epssCache.set(c, { at: clock(), value: m.get(c) || null });
      } catch (err) {
        errors.push(`EPSS: ${err.message}`);
      }
    }
    return new Map(want.map((c) => [c, epssCache.get(c)?.value || null]));
  }

  async function build() {
    const errors = [];
    const ids = Object.keys(fetchers);
    const [dsh, abuse, ...entries] = await Promise.all([
      dshield(errors),
      Promise.resolve(threatIntel()?.get?.('abuseipdb')).catch(() => null),
      ...ids.map((id) => cached(id, SOURCE_TTL[id], fetchers[id])),
    ]);
    const src = Object.fromEntries(ids.map((id, i) => [id, entries[i]]));
    const val = (id) => src[id]?.value;
    for (const [id, e] of Object.entries(src)) if (e.error) errors.push(`${id}: ${e.error}`);

    // Membership sets for tagging.
    const lists = val('blocklist') || {};
    const sets = Object.fromEntries(Object.entries(lists).map(([k, v]) => [k, new Set(v)]));
    const tor = val('tor') || new Set();
    const drop = val('drop') || [];
    const iocs = val('threatfox') || [];
    const iocByIp = new Map(iocs.filter((i) => i.ip).map((i) => [i.ip, i]));
    const sslblList = val('sslbl') || [];
    const sslblSet = new Set(sslblList);
    const malpedia = val('malpedia');
    const ipsum = val('ipsum') instanceof Map ? val('ipsum') : new Map();
    const tag = (ip) => {
      ip.services = SERVICE_ORDER.filter((s) => sets[s]?.has(ip.ip));
      ip.tor = tor.has(ip.ip);
      const d = drop.length ? findRange(ip.ip, drop) : null;
      ip.drop = Boolean(d);
      if (d) ip.dropRef = d.sbl;
      ip.strong = Boolean(sets.strongips?.has(ip.ip));
      const ioc = iocByIp.get(ip.ip);
      if (ioc) Object.assign(ip, { malware: ioc.malware, threatType: ioc.threatType });
      ip.sslbl = sslblSet.has(ip.ip);
      const n = ipsum.get(ip.ip);
      if (n) ip.ipsum = n; // how many public blocklists flag this IP
      return ip;
    };

    // Country lookups, shared budget: DShield top IPs first, then samples.
    const budget = { left: MAX_NEW_LOOKUPS, failed: false };
    await lookupCountries(dsh.ips, budget, errors);
    const blocklistIps = SERVICE_ORDER.flatMap((s) =>
      spacedSample(lists[s] || [], BLOCKLIST_SAMPLE).map((ip) => ({ ip, services: [s] })),
    );
    await lookupCountries(blocklistIps, budget, errors);
    const c2 = [
      ...iocs.filter((i) => i.ip && i.threatType === 'botnet_cc').slice(0, 24),
      ...spacedSample(val('c2intel') || [], C2INTEL_SAMPLE).map((x) => ({ ...x, ioc: x.ip, source: 'C2IntelFeeds' })),
      ...spacedSample(sslblList, SSLBL_SAMPLE).map((ip) => ({ ip, ioc: ip, malware: 'SSLBL-listed botnet server', threatType: 'botnet_cc', source: 'SSLBL' })),
      ...spacedSample(val('mirageUrls') || [], 12).map((u) => ({ ip: u.ip, ioc: u.url, malware: 'Honeypot-captured payload/C2 URL', threatType: 'payload_delivery', source: 'OffSeq Mirage' })),
    ];
    await lookupCountries(c2, budget, errors);
    const phish = val('openphish') || { total: 0, hosts: [] };
    const phishHosts = await resolveHosts(spacedSample(phish.hosts, PHISH_SAMPLE).map((h) => ({ ...h })), errors);
    await lookupCountries(phishHosts, budget, errors);

    // CT lookalikes → pin where they are hosted now. Own small budget so a few
    // always resolve even when the main geo budget is spent; degrades to none.
    const certFindings = val('certs') || [];
    const certBudget = { left: 8, failed: false };
    const certHosts = await resolveHosts(certFindings.slice(0, 10).map((f) => ({ host: f.domain, brand: f.brand })), errors);
    await lookupCountries(certHosts, certBudget, errors);

    dsh.ips.forEach(tag);
    blocklistIps.forEach((ip) => {
      const own = ip.services;
      tag(ip);
      if (!ip.services.length) ip.services = own;
    });
    const gnStatus = await greyNoise(dsh.ips.slice(0, 10), errors);
    // Shodan InternetDB enrichment (keyless): the busiest sources first.
    const bySize = [...dsh.ips].sort((a, b) => (b.reports || 0) - (a.reports || 0));
    await internetDb(bySize.slice(0, INTERNETDB_PER_REFRESH), errors);
    // VirusTotal reputation (key-gated): the busiest handful, respecting 4/min.
    const vtStatus = await virusTotal(bySize.slice(0, 8), errors);
    const csStatus = await crowdsec(bySize.slice(0, 8), errors);
    // ip-api: geolocation + infrastructure type for the busiest sources.
    const ipApiStatus = await ipApi(bySize.slice(0, IPAPI_PER_REFRESH), errors);
    // Cloudflare IP Intelligence: a second-opinion threat verdict on the busiest
    // IPs (account-scoped; honest-degrades when the token/plan can't reach it).
    const cfIntelStatus = await cloudflareIntel(bySize.slice(0, CF_INTEL_PER_REFRESH), errors);

    // Record every top attacker IP into the persistent history and attach its
    // repeat-offender status, so the popup can say "seen again across N days".
    for (const ip of dsh.ips) {
      historyStore.record(ip.ip, {
        sources: ip.services,
        country: ip.ipapi?.country,
        infra: ip.ipapi && classifyInfra(ip.ipapi)?.type,
        asn: ip.ipapi?.as, // "AS#### Org" — stable network key for the leaderboard
        asname: ip.ipapi?.asname,
      });
      ip.repeat = historyStore.offender(ip.ip);
    }

    const abusePoints = abuse && (abuse.status === 'ok' || abuse.status === 'stale') ? abuse.points || [] : [];
    const rows = buildSources(dsh.ips, abusePoints, blocklistIps);
    for (const r of rows) r.ips = r.ips.map((ip) => ({ ip: ip.ip, lines: describeIp(ip) }));

    // Worldwide scatter: merge the high-volume attacker-IP feeds, geolocate
    // each to a city, and append city-level source rows so the globe fills
    // with origins from all over — not just a cluster of country centroids.
    // Fully degrades to nothing when the feeds or geolocation are unavailable.
    const attackerIps = buildAttackerIps({
      cins: val('cins') || '',
      et: val('et') || '',
      blocklistAll: val('blocklistAll') || '',
      feodo: val('feodo') || [],
      digitalside: val('digitalside') || '',
      mirage: val('mirage') || [],
      tweetfeed: val('tweetfeed') || [],
      nadsec: val('nadsec') || [],
    });
    for (const a of attackerIps) {
      const n = ipsum.get(a.ip);
      if (n) a.ipsum = n; // IPsum corroboration score
      historyStore.record(a.ip, {
        sources: a.sources,
        country: a.country,
        techniques: a.honeypot?.attack,
        confidence: a.honeypot?.confidence,
        // Mirage carries the numeric ASN + org directly; normalize to the same
        // "AS#### Org" key shape ip-api uses so both feeds land on one network row.
        asn: a.honeypot?.asn ? `AS${a.honeypot.asn}${a.honeypot.asOrg ? ` ${a.honeypot.asOrg}` : ''}` : undefined,
        asname: a.honeypot?.asOrg,
      });
      a.repeat = historyStore.offender(a.ip); // seen before? repeat offender?
    }
    const geoMap = attackerIps.length ? await ipGeo.resolve(attackerIps.map((a) => a.ip), errors) : new Map();
    rows.push(...buildScatterSources(attackerIps, geoMap));

    const radar = val('radar') || { pairs: [], industries: [], targets: [] };
    const pairs = buildPairs(radar.pairs);
    const malware = buildMalwarePoints(c2, malpedia);
    // phishunt.io adds brand-targeted phishing already resolved to a hosting
    // country, so it enriches the phishing layer without spending the geo budget.
    const phishuntHosts = (val('phishunt') || [])
      .map((p) => ({ host: p.host, brand: p.brand, country: countryCodeFromName(p.countryName) }))
      .filter((p) => p.country);
    const phishing = buildPhishPoints([...phishHosts, ...phishuntHosts]);
    const certPoints = buildCertPoints(certHosts);
    const bgp = val('bgp') || { hijacks: [], leaks: [] };
    const hijacks = buildHijacks(bgp.hijacks);
    const leaks = buildLeaks(bgp.leaks);
    const attackTypes = SERVICE_ORDER.filter((s) => lists[s]?.length).map((s) => ({
      service: s,
      count: lists[s].length,
      ...SERVICE_INFO[s],
    }));
    const pocs = val('poc') || [];
    const kev = val('kev') || [];
    const vulncheck = val('vulncheck') || [];
    const epss = await epssFor([...kev.map((v) => v.cveID), ...pocs.map((p) => p.cve), ...vulncheck.map((v) => v.cve)], errors);
    const dailyReports = dsh.ips.reduce((sum, ip) => sum + ip.reports, 0);

    historyStore.save(); // persist this refresh's sightings (best-effort)

    // Attacker trends, then enrich the most-active live techniques with MITRE
    // D3FEND countermeasures — "you're seeing this technique; here's how to
    // defend against it." Keyless, best-effort and week-cached; honest-degrades
    // to no defenses when d3fend.mitre.org is unreachable (e.g. offline).
    const trends = historyStore.trends();
    const topTech = (trends.byTechnique || []).map((t) => t.key).slice(0, 10);
    let d3fendStatus = 'ok';
    if (topTech.length) {
      const d3fendMap = await enrichTechniquesWithD3fend(topTech, { fetchImpl: request, cache: d3fendCache, now: clock });
      if (d3fendMap.size) trends.defenses = Object.fromEntries(d3fendMap);
      else d3fendStatus = 'degraded'; // attempted, nothing resolved (unreachable or unmapped)
    }

    const body = {
      status: rows.length || pairs.length || malware.length ? 'ok' : 'error',
      updatedAt: new Date(clock()).toISOString(),
      target: TARGET,
      // Attacker trends over time (repeat offenders, per-day uniques, tallies).
      trends,
      sources: rows,
      pairs,
      malware,
      phishing,
      certWatch: certPoints,
      hijacks,
      leaks,
      attackTypes,
      ddos: {
        industries: radar.industries.map((i) => ({
          ...i,
          plain: `${i.name} websites took ${i.value.toFixed(1)}% of the web attacks Cloudflare blocked.`,
          technical: `Cloudflare Radar L7 top industry: ${i.value.toFixed(2)}% of mitigated requests (24h).`,
        })),
        targets: radar.targets,
      },
      exposure: mergeExposure(val('exposure') || [], val('censys') || null),
      ports: dsh.ports.map((p) => ({ ...p, ...portExplained(p.port, p.service) })),
      rate: {
        perMinute: Math.round((dailyReports / 1440) * 10) / 10,
        basis: `DShield reports from the top ${dsh.ips.length} sources, averaged over a day`,
      },
      alerts: buildAlerts({
        fortiguard: val('fortiguard') || [],
        otx: val('otx') || [],
        kev,
        urlhaus: val('urlhaus'),
        iocs,
        epss,
        hijacks,
        leaks,
        malwarebazaar: val('malwarebazaar'),
        breaches: val('hibp') || [],
        pocs,
        ics: val('ics') || [],
        phish,
        c2intel: val('c2intel') || [],
        malpedia,
        certWatch: val('certs') || [],
        vulncheck,
      }),
      abuseipdb: abuse?.status || 'off',
      feeds: [
        { id: 'dshield', label: 'SANS ISC / DShield', status: dsh.ok ? 'ok' : 'error' },
        { id: 'abuseipdb', label: 'AbuseIPDB', status: abuse?.status || 'off', keyEnv: 'ABUSEIPDB_API_KEY' },
        ...ids.map((id) => ({ id, label: FEED_LABELS[id], status: src[id].status, error: src[id].error, keyEnv: FEED_KEYS[id] || null })),
        { id: 'epss', label: 'FIRST EPSS', status: errors.some((e) => e.startsWith('EPSS')) ? 'error' : 'ok' },
        { id: 'greynoise', label: env('GREYNOISE_API_KEY') ? 'GreyNoise' : 'GreyNoise (no key, smaller daily allowance)', status: gnStatus, keyEnv: 'GREYNOISE_API_KEY' },
        { id: 'internetdb', label: 'Shodan InternetDB (keyless)', status: errors.some((e) => e.startsWith('InternetDB')) ? 'error' : 'ok' },
        { id: 'virustotal', label: env('VIRUSTOTAL_API_KEY') ? 'VirusTotal (IP reputation)' : 'VirusTotal (add VIRUSTOTAL_API_KEY)', status: vtStatus, keyEnv: 'VIRUSTOTAL_API_KEY' },
        { id: 'crowdsec', label: env('CROWDSEC_API_KEY') ? 'CrowdSec CTI (crowd IP reputation)' : 'CrowdSec CTI (add CROWDSEC_API_KEY)', status: csStatus, keyEnv: 'CROWDSEC_API_KEY' },
        { id: 'ipapi', label: 'ip-api.com (geolocation + infrastructure type, keyless)', status: ipApiStatus },
        { id: 'cfintel', label: env('CLOUDFLARE_ACCOUNT_ID') ? 'Cloudflare IP Intelligence (threat categories + infra)' : 'Cloudflare IP Intelligence (add CLOUDFLARE_ACCOUNT_ID + Intel:Read token)', status: cfIntelStatus, keyEnv: 'CLOUDFLARE_ACCOUNT_ID' },
        { id: 'd3fend', label: 'MITRE D3FEND (recommended countermeasures, keyless)', status: d3fendStatus },
      ],
      errors,
    };
    return body;
  }

  return {
    async get() {
      if (snapshot && clock() - snapshot.at < TTL) return snapshot.body;
      inflight ??= build()
        .then((body) => {
          const lastGood = snapshot?.body?.sources?.length ? snapshot.body : null;
          if (!body.sources.length && !body.pairs.length && !body.malware.length && lastGood) {
            // Keep the last good arcs (and any fresh ticker items); retry in 5 minutes.
            const stale = { ...lastGood, status: 'stale', alerts: body.alerts.length ? body.alerts : lastGood.alerts, feeds: body.feeds, errors: body.errors };
            snapshot = { at: clock() - TTL + RETRY_MS, body: lastGood };
            return stale;
          }
          snapshot = { at: body.status === 'ok' ? clock() : clock() - TTL + RETRY_MS, body };
          return body;
        })
        .finally(() => {
          inflight = null;
        });
      return inflight;
    },
  };
}

const FEED_LABELS = Object.freeze({
  radar: 'Cloudflare Radar',
  blocklist: 'blocklist.de',
  threatfox: 'abuse.ch ThreatFox',
  urlhaus: 'abuse.ch URLhaus',
  otx: 'AlienVault OTX',
  drop: 'Spamhaus DROP',
  tor: 'Tor exit list',
  kev: 'CISA KEV',
  vulncheck: 'VulnCheck KEV (expanded exploited CVEs)',
  fortiguard: 'FortiGuard',
  bgp: 'Cloudflare Radar BGP (route hijacks & leaks) · RIPEstat RPKI validation',
  certs: 'crt.sh Certificate Transparency (lookalike-domain watch)',
  malwarebazaar: 'abuse.ch MalwareBazaar',
  sslbl: 'abuse.ch SSLBL',
  hibp: 'Have I Been Pwned (breaches)',
  poc: 'GitHub PoC watch',
  ics: 'CISA ICS advisories',
  openphish: 'OpenPhish',
  phishunt: 'phishunt.io (brand-targeted phishing, pre-geolocated · CC0)',
  c2intel: 'C2IntelFeeds',
  malpedia: 'Malpedia',
  exposure: 'Shodan exposure counts (free)',
  censys: 'Censys exposure counts (second opinion)',
  ipsum: 'IPsum (30+ blocklists aggregated, scored)',
  digitalside: 'DigitalSide OSINT (malware-sample IPs)',
  mirage: 'OffSeq Mirage honeypot (verified attackers · CC BY 4.0)',
  mirageUrls: 'OffSeq Mirage honeypot (payload/C2 URLs)',
  nadsec: 'NadSec-Online (T-Pot honeypot top threats · keyless)',
  tweetfeed: 'TweetFeed (community IOCs from X/Twitter researchers)',
  cins: 'CINS Army (attacker IPs)',
  et: 'Emerging Threats (compromised IPs)',
  blocklistAll: 'blocklist.de (all attackers)',
  feodo: 'abuse.ch Feodo Tracker (C2 IPs)',
});
const FEED_KEYS = Object.freeze({
  radar: 'CLOUDFLARE_API_TOKEN',
  vulncheck: 'VULNCHECK_API_KEY',
  threatfox: 'ABUSECH_AUTH_KEY',
  urlhaus: 'ABUSECH_AUTH_KEY',
  otx: 'OTX_API_KEY',
  bgp: 'CLOUDFLARE_API_TOKEN',
  malwarebazaar: 'ABUSECH_AUTH_KEY',
  exposure: 'SHODAN_API_KEY',
  censys: 'CENSYS_API_ID',
});

/** EPSS line for a CVE, as an alert detail. */
function epssDetail(epss, cve) {
  const e = epssExplained(epss?.get?.(cve));
  return e ? [{ label: `EPSS · ${cve}`, plain: e.plain, technical: e.technical, link: `https://www.first.org/epss/` }] : [];
}

/**
 * Every alert: { source, title, plain, technical, link, time, details? }.
 * `details` are extra two-voice lines (EPSS odds, ATT&CK techniques).
 * Newest first, sources interleaved so no one feed floods the ticker.
 */
export function buildAlerts({
  fortiguard = [], otx = [], kev = [], urlhaus = null, iocs = [], epss = new Map(),
  hijacks = [], leaks = [], malwarebazaar = null, breaches = [], pocs = [], ics = [], phish = null, c2intel = [], malpedia = null,
  certWatch = [], vulncheck = [],
} = {}) {
  const lanes = [];
  lanes.push(buildCertWatchAlerts(certWatch));
  // VulnCheck KEV: show its exploited CVEs, flagging the ones NOT yet on CISA's
  // list (the early-warning delta) and dropping exact CISA-KEV dupes.
  const cisaKev = new Set(kev.map((v) => str(v.cveID).toUpperCase()));
  lanes.push(
    vulncheck.slice(0, 6).map((v) => ({
      source: 'VulnCheck KEV',
      ...vulncheckExplained(v, cisaKev.has(v.cve)),
      link: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(v.cve)}`,
      time: v.dateAdded ? `${v.dateAdded}T00:00:00Z` : null,
      details: epssDetail(epss, v.cve),
    })),
  );
  lanes.push(
    fortiguard.map((a) => {
      const kind = FORTIGUARD_KINDS[a.source] || FORTIGUARD_KINDS['Threat Signal'];
      return { source: `FortiGuard ${a.source}`, title: a.title, plain: kind.plain, technical: `${kind.technical} “${a.title}”`, link: a.link, time: a.time };
    }),
  );
  lanes.push(
    otx.slice(0, 12).map((p) => {
      const techniques = (p.attack_ids || []).map(techniqueExplained).filter(Boolean).slice(0, 5);
      return {
        source: 'OTX',
        ...pulseExplained(p),
        link: p.id ? `https://otx.alienvault.com/pulse/${p.id}` : '',
        time: p.time || null,
        details: techniques.map((t) => ({ label: `${t.id} · ${t.name}`, plain: t.plain, technical: t.technical, link: t.link })),
      };
    }),
  );
  lanes.push(
    kev.map((v) => ({
      source: 'CISA KEV',
      ...kevExplained(v),
      link: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(v.cveID)}`,
      time: v.dateAdded ? `${v.dateAdded}T00:00:00Z` : null,
      details: epssDetail(epss, v.cveID),
    })),
  );
  lanes.push(
    pocs.slice(0, 6).map((p) => ({
      source: 'PoC watch',
      ...pocExplained(p),
      link: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(p.cve)}`,
      time: p.created || null,
      details: epssDetail(epss, p.cve),
    })),
  );
  lanes.push(ics.slice(0, 6).map((a) => ({ source: 'CISA ICS', ...icsAdvisoryExplained(a), link: a.link, time: a.time })));
  lanes.push(hijacks.slice(0, 5).map((h) => ({ source: 'BGP hijack', title: h.title, plain: h.plain, technical: h.technical, link: 'https://radar.cloudflare.com/routing', time: h.time })));
  lanes.push(leaks.slice(0, 3).map((l) => ({ source: 'BGP leak', title: l.title, plain: l.plain, technical: l.technical, link: 'https://radar.cloudflare.com/routing', time: l.time })));
  lanes.push(breaches.map((b) => ({ source: 'Breach', ...breachExplained(b), link: `https://haveibeenpwned.com/PwnedWebsites#${encodeURIComponent(b.name)}`, time: b.addedDate || null })));
  const extra = [];
  if (iocs.length) {
    const counts = new Map();
    for (const i of iocs) if (i.malware) counts.set(i.malware, (counts.get(i.malware) || 0) + 1);
    const top = [...counts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 3);
    if (top.length) {
      const f = explainFamily(top[0][0], undefined, malpedia);
      extra.push({
        source: 'ThreatFox',
        title: `Most-reported malware today: ${top.map(([n, c]) => `${n} (${c})`).join(', ')}`,
        plain: `${top[0][0]}: ${f.plain}`,
        technical: `ThreatFox IOCs (24h): ${iocs.length} indicators; top families ${top.map(([n, c]) => `${n}=${c}`).join(', ')}. ${f.technical}`,
        link: 'https://threatfox.abuse.ch/browse/',
        time: null,
      });
    }
  }
  if (urlhaus?.total) {
    extra.push({
      source: 'URLhaus',
      title: `${urlhaus.online} malware download links are live right now`,
      plain: `Researchers reported ${urlhaus.total} web links handing out malware in the last few days; ${urlhaus.online} still work. Opening one infects the computer.`,
      technical: `URLhaus recent URLs: ${urlhaus.total} (online ${urlhaus.online}); top tags ${urlhaus.topTags.map((t) => `${t.tag}=${t.count}`).join(', ') || 'n/a'}.`,
      link: 'https://urlhaus.abuse.ch/browse/',
      time: null,
    });
  }
  if (malwarebazaar?.total) extra.push({ source: 'MalwareBazaar', ...malwareBazaarExplained(malwarebazaar), link: 'https://bazaar.abuse.ch/browse/', time: null });
  if (phish?.total) {
    const brands = new Map();
    for (const h of phish.hosts) if (h.brand) brands.set(h.brand, (brands.get(h.brand) || 0) + h.urls);
    const top = [...brands.entries()].sort((a, b) => b[1] - a[1]).slice(0, 3);
    extra.push({
      source: 'OpenPhish',
      title: `${phish.total.toLocaleString('en-US')} phishing pages active${top.length ? ` — most faked: ${top[0][0]}` : ''}`,
      plain: `${PHISHING.plain}${top.length ? ` The most-copied brands right now: ${top.map(([n]) => n).join(', ')}.` : ''}`,
      technical: `${PHISHING.technical} ${phish.total} URLs on ${phish.hosts.length} hosts${top.length ? `; brand keywords ${top.map(([n, c]) => `${n}=${c}`).join(', ')}` : ''}.`,
      link: 'https://openphish.com/',
      time: null,
    });
  }
  if (c2intel.length) {
    const tools = new Map();
    for (const c of c2intel) tools.set(c.malware, (tools.get(c.malware) || 0) + 1);
    const top = [...tools.entries()].sort((a, b) => b[1] - a[1]).slice(0, 3);
    extra.push({
      source: 'C2IntelFeeds',
      title: `${c2intel.length.toLocaleString('en-US')} hacking-toolkit servers seen this month — mostly ${top[0][0]}`,
      plain: C2_TOOLS.plain,
      technical: `${C2_TOOLS.technical} ${top.map(([n, c]) => `${n}=${c}`).join(', ')}.`,
      link: 'https://github.com/drb-ra/C2IntelFeeds',
      time: null,
    });
  }
  lanes.push(extra);
  const sorted = lanes.map((l) => [...l].sort((a, b) => String(b.time || '').localeCompare(String(a.time || ''))));
  const out = [];
  for (let i = 0; out.length < 60 && sorted.some((l) => i < l.length); i++) for (const l of sorted) if (l[i] && out.length < 60) out.push(l[i]);
  return out;
}

export function createAttackMapMiddleware(options) {
  const service = createAttackMapService(options);
  return async function attackMapMiddleware(req, res) {
    const send = (status, body) => {
      if (res.headersSent) return;
      res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify(body));
    };
    if (req.method !== 'GET') return send(405, { error: 'method not allowed' });
    try {
      return send(200, await service.get());
    } catch (err) {
      return send(500, { error: `attack-map error: ${err?.message || err}` });
    }
  };
}

export function attackMapProxy() {
  const middleware = createAttackMapMiddleware();
  return {
    name: 'anansi-attack-map',
    configureServer(server) {
      server.middlewares.use('/api/attackmap', middleware);
    },
    configurePreviewServer(server) {
      server.middlewares.use('/api/attackmap', middleware);
    },
  };
}
