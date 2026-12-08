/**
 * V.E.N.O.M globe layer: what an attacker is fielding, placed on the map.
 *
 * Four things, all from public data. Nothing here contacts a target.
 *   - C2 nodes: live command-and-control servers from public trackers, grouped by
 *     family and place. Red-team frameworks (Cobalt Strike, Sliver…) are flagged
 *     apart from ordinary malware C2.
 *   - Strikes: honeypot attackers grouped by origin country, with the CVEs they
 *     fired and how armed those CVEs are. The feed names the shooter, not which
 *     sensor was hit, so a strike has an origin and no invented victim end.
 *   - Drops: a CVE that gained a public weapon (PoC, Exploit-DB, Nuclei,
 *     Metasploit) in the last 14 days, placed at the affected vendor's home
 *     country when it's known. Otherwise it's counted as unplaced, never guessed.
 *   - Placement is approximate: a city from public IP geolocation when there is
 *     one, otherwise the country centroid. Each item says which.
 */
import { countryCentroid } from '../anansi/threat-feeds.js';
import { canonicalFamily, DUAL_USE } from './c2.js';

const str = (v) => (v == null ? '' : String(v).trim());
const DAY = 86_400_000;
export const DROP_WINDOW_DAYS = 14;
const WEAPON_IDS = ['poc', 'exploitdb', 'nuclei', 'metasploit'];

/**
 * Vendor → home-country (ISO-2), for placing weaponization drops. Public,
 * well-known headquarters only; anything missing stays unplaced.
 */
export const VENDOR_HQ = Object.freeze({
  'palo alto networks': 'US',
  paloaltonetworks: 'US',
  fortinet: 'US',
  ivanti: 'US',
  pulsesecure: 'US',
  citrix: 'US',
  cisco: 'US',
  microsoft: 'US',
  vmware: 'US',
  broadcom: 'US',
  f5: 'US',
  'f5 networks': 'US',
  juniper: 'US',
  'juniper networks': 'US',
  sonicwall: 'US',
  progress: 'US',
  'progress software': 'US',
  atlassian: 'AU',
  apache: 'US',
  'apache software foundation': 'US',
  oracle: 'US',
  adobe: 'US',
  google: 'US',
  apple: 'US',
  mozilla: 'US',
  'check point': 'IL',
  checkpoint: 'IL',
  sophos: 'GB',
  sap: 'DE',
  siemens: 'DE',
  'schneider electric': 'FR',
  'rockwell automation': 'US',
  zyxel: 'TW',
  qnap: 'TW',
  synology: 'TW',
  'd-link': 'TW',
  dlink: 'TW',
  'tp-link': 'CN',
  tplink: 'CN',
  hikvision: 'CN',
  dahua: 'CN',
  huawei: 'CN',
  netgear: 'US',
  openbsd: 'CA',
  openssh: 'CA',
  jetbrains: 'CZ',
  gitlab: 'US',
  github: 'US',
  'php group': 'US',
  php: 'US',
  wordpress: 'US',
  automattic: 'US',
  connectwise: 'US',
  solarwinds: 'US',
  veeam: 'CH',
  moveit: 'US',
  zimbra: 'US',
  'array networks': 'US',
  sap_se: 'DE',
  hp: 'US',
  'hewlett packard enterprise': 'US',
  aruba: 'US',
  ubiquiti: 'US',
  mikrotik: 'LV',
  cyberpanel: 'US',
  crushftp: 'US',
  gladinet: 'US',
  cleo: 'US',
  sangfor: 'CN',
  mitel: 'CA',
  samsung: 'KR',
  lg: 'KR',
  xiaomi: 'CN',
  roundcube: 'DE',
});

/** Vendor name → ISO-2 home country, or ''. */
export function vendorCountry(vendor) {
  const v = str(vendor)
    .toLowerCase()
    .replace(/[.,]/g, '')
    .replace(/\s+(inc|corp|corporation|ltd|llc|co)$/g, '');
  return VENDOR_HQ[v] || VENDOR_HQ[v.split(' ')[0]] || '';
}

/** Spread items that share a spot onto a small ring so icons don't stack. */
// The country centroid itself is kept for the strike origin, so C2 nodes and
// drops placed by country always sit on a ring around it (C2 starting south,
// drops starting north), never on top of it.
function ring(lat, lon, i, n, radiusDeg = 1.6, start = -Math.PI / 2) {
  const a = (2 * Math.PI * i) / Math.max(1, n) + start;
  return {
    lat: Math.max(-85, Math.min(85, lat + radiusDeg * Math.sin(a))),
    lon:
      lon +
      (radiusDeg * Math.cos(a)) /
        Math.max(0.3, Math.cos((lat * Math.PI) / 180)),
  };
}

function placeOf(ip, country, geo) {
  const g = geo?.get?.(ip);
  if (g && Number.isFinite(g.lat) && Number.isFinite(g.lon))
    return {
      lat: g.lat,
      lon: g.lon,
      country: g.country || country,
      city: g.city || '',
      precision: 'city',
      accuracyKm: g.accuracy ?? null,
    };
  const c = countryCentroid(country);
  return c
    ? {
        lat: c.lat,
        lon: c.lon,
        country,
        city: '',
        precision: 'country',
        accuracyKm: null,
      }
    : null;
}

/** C2 servers grouped by family + place (city cell when geolocated, else country). */
export function c2Nodes(
  { feodo = [], c2intel = [], threatfox = [], sslbl = [] } = {},
  { geo = null, honeypot = [] } = {},
) {
  const sslblSet = new Set(sslbl.map(str));
  const sensorIps = new Set(honeypot.map((r) => r?.ip).filter(Boolean));
  const servers = new Map();
  const add = (source, r) => {
    const ip = str(r?.ip);
    const family = canonicalFamily(r?.malware);
    if (!ip || !family) return;
    const s = servers.get(ip) || {
      ip,
      family,
      sources: new Set(),
      ports: new Set(),
      country: '',
      lastSeen: '',
    };
    s.sources.add(source);
    if (r.port) s.ports.add(Number(r.port));
    if (!s.country && r.country)
      s.country = str(r.country).toUpperCase().slice(0, 2);
    const seen = str(r.lastOnline || r.firstSeen).slice(0, 10);
    if (seen > s.lastSeen) s.lastSeen = seen;
    servers.set(ip, s);
  };
  for (const r of feodo) add('Feodo Tracker', r);
  for (const r of c2intel) add('C2IntelFeeds', r);
  for (const r of threatfox)
    if (!r?.threatType || /botnet_cc|c2/i.test(r.threatType))
      add('ThreatFox', r);

  const cells = new Map();
  let unplaced = 0;
  for (const s of servers.values()) {
    if (sslblSet.has(s.ip)) s.sources.add('SSLBL');
    const p = placeOf(s.ip, s.country, geo);
    if (!p) {
      unplaced += 1;
      continue;
    }
    const where =
      p.precision === 'city'
        ? `${p.lat.toFixed(0)},${p.lon.toFixed(0)}`
        : p.country;
    const key = `${s.family}|${where}`;
    const c = cells.get(key) || {
      family: s.family,
      framework: DUAL_USE.has(s.family),
      lat: 0,
      lon: 0,
      n: 0,
      place: p.city ? `${p.city}, ${p.country}` : p.country,
      country: p.country,
      precision: p.precision,
      accuracyKm: p.accuracyKm,
      servers: 0,
      ports: new Map(),
      sources: new Set(),
      corroborated: 0,
      sensorOverlap: 0,
      lastSeen: '',
    };
    c.lat += p.lat;
    c.lon += p.lon;
    c.n += 1;
    c.servers += 1;
    for (const port of s.ports) c.ports.set(port, (c.ports.get(port) || 0) + 1);
    for (const src of s.sources) c.sources.add(src);
    if (s.sources.size > 1) c.corroborated += 1;
    if (sensorIps.has(s.ip)) c.sensorOverlap += 1;
    if (s.lastSeen > c.lastSeen) c.lastSeen = s.lastSeen;
    cells.set(key, c);
  }
  const nodes = [...cells.values()].map((c) => ({
    id: `c2:${c.family}:${c.place}`
      .toLowerCase()
      .replace(/[^a-z0-9:,.-]+/g, '-'),
    family: c.family,
    kind: c.framework ? 'framework' : 'malware',
    lat: c.lat / c.n,
    lon: c.lon / c.n,
    place: c.place,
    country: c.country,
    precision: c.precision,
    accuracyKm: c.accuracyKm,
    servers: c.servers,
    ports: [...c.ports.entries()]
      .sort((a, b) => b[1] - a[1])
      .slice(0, 4)
      .map(([p]) => p),
    sources: [...c.sources].sort(),
    confidence: c.corroborated > 0 && c.sources.size > 1 ? 'moderate' : 'low',
    sensorOverlap: c.sensorOverlap,
    lastSeen: c.lastSeen || null,
  }));
  // nodes sharing a country centroid get spread out so they stay clickable
  const byCentroid = new Map();
  for (const n of nodes)
    if (n.precision === 'country') {
      const k = n.country;
      byCentroid.set(k, [...(byCentroid.get(k) || []), n]);
    }
  for (const group of byCentroid.values()) {
    group.sort(
      (a, b) => b.servers - a.servers || a.family.localeCompare(b.family),
    );
    group.forEach((n, i) =>
      Object.assign(n, ring(n.lat, n.lon, i, group.length)),
    );
  }
  nodes.sort(
    (a, b) =>
      b.sensorOverlap - a.sensorOverlap ||
      b.servers - a.servers ||
      a.id.localeCompare(b.id),
  );
  return { nodes, servers: servers.size, unplaced };
}

/** Armed level of a CVE entry: how many of the four public weapon sources have it. */
export function armedLevel(entry) {
  let n = 0;
  if (entry?.poc?.checked && entry.poc.count > 0) n += 1;
  for (const k of ['exploitdb', 'nuclei', 'metasploit'])
    if (entry?.[k]?.status === 'present') n += 1;
  return n;
}

/** How many of the four weapon sources actually answered (the rest are unknown, not "no"). */
export function armedChecked(entry) {
  let n = entry?.poc?.checked ? 1 : 0;
  for (const k of ['exploitdb', 'nuclei', 'metasploit'])
    if (['present', 'absent'].includes(entry?.[k]?.status)) n += 1;
  return n;
}

/** Honeypot attackers grouped by origin country, with the CVEs they fired. */
export function strikes(rows = [], entries = [], { limit = 40 } = {}) {
  const byCve = new Map(entries.map((e) => [e.cve, e]));
  const byCountry = new Map();
  for (const r of rows) {
    if (!r?.country || !r.cves?.length) continue;
    const c = byCountry.get(r.country) || {
      country: r.country,
      ips: new Set(),
      hits: 0,
      cves: new Map(),
    };
    c.ips.add(r.ip);
    c.hits += Number(r.hits) || 0;
    for (const cve of r.cves)
      c.cves.set(cve, (c.cves.get(cve) || new Set()).add(r.ip));
    byCountry.set(r.country, c);
  }
  const out = [];
  for (const c of byCountry.values()) {
    const at = countryCentroid(c.country);
    if (!at) continue;
    const cves = [...c.cves.entries()]
      .map(([cve, ips]) => {
        const e = byCve.get(cve);
        return {
          cve,
          shooters: ips.size,
          armed: armedLevel(e),
          armedChecked: armedChecked(e),
          kev: Boolean(e?.kev?.listed),
          name: e
            ? [e.vendor, e.product].filter(Boolean).join(' ') || e.name || ''
            : '',
        };
      })
      .sort(
        (a, b) =>
          b.shooters - a.shooters ||
          b.armed - a.armed ||
          a.cve.localeCompare(b.cve),
      );
    out.push({
      id: `strike:${c.country}`.toLowerCase(),
      country: c.country,
      name: at.name || c.country,
      lat: at.lat,
      lon: at.lon,
      precision: 'country',
      shooters: c.ips.size,
      hits: c.hits,
      cves: cves.slice(0, 6),
      cveCount: cves.length,
      armed: Math.max(0, ...cves.slice(0, 3).map((x) => x.armed)),
      kev: cves.some((x) => x.kev),
    });
  }
  out.sort(
    (a, b) =>
      b.shooters - a.shooters ||
      b.hits - a.hits ||
      a.country.localeCompare(b.country),
  );
  return out.slice(0, limit);
}

/** New public weapons in the last 14 days, at the vendor's home country. */
export function drops(entries = [], { now = Date.now() } = {}) {
  const since = new Date(now - DROP_WINDOW_DAYS * DAY)
    .toISOString()
    .slice(0, 10);
  const out = [];
  let unplaced = 0;
  for (const e of entries)
    for (const ev of e.timeline || []) {
      if (
        !WEAPON_IDS.includes(ev.id) ||
        ev.state !== 'found' ||
        !ev.date ||
        ev.date < since
      )
        continue;
      const cc = vendorCountry(e.vendor);
      const at = cc && countryCentroid(cc);
      if (!at) {
        unplaced += 1;
        continue;
      }
      out.push({
        id: `drop:${e.cve}:${ev.id}`.toLowerCase(),
        cve: e.cve,
        weapon: ev.id,
        label: ev.label,
        date: ev.date,
        vendor: e.vendor || '',
        product: e.product || '',
        country: cc,
        lat: at.lat,
        lon: at.lon,
        precision: 'country',
        link: ev.link || null,
      });
    }
  out.sort((a, b) => b.date.localeCompare(a.date) || a.id.localeCompare(b.id));
  // drops landing on one vendor country spread out too
  const byCc = new Map();
  for (const d of out) byCc.set(d.country, [...(byCc.get(d.country) || []), d]);
  for (const g of byCc.values())
    g.forEach((d, i) =>
      Object.assign(d, ring(d.lat, d.lon, i, g.length, 2.2, Math.PI / 2)),
    );
  return { drops: out, unplaced };
}

/** The whole globe payload. */
export function buildVenomGlobe({
  c2 = null,
  geo = null,
  rows = [],
  entries = [],
  now = Date.now(),
} = {}) {
  const c = c2
    ? c2Nodes(c2, { geo, honeypot: rows })
    : { nodes: [], servers: 0, unplaced: 0 };
  const d = drops(entries, { now });
  const s = strikes(rows, entries);
  return {
    c2Nodes: c.nodes,
    strikes: s,
    drops: d.drops,
    counts: {
      c2Servers: c.servers,
      c2Nodes: c.nodes.length,
      frameworks: c.nodes
        .filter((n) => n.kind === 'framework')
        .reduce((x, n) => x + n.servers, 0),
      strikeOrigins: s.length,
      drops: d.drops.length,
    },
    unplaced: { c2: c.unplaced, drops: d.unplaced },
    basis:
      'Placement is approximate: a city from public IP geolocation where available, otherwise the country centroid. Strikes are drawn at the attacker’s origin only: the honeypot feed does not say which sensor was hit. Drops sit at the vendor’s home country. Nothing here contacts any server.',
  };
}
