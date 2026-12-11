// Anansi: threat-intel feed normalizers (pure, no I/O).
//
// Every feed becomes the same shape so one map layer implementation can draw
// them all:
//
//   { points: [{ id, lat, lon, title, detail, count, severity (0..1),
//                country, place, time, items: [{ text, time }] }],
//     total }
//
// Most threat feeds give an IP's COUNTRY, not a location, so those records are
// grouped per country and placed at the country's center (approximate by
// design). Shodan results carry real coordinates and stay individual.
import { readFileSync } from 'node:fs';

const CENTROIDS = JSON.parse(
  readFileSync(new URL('./geo/centroids.json', import.meta.url), 'utf8'),
);
const STATE_BY_NAME = new Map(
  Object.entries(CENTROIDS.usStates).map(([code, [, , name]]) => [name.toLowerCase(), code]),
);
// Reverse index of country NAME → ISO2, for feeds that give a name not a code
// (e.g. phishunt gives "United States"). Common aliases cover name variants.
const COUNTRY_BY_NAME = new Map([
  ...Object.entries(CENTROIDS.countries).map(([code, [, , name]]) => [String(name).toLowerCase(), code]),
  ['united states of america', 'US'], ['usa', 'US'], ['russian federation', 'RU'],
  ['south korea', 'KR'], ['north korea', 'KP'], ['viet nam', 'VN'], ['czech republic', 'CZ'],
  ['türkiye', 'TR'], ['turkey', 'TR'], ['iran', 'IR'], ['uk', 'GB'], ['united kingdom', 'GB'],
  ['hong kong', 'HK'], ['taiwan', 'TW'], ['moldova', 'MD'], ['syria', 'SY'],
]);

/** Country NAME (or code) → ISO2, or null. For feeds that emit full names. */
export function countryCodeFromName(nameOrCode) {
  const key = str(nameOrCode);
  if (iso2(key)) return key.toUpperCase();
  return COUNTRY_BY_NAME.get(key.toLowerCase()) || null;
}

const MAX_ITEMS = 8;
const str = (v) => (v === null || v === undefined ? '' : String(v).trim());
const iso2 = (v) => {
  const code = str(v).toUpperCase();
  return /^[A-Z]{2}$/.test(code) ? code : null;
};
const toTime = (v) => {
  if (v === null || v === undefined || v === '') return null;
  const n = typeof v === 'number' ? (v < 1e12 ? v * 1000 : v) : Date.parse(String(v).replace(' ', 'T'));
  return Number.isFinite(n) ? new Date(n).toISOString() : null;
};

export function countryCentroid(code) {
  const c = CENTROIDS.countries[iso2(code)];
  return c ? { lat: c[0], lon: c[1], name: c[2] } : null;
}

export function usStateCentroid(nameOrCode) {
  const key = str(nameOrCode);
  const code = CENTROIDS.usStates[key.toUpperCase()] ? key.toUpperCase() : STATE_BY_NAME.get(key.toLowerCase());
  const c = code && CENTROIDS.usStates[code];
  return c ? { lat: c[0], lon: c[1], name: c[2], code } : null;
}

/** Relative severity 0..1 on a log scale, so one huge country doesn't flatten the rest. */
function logScale(value, max) {
  if (!(value > 0) || !(max > 0)) return 0;
  return Math.min(1, Math.log10(value + 1) / Math.log10(max + 1));
}

/**
 * Group per-country records into one point per country.
 * @param {Array<{country: string, text: string, time?: string, weight?: number}>} records
 */
export function groupByCountry(kind, records, { title }) {
  const groups = new Map();
  let skipped = 0;
  for (const r of records) {
    const code = iso2(r.country);
    const center = code && countryCentroid(code);
    if (!center) {
      skipped += 1;
      continue;
    }
    let g = groups.get(code);
    if (!g) groups.set(code, (g = { code, center, count: 0, weight: 0, items: [], latest: null }));
    g.count += 1;
    g.weight += Number.isFinite(r.weight) ? r.weight : 1;
    if (r.time && (!g.latest || r.time > g.latest)) g.latest = r.time;
    g.items.push({ text: r.text, time: r.time || null });
  }
  const maxWeight = Math.max(0, ...[...groups.values()].map((g) => g.weight));
  const points = [...groups.values()]
    .map((g) => ({
      id: `${kind}:${g.code}`,
      lat: g.center.lat,
      lon: g.center.lon,
      country: g.code,
      place: g.center.name,
      title: title(g),
      detail: `${g.center.name} · ${g.count}`,
      count: g.count,
      severity: logScale(g.weight, maxWeight),
      time: g.latest,
      approximate: true,
      items: g.items
        .sort((a, b) => String(b.time || '').localeCompare(String(a.time || '')))
        .slice(0, MAX_ITEMS),
    }))
    .sort((a, b) => b.count - a.count);
  return { points, total: records.length, skipped };
}

// ── abuse.ch Feodo Tracker: botnet command-and-control servers ───────────────
export function normalizeFeodo(payload) {
  const rows = Array.isArray(payload) ? payload : [];
  const records = rows
    .filter((r) => r && r.ip_address)
    .map((r) => ({
      country: r.country,
      time: toTime(r.last_online || r.first_seen),
      weight: str(r.status).toLowerCase() === 'online' ? 3 : 1,
      text: `${str(r.malware) || 'Botnet'} C2 ${r.ip_address}${r.port ? `:${r.port}` : ''}${r.as_name ? ` · ${str(r.as_name)}` : ''}${str(r.status) ? ` · ${str(r.status)}` : ''}`,
    }));
  return groupByCountry('feodo', records, {
    title: (g) => `${g.count} C2`,
  });
}

// ── AbuseIPDB blacklist: most-reported attacking IPs ─────────────────────────
export function normalizeAbuseIpdb(payload) {
  const rows = Array.isArray(payload?.data) ? payload.data : [];
  const records = rows
    .filter((r) => r && r.ipAddress)
    .map((r) => ({
      country: r.countryCode,
      time: toTime(r.lastReportedAt),
      weight: Number(r.abuseConfidenceScore) / 100 || 1,
      text: `${r.ipAddress} · confidence ${Number(r.abuseConfidenceScore) || 0}%`,
    }));
  return groupByCountry('abuseipdb', records, { title: (g) => `${g.count} reported` });
}

// ── US state detection (shared with incidents.js) ───────────────────────────
const US_STATES = Object.freeze({
  alabama: 'AL', alaska: 'AK', arizona: 'AZ', arkansas: 'AR', california: 'CA',
  colorado: 'CO', connecticut: 'CT', delaware: 'DE', florida: 'FL', georgia: 'GA',
  hawaii: 'HI', idaho: 'ID', illinois: 'IL', indiana: 'IN', iowa: 'IA',
  kansas: 'KS', kentucky: 'KY', louisiana: 'LA', maine: 'ME', maryland: 'MD',
  massachusetts: 'MA', michigan: 'MI', minnesota: 'MN', mississippi: 'MS', missouri: 'MO',
  montana: 'MT', nebraska: 'NE', nevada: 'NV', 'new hampshire': 'NH', 'new jersey': 'NJ',
  'new mexico': 'NM', 'new york': 'NY', 'north carolina': 'NC', 'north dakota': 'ND', ohio: 'OH',
  oklahoma: 'OK', oregon: 'OR', pennsylvania: 'PA', 'rhode island': 'RI', 'south carolina': 'SC',
  'south dakota': 'SD', tennessee: 'TN', texas: 'TX', utah: 'UT', vermont: 'VT',
  virginia: 'VA', washington: 'WA', 'west virginia': 'WV', wisconsin: 'WI', wyoming: 'WY',
  'district of columbia': 'DC',
});

const STATE_CODES = new Set(Object.values(US_STATES)); // valid USPS codes incl. DC

// Curated map of UNAMBIGUOUS major US cities → state code. A city is listed only
// when one state is overwhelmingly its referent in US news. Genuinely split names
// (Portland OR/ME, Charleston SC/WV, Columbus OH/GA, Springfield, Jackson, Aurora,
// Arlington, Richmond, Wilmington, Kansas City…) are deliberately omitted so we
// skip rather than fabricate a location. Full state names and "City, ST" both win
// over this table. Keys are lowercase, letters/spaces only (matches the detector's
// normalization). Keep names distinctive to avoid false positives from common words.
const US_CITIES = Object.freeze((() => {
  const byState = {
    AL: ['huntsville', 'tuscaloosa'],
    AK: ['anchorage', 'juneau'],
    AZ: ['phoenix', 'tucson', 'scottsdale', 'tempe'],
    AR: ['little rock'],
    CA: ['los angeles', 'san francisco', 'san diego', 'san jose', 'sacramento', 'oakland', 'fresno', 'long beach', 'anaheim', 'palo alto', 'berkeley', 'santa monica', 'silicon valley'],
    CO: ['denver', 'boulder', 'colorado springs'],
    CT: ['hartford', 'new haven', 'stamford'],
    FL: ['miami', 'orlando', 'tampa', 'jacksonville', 'tallahassee', 'fort lauderdale', 'boca raton', 'sarasota'],
    GA: ['atlanta', 'savannah'],
    HI: ['honolulu'],
    ID: ['boise'],
    IL: ['chicago', 'naperville', 'evanston'],
    IN: ['indianapolis', 'fort wayne'],
    IA: ['des moines', 'cedar rapids'],
    KS: ['wichita', 'topeka'],
    KY: ['louisville'],
    LA: ['new orleans', 'baton rouge', 'shreveport'],
    ME: ['bangor'],
    MD: ['baltimore', 'annapolis'],
    MA: ['boston', 'cambridge', 'worcester'],
    MI: ['detroit', 'ann arbor', 'grand rapids'],
    MN: ['minneapolis', 'st paul', 'saint paul'],
    MS: ['biloxi', 'gulfport'],
    MO: ['st louis', 'saint louis'],
    MT: ['billings', 'bozeman'],
    NE: ['omaha'],
    NV: ['las vegas', 'reno'],
    NJ: ['newark', 'jersey city', 'trenton', 'atlantic city'],
    NM: ['albuquerque', 'santa fe'],
    NY: ['buffalo', 'brooklyn', 'manhattan', 'syracuse', 'bronx', 'queens'],
    NC: ['charlotte', 'raleigh', 'asheville', 'greensboro', 'durham', 'winston salem', 'chapel hill'],
    ND: ['fargo', 'bismarck'],
    OH: ['cleveland', 'cincinnati', 'dayton', 'toledo', 'akron'],
    OK: ['oklahoma city', 'tulsa'],
    OR: ['eugene', 'beaverton'],
    PA: ['philadelphia', 'pittsburgh', 'harrisburg', 'allentown', 'scranton'],
    RI: ['providence'],
    SC: ['myrtle beach'],
    SD: ['sioux falls'],
    TN: ['nashville', 'memphis', 'knoxville', 'chattanooga'],
    TX: ['houston', 'dallas', 'austin', 'san antonio', 'fort worth', 'el paso', 'lubbock', 'corpus christi', 'galveston'],
    UT: ['salt lake city', 'provo'],
    VT: ['montpelier'],
    VA: ['virginia beach', 'norfolk', 'roanoke', 'blacksburg'],
    WA: ['seattle', 'tacoma', 'spokane', 'bellevue', 'redmond'],
    WV: ['morgantown'],
    WI: ['milwaukee', 'green bay'],
    WY: ['cheyenne', 'casper'],
  };
  const m = {};
  for (const [code, cities] of Object.entries(byState)) for (const c of cities) m[c] = code;
  return m;
})());

/**
 * US state code for a piece of text, or null. Three tiers, most authoritative first:
 *   1. a full state name anywhere (longest match wins, so "West Virginia" beats "Virginia");
 *   2. an explicit "Place, ST" where ST is a real USPS code (the text itself names the state);
 *   3. a curated unambiguous major city (e.g. "Asheville" → NC). Split city names are
 *      omitted from the table, so an ambiguous city yields null rather than a guess.
 * Placement remains state-level/approximate — this only widens what gets recognized.
 */
export function detectUsState(text) {
  const raw = String(text || '');
  const t = ` ${raw.toLowerCase().replace(/[^a-z ]+/g, ' ')} `;
  // Tier 0 — "Washington, D.C." / "Washington DC": the capital, not the state of
  // Washington. Checked first because tier 1 would otherwise match "washington" -> WA.
  if (/\bwashington,?\s*d\.?\s*c\.?\b/i.test(raw)) return 'DC';
  // Tier 1 — full state name.
  let best = null;
  for (const name of Object.keys(US_STATES)) {
    if (t.includes(` ${name} `) && (!best || name.length > best.length)) best = name;
  }
  if (best) return US_STATES[best];
  // Tier 2 — "Place, ST" with a valid state code (requires a capitalized place word
  // before the comma, so prose like "well, OK" is not read as Oklahoma).
  const re = /\b[A-Z][A-Za-z.'-]+,\s*([A-Z]{2})(?![A-Za-z])/g;
  let m;
  while ((m = re.exec(raw))) {
    if (STATE_CODES.has(m[1])) return m[1];
  }
  // Tier 3 — curated unambiguous city (longest match wins).
  let city = null;
  for (const name of Object.keys(US_CITIES)) {
    if (t.includes(` ${name} `) && (!city || name.length > city.length)) city = name;
  }
  return city ? US_CITIES[city] : null;
}

// ── ransomware leak-site victims: ransomware.live + ThreatCluster, merged ─────
// `extra` is the optional ThreatCluster dark-web victims payload ({victims:[…]}),
// fetched best-effort by the middleware. Two aggregators, deduped by victim+group
// so an overlapping disclosure is counted once; grouped to one dot per country.
export function normalizeRansomware(payload, _focus, extra = null) {
  const seen = new Set();
  const records = [];
  const add = (victimRaw, group, sector, country, time) => {
    const victim = str(victimRaw) || 'Unnamed victim';
    if (victim !== 'Unnamed victim') {
      const key = `${victim.toLowerCase()}|${str(group).toLowerCase()}`;
      if (seen.has(key)) return; // same claim from both feeds → count once
      seen.add(key);
    }
    records.push({
      country,
      time,
      text: `${victim}${group ? ` — ${group}` : ''}${sector ? ` · ${sector}` : ''}`,
    });
  };
  // ransomware.live /recentvictims
  const rows = Array.isArray(payload) ? payload : Array.isArray(payload?.data) ? payload.data : [];
  for (const r of rows) {
    if (!r || typeof r !== 'object') continue;
    add(r.victim || r.post_title || r.name, str(r.group || r.group_name), str(r.activity || r.sector),
      r.country || r.countrycode || r.country_code,
      toTime(r.attackdate || r.discovered || r.published || r.date || r.discovered_at));
  }
  // ThreatCluster dark-web victims (secondary; ISO-2 country, 'discovered' date)
  const tc = Array.isArray(extra?.victims) ? extra.victims : [];
  for (const v of tc) {
    if (!v || typeof v !== 'object') continue;
    add(v.victim, str(v.group), str(v.sector), v.country, toTime(v.discovered));
  }
  // US victims whose name/sector names a state (often government: "State of X",
  // "X County", "City, State") get placed at that state — ransomware.live only
  // gives org-name + country, so the rest stay at the country dot. Approximate.
  const stateGroups = new Map();
  const rest = [];
  for (const rec of records) {
    const code = iso2(rec.country) === 'US' ? detectUsState(rec.text) : null;
    if (!code) { rest.push(rec); continue; }
    if (!stateGroups.has(code)) stateGroups.set(code, []);
    stateGroups.get(code).push(rec);
  }
  const statePoints = [];
  for (const [code, recs] of stateGroups) {
    const c = usStateCentroid(code);
    if (!c) { rest.push(...recs); continue; }
    const latest = recs.reduce((m, r) => (r.time && (!m || r.time > m) ? r.time : m), null);
    statePoints.push({
      id: `ransomware:us-${code}`,
      lat: c.lat, lon: c.lon,
      country: 'US', place: c.name,
      title: `${recs.length} victim${recs.length > 1 ? 's' : ''}`,
      detail: `${c.name} · ${recs.length}`,
      count: recs.length,
      severity: 0.5,
      time: latest,
      approximate: true,
      items: recs
        .sort((a, b) => String(b.time || '').localeCompare(String(a.time || '')))
        .slice(0, MAX_ITEMS)
        .map((r) => ({ text: r.text, time: r.time || null })),
    });
  }
  const grouped = groupByCountry('ransomware', rest, { title: (g) => `${g.count} victims` });
  return { points: [...statePoints, ...grouped.points], total: records.length };
}

// ── IODA (Georgia Tech): Internet outage scores per country / US state ──────
export function normalizeIoda(payload, { level = 'country' } = {}) {
  const rows = Array.isArray(payload?.data) ? payload.data : [];
  const scored = rows
    .map((r) => {
      const entity = r?.entity || {};
      const score = Number(r?.scores?.overall);
      if (!(score > 0)) return null;
      const center = level === 'us-state' ? usStateCentroid(entity.name) : countryCentroid(entity.code);
      if (!center) return null;
      return { entity, score, center, events: Number(r.event_cnt) || 0 };
    })
    .filter(Boolean);
  const max = Math.max(0, ...scored.map((s) => s.score));
  const points = scored
    .map(({ entity, score, center, events }) => ({
      id: `ioda:${level}:${level === 'us-state' ? center.code : str(entity.code).toUpperCase()}`,
      lat: center.lat,
      lon: center.lon,
      country: level === 'us-state' ? 'US' : str(entity.code).toUpperCase(),
      place: center.name,
      title: `Outage ${Math.round(score).toLocaleString('en-US')}`,
      detail: `${center.name} · ${events} detection${events === 1 ? '' : 's'} (24h)`,
      count: events,
      severity: logScale(score, max),
      time: null,
      approximate: true,
      items: [{ text: `IODA outage score ${Math.round(score).toLocaleString('en-US')} over the last 24h`, time: null }],
    }))
    .sort((a, b) => b.severity - a.severity);
  return { points, total: rows.length, skipped: rows.length - points.length };
}

// ── Cloudflare Radar: outage annotations (needs a free API token) ───────────
export function normalizeCloudflareOutages(payload) {
  const annotations = payload?.result?.annotations || [];
  const records = [];
  for (const a of annotations) {
    const cause = str(a?.outage?.outageCause || a?.eventType).replace(/_/g, ' ');
    const text = [str(a?.description) || 'Outage', cause].filter(Boolean).join(' · ');
    const locations = Array.isArray(a?.locations) ? a.locations : [];
    for (const loc of locations) records.push({ country: loc, time: toTime(a?.startDate), text });
  }
  return groupByCountry('cloudflare', records, { title: (g) => `${g.count} outage${g.count === 1 ? '' : 's'}` });
}

// ── Shodan: exposed industrial control systems near you (exact positions) ───
export function normalizeShodan(payload) {
  const matches = Array.isArray(payload?.matches) ? payload.matches : [];
  const points = [];
  for (const m of matches) {
    const lat = Number(m?.location?.latitude);
    const lon = Number(m?.location?.longitude);
    if (!Number.isFinite(lat) || !Number.isFinite(lon)) continue;
    const product = str(m.product) || str(m._shodan?.module) || 'Service';
    const port = m.port ? `:${m.port}` : '';
    points.push({
      id: `shodan:${str(m.ip_str)}${port}`,
      lat,
      lon,
      country: iso2(m.location?.country_code),
      place: [str(m.location?.city), str(m.location?.region_code)].filter(Boolean).join(', '),
      title: `${product}${port}`,
      detail: [str(m.org), str(m.ip_str)].filter(Boolean).join(' · '),
      count: 1,
      severity: 0.7,
      time: toTime(m.timestamp),
      approximate: false,
      items: [{ text: `${str(m.ip_str)}${port} · ${product}${m.org ? ` · ${str(m.org)}` : ''}`, time: toTime(m.timestamp) }],
    });
  }
  return { points, total: Number(payload?.total) || matches.length, skipped: matches.length - points.length };
}

// ── Shodan host/count facets: how many, never which ──────────────────────────
// The count endpoint costs no query credits and returns no hosts, so these
// points carry totals only — no IPs, no screenshots, no streams.

/** Hampton Roads cities for the 757 focus (Shodan's city facet → a map position). */
export const HR_CITIES = Object.freeze({
  norfolk: [36.8508, -76.2859],
  'virginia beach': [36.8529, -75.978],
  chesapeake: [36.7682, -76.2875],
  portsmouth: [36.8354, -76.2983],
  suffolk: [36.7282, -76.5836],
  hampton: [37.0299, -76.3452],
  'newport news': [37.0871, -76.473],
  williamsburg: [37.2707, -76.7075],
  yorktown: [37.2388, -76.5097],
  poquoson: [37.1224, -76.3458],
  smithfield: [36.9824, -76.6311],
  gloucester: [37.4093, -76.5258],
  'gloucester point': [37.2532, -76.4971],
  'james city': [37.3132, -76.7739],
  toano: [37.3757, -76.8008],
  'cape charles': [37.2685, -76.017],
  'elizabeth city': [36.2946, -76.2511],
  moyock: [36.5235, -76.1752],
  currituck: [36.4498, -76.0157],
});

const SHODAN_EXPLAIN = Object.freeze({
  ics: {
    plain: 'Industrial control systems — the computers that run factories, water plants, pipelines and ports — answering openly on the internet. They were never meant to be reachable from outside.',
    tech: 'Shodan host/count, ICS-tagged services (Modbus, S7, DNP3, BACnet, EtherNet/IP…).',
  },
  cameras: {
    plain: 'Security cameras and webcams anyone on the internet can reach, often still using factory passwords. Hijacked cameras are what built botnets like Mirai.',
    tech: 'Shodan host/count on exposed camera services (webcam screenshot label). Counts only — no addresses or images are collected.',
  },
});

/**
 * @param {object} payload host/count response { total, facets: { country|city: [{value, count}] } }
 * @param {{kind: 'ics'|'cameras', facet: 'country'|'city'}} opts
 */
export function normalizeShodanFacets(payload, { kind, facet }) {
  const rows = Array.isArray(payload?.facets?.[facet]) ? payload.facets[facet] : [];
  const explain = SHODAN_EXPLAIN[kind];
  const label = kind === 'ics' ? 'industrial systems' : 'cameras';
  const groups = new Map();
  for (const r of rows) {
    const count = Number(r?.count) || 0;
    if (!count) continue;
    let key;
    let place;
    let lat;
    let lon;
    if (facet === 'country') {
      const c = countryCentroid(r.value);
      if (!c) continue;
      key = iso2(r.value);
      place = c.name;
      [lat, lon] = [c.lat, c.lon];
    } else {
      const name = str(r.value);
      const hit = HR_CITIES[name.toLowerCase()];
      key = hit ? name.toLowerCase().replace(/\s+/g, '-') : 'other';
      place = hit ? name : 'Elsewhere in the 757 area';
      [lat, lon] = hit || HR_CITIES.norfolk;
    }
    const g = groups.get(key) || { key, place, lat, lon, count: 0 };
    g.count += count;
    groups.set(key, g);
  }
  const max = Math.max(0, ...[...groups.values()].map((g) => g.count));
  const points = [...groups.values()]
    .sort((a, b) => b.count - a.count)
    .map((g) => ({
      id: `shodan-${kind}:${facet === 'country' ? g.key : `757-${g.key}`}`,
      lat: g.lat,
      lon: g.lon,
      country: facet === 'country' ? g.key : 'US',
      place: g.place,
      title: `${g.count.toLocaleString('en-US')} ${label}`,
      detail: g.place,
      count: g.count,
      severity: logScale(g.count, max),
      time: null,
      approximate: true,
      items: [
        { text: `${g.count.toLocaleString('en-US')} exposed ${label} in ${g.place}`, plain: explain.plain, tech: explain.tech },
      ],
    }));
  return { points, total: Number(payload?.total) || points.reduce((s, p) => s + p.count, 0), skipped: 0 };
}
