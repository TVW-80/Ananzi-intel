/**
 * C2 dossiers on the Diamond Model of Intrusion Analysis.
 *
 * Each dossier is one malware/C2 family (the capability) seen on public C2
 * trackers (abuse.ch Feodo Tracker, SSLBL, ThreatFox and C2IntelFeeds). The four
 * vertices:
 *   - capability: the family and what the trackers call it
 *   - infrastructure: how many servers, where they're hosted, which ports, which lists
 *   - adversary: never named. Trackers list servers, not people, so this vertex
 *     always says "unattributed" and a name is never inferred
 *   - victim: only Ananzi's own honeypot sensors. If a listed C2 server also hit
 *     the sensors, that's an overlap. It's never a real organisation
 * Correlation is a lead, not attribution. Passive only: nothing here connects to
 * any of the servers.
 */

const str = (v) => (v == null ? '' : String(v).trim());

const CANON = new Map(
  Object.entries({
    cobaltstrike: 'Cobalt Strike',
    'cobalt strike': 'Cobalt Strike',
    sliver: 'Sliver',
    metasploit: 'Metasploit',
    'metasploit framework': 'Metasploit',
    havoc: 'Havoc',
    mythic: 'Mythic',
    bruteratel: 'Brute Ratel C4',
    'brute ratel': 'Brute Ratel C4',
    'brute ratel c4': 'Brute Ratel C4',
    posh: 'PoshC2',
    poshc2: 'PoshC2',
    qakbot: 'QakBot',
    qbot: 'QakBot',
    emotet: 'Emotet',
    dridex: 'Dridex',
    trickbot: 'TrickBot',
    bumblebee: 'BumbleBee',
    pikabot: 'Pikabot',
    icedid: 'IcedID',
    asyncrat: 'AsyncRAT',
    remcos: 'Remcos',
  }),
);

/** One spelling per family, so "cobaltstrike" and "Cobalt Strike" are one dossier. */
export function canonicalFamily(name) {
  const s = str(name).replace(/\s+/g, ' ');
  if (!s) return '';
  return CANON.get(s.toLowerCase()) || s;
}

/** Red-team frameworks, so the reader knows these can be legitimate tests. */
export const DUAL_USE = new Set([
  'Cobalt Strike',
  'Sliver',
  'Metasploit',
  'Havoc',
  'Mythic',
  'Brute Ratel C4',
  'PoshC2',
]);

const tally = (m, k, n = 1) => k && m.set(k, (m.get(k) || 0) + n);
const top = (m, n) =>
  [...m.entries()]
    .sort((a, b) => b[1] - a[1] || String(a[0]).localeCompare(String(b[0])))
    .slice(0, n);

/**
 * Builds the dossiers.
 * @param {{feodo?: any[], c2intel?: any[], threatfox?: any[], sslbl?: string[], honeypot?: any[]}} src
 *   feodo: [{ip, port, country, malware, lastOnline}]; c2intel: [{ip, malware}];
 *   threatfox: [{ip, port, malware, threatType, confidence, firstSeen}];
 *   sslbl: [ip] (no family); honeypot: [{ip, country, hits}] from our sensors
 * @returns {{dossiers: object[], servers: number, overlaps: number, basis: string}}
 */
export function buildC2Dossiers(
  { feodo = [], c2intel = [], threatfox = [], sslbl = [], honeypot = [] } = {},
  { limit = 12 } = {},
) {
  const sslblSet = new Set(sslbl.map(str));
  const sensorHits = new Map();
  for (const r of honeypot)
    if (r?.ip)
      sensorHits.set(r.ip, (sensorHits.get(r.ip) || 0) + (Number(r.hits) || 1));

  // ip → { families, sources, ports, country, lastSeen }
  const servers = new Map();
  const add = (source, r) => {
    const ip = str(r?.ip);
    const family = canonicalFamily(r?.malware);
    if (!ip || !family) return;
    const s = servers.get(ip) || {
      ip,
      families: new Set(),
      sources: new Set(),
      ports: new Set(),
      country: '',
      lastSeen: '',
    };
    s.families.add(family);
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
  for (const s of servers.values())
    if (sslblSet.has(s.ip)) s.sources.add('SSLBL');

  const fams = new Map();
  for (const s of servers.values())
    for (const f of s.families) {
      const d = fams.get(f) || {
        family: f,
        servers: [],
        countries: new Map(),
        ports: new Map(),
        sources: new Map(),
      };
      d.servers.push(s);
      tally(d.countries, s.country); // unknown hosting country is counted below, never guessed
      for (const p of s.ports) tally(d.ports, p);
      for (const src of s.sources) tally(d.sources, src);
      fams.set(f, d);
    }

  const dossiers = [...fams.values()].map((d) => {
    const overlap = d.servers.filter((s) => sensorHits.has(s.ip));
    const corroborated = d.servers.filter((s) => s.sources.size > 1).length;
    const lastSeen = d.servers.reduce(
      (m, s) => (s.lastSeen > m ? s.lastSeen : m),
      '',
    );
    const sources = top(d.sources, 4).map(([name, n]) => ({
      name,
      servers: n,
    }));
    return {
      family: d.family,
      dualUse: DUAL_USE.has(d.family),
      vertices: {
        adversary: {
          attribution: 'unattributed',
          note: DUAL_USE.has(d.family)
            ? 'Public trackers list servers, not operators. This framework is also used for authorised red-team tests.'
            : 'Public trackers list servers, not operators. No actor is inferred.',
        },
        capability: {
          family: d.family,
          kind: DUAL_USE.has(d.family)
            ? 'post-exploitation framework'
            : 'malware C2',
        },
        infrastructure: {
          servers: d.servers.length,
          countries: top(d.countries, 6).map(([cc, n]) => ({ cc, servers: n })),
          ports: top(d.ports, 5).map(([port, n]) => ({ port, servers: n })),
          lastSeen: lastSeen || null,
          countryUnknown: d.servers.filter((s) => !s.country).length,
        },
        victim: {
          scope: 'Ananzi honeypot sensors only',
          sensorOverlap: overlap.length,
          sensorHits: overlap.reduce((n, s) => n + sensorHits.get(s.ip), 0),
        },
      },
      sources,
      // More independent lists naming the same server means more confidence.
      confidence: corroborated && sources.length > 1 ? 'moderate' : 'low',
      corroborated,
      basis: `${d.servers.length} server${d.servers.length === 1 ? '' : 's'} on ${sources.map((s) => s.name).join(', ')}${
        corroborated ? `; ${corroborated} on more than one list` : ''
      }${overlap.length ? `; ${overlap.length} also hit our sensors` : ''}.`,
    };
  });
  dossiers.sort(
    (a, b) =>
      b.vertices.victim.sensorOverlap - a.vertices.victim.sensorOverlap ||
      b.vertices.infrastructure.servers - a.vertices.infrastructure.servers ||
      a.family.localeCompare(b.family),
  );
  return {
    dossiers: dossiers.slice(0, limit),
    families: dossiers.length,
    servers: servers.size,
    overlaps: [...servers.values()].filter((s) => sensorHits.has(s.ip)).length,
    basis:
      'Diamond Model. Capability and infrastructure come from public C2 trackers. The victim vertex is only our own honeypot sensors. The adversary vertex is never inferred: correlation is a lead, not attribution. Passive only.',
  };
}
