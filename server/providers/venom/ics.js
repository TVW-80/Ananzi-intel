/**
 * OT/ICS lens (critical infrastructure).
 *
 *   • CISA ICS advisories, machine-readable (CSAF 2.0 from cisagov/CSAF on
 *     GitHub): which CVEs are in industrial products, which of the 16 critical
 *     infrastructure sectors deploy them, and where.
 *   • Honeypot hits on industrial protocols (Modbus, S7, DNP3, BACnet, …) from
 *     the Mirage rows ARSENAL already has.
 *
 * Passive only: this reads published advisories and our own honeypot data.
 * It never scans or fingerprints anyone's industrial systems.
 */

const str = (v) => (v == null ? '' : String(v).trim());

export const CSAF_BASE =
  'https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/OT/white';

/** changes.csv → [{ path, updated }] newest first ("2026/icsa-26-335-01.json"). */
export function parseCsafChanges(text) {
  const out = [];
  for (const line of str(text).split(/\r?\n/)) {
    const m =
      /^"?(\d{4}\/ics[a-z]*-\d{2}-\d{3}-\d{2}[a-z]?\.json)"?,"?([^",]+)"?$/i.exec(
        line.trim(),
      );
    if (m) out.push({ path: m[1], updated: m[2] });
  }
  return out;
}

const noteText = (notes, title) =>
  str((notes || []).find((n) => str(n?.title).toLowerCase() === title)?.text);

function vendorsOf(tree) {
  const vendors = new Set();
  const products = new Set();
  const walk = (b, depth) => {
    for (const x of Array.isArray(b?.branches) ? b.branches : []) {
      if (x.category === 'vendor') vendors.add(str(x.name));
      if (x.category === 'product_name') products.add(str(x.name));
      if (depth < 4) walk(x, depth + 1);
    }
  };
  walk(tree, 0);
  return {
    vendors: [...vendors].filter(Boolean),
    products: [...products].filter(Boolean).slice(0, 8),
  };
}

/** One CSAF advisory → a compact summary. */
export function parseCsafAdvisory(json) {
  const doc = json?.document || {};
  const id = str(doc?.tracking?.id).toUpperCase();
  if (!/^ICS[A-Z]*-\d{2}-\d{3}-\d{2}[A-Z]?$/.test(id)) return null;
  const vulns = Array.isArray(json?.vulnerabilities)
    ? json.vulnerabilities
    : [];
  const cves = [
    ...new Set(
      vulns
        .map((v) => str(v?.cve).toUpperCase())
        .filter((c) => /^CVE-\d{4}-\d{4,7}$/.test(c)),
    ),
  ];
  const scores = vulns.flatMap((v) =>
    (v?.scores || []).map((s) =>
      Number(s?.cvss_v3?.baseScore ?? s?.cvss_v4?.baseScore),
    ),
  );
  const { vendors, products } = vendorsOf(json?.product_tree);
  const sectors = noteText(doc.notes, 'critical infrastructure sectors')
    .split(/,|;/)
    .map((s) => s.trim())
    .filter(Boolean);
  return {
    id,
    title: str(doc.title),
    released: str(doc?.tracking?.initial_release_date).slice(0, 10),
    medical: id.startsWith('ICSMA'),
    vendors,
    products,
    sectors,
    deployed: noteText(doc.notes, 'countries/areas deployed'),
    headquarters: noteText(doc.notes, 'company headquarters location'),
    cves,
    maxCvss: scores.filter(Number.isFinite).length
      ? Math.max(...scores.filter(Number.isFinite))
      : null,
    url: `https://www.cisa.gov/news-events/ics-advisories/${id.toLowerCase()}`,
  };
}

/** advisories → Map(CVE → [advisory summaries]) */
export function icsCveIndex(advisories) {
  const m = new Map();
  for (const a of advisories || []) {
    if (!a) continue;
    for (const cve of a.cves) {
      const list = m.get(cve) || [];
      list.push({
        id: a.id,
        title: a.title,
        released: a.released,
        sectors: a.sectors,
        vendors: a.vendors,
        url: a.url,
      });
      m.set(cve, list);
    }
  }
  return m;
}

/** Sector tallies across the advisories (what kinds of infrastructure are being warned about). */
export function sectorTally(advisories, { since = '' } = {}) {
  const t = new Map();
  for (const a of advisories || [])
    if (a && (!since || a.released >= since))
      for (const s of a.sectors) t.set(s, (t.get(s) || 0) + 1);
  return [...t].sort((a, b) => b[1] - a[1]);
}

/** Industrial / building-automation protocols, by name and default port. */
export const ICS_PROTOCOLS = Object.freeze([
  {
    id: 'modbus',
    name: 'Modbus/TCP',
    ports: [502],
    use: 'PLCs and RTUs: read/write coils and registers',
  },
  { id: 's7', name: 'Siemens S7comm', ports: [102], use: 'Siemens S7 PLCs' },
  {
    id: 'dnp3',
    name: 'DNP3',
    ports: [20000],
    use: 'Electric and water utilities (SCADA)',
  },
  {
    id: 'iec104',
    name: 'IEC 60870-5-104',
    ports: [2404],
    use: 'Power grid telecontrol',
  },
  {
    id: 'bacnet',
    name: 'BACnet',
    ports: [47808],
    use: 'Building automation: HVAC, lighting, access',
  },
  {
    id: 'enip',
    name: 'EtherNet/IP (CIP)',
    ports: [44818],
    use: 'Rockwell/Allen-Bradley controllers',
  },
  {
    id: 'fox',
    name: 'Niagara Fox',
    ports: [1911, 4911],
    use: 'Tridium Niagara building management',
  },
  {
    id: 'opcua',
    name: 'OPC UA',
    ports: [4840],
    use: 'Industrial data exchange',
  },
  {
    id: 'mqtt',
    name: 'MQTT',
    ports: [1883, 8883],
    use: 'IIoT telemetry brokers',
  },
  {
    id: 'atg',
    name: 'Tank gauge (ATG)',
    ports: [10001],
    use: 'Fuel tank monitors at gas stations',
  },
]);

function protocolsIn(services) {
  const tokens = str(services)
    .toLowerCase()
    .split(/[;,|\s/]+/)
    .filter(Boolean);
  const hit = [];
  for (const p of ICS_PROTOCOLS) {
    const names = [p.id, p.name.toLowerCase().split(/[\s/(]/)[0]];
    if (
      tokens.some(
        (t) =>
          names.includes(t) ||
          p.ports.some((port) => t === String(port) || t.endsWith(`:${port}`)),
      )
    )
      hit.push(p.id);
  }
  return hit;
}

/** Honeypot attackers touching industrial protocols, per protocol. */
export function icsHoneypot(rows) {
  const by = new Map();
  for (const r of Array.isArray(rows) ? rows : [])
    for (const id of protocolsIn(r?.services)) {
      const x = by.get(id) || { ips: new Set(), hits: 0, countries: new Map() };
      if (!x.ips.has(r.ip)) {
        x.ips.add(r.ip);
        x.hits += Number(r.hits) || 0;
        x.countries.set(
          r.country || '??',
          (x.countries.get(r.country || '??') || 0) + 1,
        );
      }
      by.set(id, x);
    }
  return ICS_PROTOCOLS.filter((p) => by.has(p.id)).map((p) => {
    const x = by.get(p.id);
    return {
      ...p,
      shooters: x.ips.size,
      hits: x.hits,
      countries: [...x.countries].sort((a, b) => b[1] - a[1]).slice(0, 6),
    };
  });
}
