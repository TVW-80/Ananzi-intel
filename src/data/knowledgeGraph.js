/**
 * Ananzi FANGS — CYBER KNOWLEDGE GRAPH (canonical model, pure).
 *
 * The RECON graph (reconGraph.js) draws one incident. This is the broader object
 * the platform is built toward: every entity FANGS sees — IP, domain, certificate,
 * malware, campaign, ATT&CK technique, CVE, actor, you — becomes a NODE, and every
 * feed or inference becomes an EDGE. The point is not another picture; it is that
 * each edge carries its PROVENANCE, so the graph never silently implies attribution:
 *
 *   - OBSERVED  — directly present in a source (a honeypot saw this IP use T1110).
 *   - ASSESSED  — derived by correlation/scoring (an actor whose known techniques
 *                 overlap the live set; a campaign clustered by shared infra). A
 *                 LEAD, not proof — co-occurrence is not causation.
 *   - FORECAST  — a model projection (reserved; rendered distinctly, never as fact).
 *
 * Every edge records { rel, state, source, confidence, reason } so any conclusion
 * can answer "where did this come from and how sure are we?". Pure and
 * deterministic: same inputs → same graph, so it is unit-testable and the view
 * layer (slice 2) stays a thin renderer over this model.
 */

const str = (v) => (v == null ? '' : String(v).trim());
const parentTech = (id) => String(id).split('.')[0].toUpperCase();

// Default label for the sensor at the centre when an event names no source.
export const DEFAULT_SENSOR = 'Local honeypot';

/** Edge/node provenance states. */
export const EVIDENCE_STATE = Object.freeze({ OBSERVED: 'observed', ASSESSED: 'assessed', FORECAST: 'forecast' });

/** Canonical node kinds (ring order, inner → outer) + display colour/label. */
export const KG_KINDS = Object.freeze(['sensor', 'actor', 'campaign', 'technique', 'malware', 'cve', 'domain', 'cert', 'ip', 'asn']);
export const KG_COLOR = Object.freeze({
  sensor: '#8fd46b', actor: '#ff2b2b', campaign: '#b07cff', technique: '#f4cf5e',
  malware: '#c061dd', cve: '#ff8a1f', domain: '#19e6ff', cert: '#7fc2ff', ip: '#3fd0ff', asn: '#5aa9e6',
});
export const KG_LABEL = Object.freeze({
  sensor: 'Sensor', actor: 'Threat actor', campaign: 'Campaign', technique: 'ATT&CK technique',
  malware: 'Malware', cve: 'Vulnerability (CVE)', domain: 'Domain', cert: 'Certificate', ip: 'IP address', asn: 'Network (ASN)',
});

// Readable names for the sensor/feed that observed an event — the thing actually
// picking the attack up, in place of a generic "you".
const SENSOR_LABELS = {
  honeypot: 'Honeypot', dshield: 'DShield', isc: 'DShield/ISC', mirage: 'Mirage',
  otx: 'OTX', threatfox: 'ThreatFox', urlhaus: 'URLhaus', greynoise: 'GreyNoise', abuseipdb: 'AbuseIPDB',
  'spider sense': 'Spider Sense', spidersense: 'Spider Sense',
};
export function sensorLabel(source) {
  const raw = String(source == null ? '' : source).trim();
  if (!raw || raw.toLowerCase() === 'feed') return DEFAULT_SENSOR;
  return SENSOR_LABELS[raw.toLowerCase()] || raw.replace(/\b\w/g, (c) => c.toUpperCase());
}

/**
 * Build the knowledge graph from the data FANGS already has. Every input is
 * optional; the graph degrades to whatever is present.
 * @param {object} inputs
 * @param {Array} inputs.events correlated RECON events ({ip,asn,domain,cert,malware,cve,technique:{id},adversary})
 * @param {Map<string,{ev:string,name?:string}>} inputs.coverage matrixStats().techniques — tags technique nodes with your detection tier
 * @param {(ids:string[])=>Array} inputs.actorsFor matcher (actorsForTechniques) for ASSESSED actor overlap on the live technique set
 * @param {{key:string,count:number}[]} inputs.byTechnique live technique volumes (for actor overlap + node weight)
 * @param {number} inputs.maxNodes cap
 * @returns {{nodes:Array, edges:Array, stats:{observed:number,assessed:number,forecast:number}}}
 */
export function buildKnowledgeGraph({
  events = [], coverage = new Map(), actorsFor = null, byTechnique = [], maxNodes = 120,
} = {}) {
  const nodes = new Map();
  const edges = [];
  const edgeSet = new Set();
  const cov = coverage && typeof coverage.get === 'function' ? coverage : new Map();

  const node = (kind, label, { state = EVIDENCE_STATE.OBSERVED, meta = null } = {}) => {
    if (!label) return null;
    const id = `${kind}:${label}`;
    if (!nodes.has(id)) nodes.set(id, { id, kind, label, weight: 0, state, color: KG_COLOR[kind] || '#d4af37', ...(meta ? { meta } : {}) });
    const n = nodes.get(id);
    n.weight += 1;
    // OBSERVED beats ASSESSED beats FORECAST if a node is reached both ways.
    if (state === EVIDENCE_STATE.OBSERVED) n.state = EVIDENCE_STATE.OBSERVED;
    else if (state === EVIDENCE_STATE.ASSESSED && n.state === EVIDENCE_STATE.FORECAST) n.state = EVIDENCE_STATE.ASSESSED;
    return id;
  };
  const edge = (from, to, { rel, state, source, confidence = null, reason = '' }) => {
    if (!from || !to || from === to) return;
    const key = `${from}__${to}__${rel}`;
    if (edgeSet.has(key)) return;
    edgeSet.add(key);
    edges.push({ from, to, rel, state, source, confidence, reason });
  };

  for (const e of events || []) {
    if (!e) continue;
    const ip = node('ip', str(e.ip));
    const asn = node('asn', str(e.asn));
    const domain = node('domain', str(e.domain));
    const cert = node('cert', str(e.cert));
    const malware = node('malware', str(e.malware));
    const cve = node('cve', str(e.cve));
    const techId = e.technique && e.technique.id ? parentTech(e.technique.id) : '';
    const rec = techId ? cov.get(techId) : null;
    const technique = techId
      ? node('technique', techId, { meta: { tier: rec?.ev || '-', name: rec?.name || e.technique.name || '' } })
      : null;
    const source = str(e.source) || 'feed';

    // OBSERVED edges — directly present in a source.
    if (ip && asn) edge(ip, asn, { rel: 'hosted-on', state: EVIDENCE_STATE.OBSERVED, source });
    if (ip && technique) edge(ip, technique, { rel: 'used-technique', state: EVIDENCE_STATE.OBSERVED, source, confidence: e.confidence ?? null, reason: 'seen in honeypot/feed telemetry' });
    if (ip && domain) edge(domain, ip, { rel: 'resolves-to', state: EVIDENCE_STATE.OBSERVED, source });
    if (domain && cert) edge(domain, cert, { rel: 'presented-cert', state: EVIDENCE_STATE.OBSERVED, source });
    if (malware) edge(malware, ip || technique, { rel: 'delivered-by', state: EVIDENCE_STATE.OBSERVED, source });
    if (cve && technique) edge(cve, technique, { rel: 'exploited-via', state: EVIDENCE_STATE.OBSERVED, source });
    // The sensor that actually picked this up sits at the centre (replacing a
    // generic "you") — the attack is observed-by that sensor.
    if (technique || ip) {
      const sensor = node('sensor', sensorLabel(e.source));
      edge(technique || ip, sensor, { rel: 'observed-by', state: EVIDENCE_STATE.OBSERVED, source });
    }

    // ASSESSED edge — actor whose known techniques include this one. A LEAD.
    if (technique && str(e.adversary) && e.adversary !== 'Unknown') {
      const actor = node('actor', str(e.adversary), { state: EVIDENCE_STATE.ASSESSED });
      edge(actor, technique, { rel: 'associated-with', state: EVIDENCE_STATE.ASSESSED, source: 'correlation', reason: 'actor shares this technique — a lead, not attribution' });
    }
  }

  // ASSESSED — actor overlap against the LIVE technique set (not a single incident).
  if (typeof actorsFor === 'function' && Array.isArray(byTechnique) && byTechnique.length) {
    const liveIds = byTechnique.map((t) => parentTech(t.key)).filter(Boolean);
    const leads = actorsFor(liveIds) || [];
    for (const a of leads) {
      const actor = node('actor', a.name, { state: EVIDENCE_STATE.ASSESSED, meta: { country: a.country, overlap: a.overlap, of: a.of } });
      for (const t of a.matched || []) {
        const tid = parentTech(t);
        const rec = cov.get(tid);
        const technique = node('technique', tid, { meta: { tier: rec?.ev || '-', name: rec?.name || '' } });
        edge(actor, technique, {
          rel: 'associated-with', state: EVIDENCE_STATE.ASSESSED, source: 'ATT&CK groups',
          confidence: a.overlap && a.of ? Math.round((a.overlap / a.of) * 100) : null,
          reason: `shares ${a.overlap}/${a.of} live techniques — a lead, not attribution`,
        });
      }
    }
  }

  // Cap: keep the sensors + highest-weight nodes, then prune dangling edges.
  let list = [...nodes.values()].sort((a, b) => b.weight - a.weight);
  if (list.length > maxNodes) {
    const keep = new Set(list.slice(0, maxNodes).map((n) => n.id));
    for (const n of nodes.values()) if (n.kind === 'sensor') keep.add(n.id); // never drop a sensor
    list = list.filter((n) => keep.has(n.id));
  }
  const kept = new Set(list.map((n) => n.id));
  const keptEdges = edges.filter((e) => kept.has(e.from) && kept.has(e.to));
  const stats = { observed: 0, assessed: 0, forecast: 0 };
  for (const e of keptEdges) stats[e.state] = (stats[e.state] || 0) + 1;
  return { nodes: list, edges: keptEdges, stats };
}

/**
 * Deterministic radial layout: each node kind sits on its own ring (the sensors
 * at the centre), spaced evenly, so the graph renders the same every time and is
 * unit-testable. Mirrors reconGraph.layoutGraph but over the KG kind set.
 * @returns {{nodes:Array<{...,x,y}>, edges:Array<{...,a,b}>}}
 */
export function layoutKnowledgeGraph(graph, { width = 360, height = 240 } = {}) {
  const cx = width / 2;
  const cy = height / 2;
  const rings = KG_KINDS.map((k, i) => (i === 0 ? 0 : (Math.min(width, height) / 2 - 16) * (i / (KG_KINDS.length - 1))));
  const byKind = new Map();
  for (const n of graph.nodes || []) {
    if (!byKind.has(n.kind)) byKind.set(n.kind, []);
    byKind.get(n.kind).push(n);
  }
  const placed = (graph.nodes || []).map((n) => {
    const peers = byKind.get(n.kind);
    const ki = KG_KINDS.indexOf(n.kind);
    let ringR = ki >= 0 ? rings[ki] : rings[rings.length - 1];
    // A single centre node sits dead-centre; multiple sensors spread on a small
    // inner ring so they don't stack on one point.
    if (ringR === 0) {
      if (peers.length <= 1) return { ...n, x: cx, y: cy };
      ringR = 22;
    }
    const k = peers.indexOf(n);
    // Offset each kind's ring start so sparse graphs spread into a web.
    const spread = (ki * 2 * Math.PI) / KG_KINDS.length;
    const angle = (2 * Math.PI * k) / peers.length - Math.PI / 2 + spread;
    return { ...n, x: Math.round(cx + ringR * Math.cos(angle)), y: Math.round(cy + ringR * Math.sin(angle)) };
  });
  const pos = new Map(placed.map((n) => [n.id, n]));
  return {
    nodes: placed,
    edges: (graph.edges || []).map((e) => ({ ...e, a: pos.get(e.from), b: pos.get(e.to) })).filter((e) => e.a && e.b),
  };
}

/** Node ids directly linked to `id`, with the connecting edge. */
export function neighbors(graph, id) {
  const out = [];
  for (const e of graph.edges || []) {
    if (e.from === id) out.push({ id: e.to, edge: e });
    else if (e.to === id) out.push({ id: e.from, edge: e });
  }
  return out;
}

/**
 * The signature query: starting from an entity (e.g. a malware family), find the
 * techniques it reaches that YOUR detection would MISS, and the infrastructure
 * tied to those techniques. "Show me infrastructure related to X that uses
 * techniques my coverage would miss."
 * @returns {{technique:node, blind:boolean, infra:node[]}[]} missed techniques first
 */
export function blindSpotPaths(graph, startLabel, { missedTiers = new Set(['M', 'E', '-']), maxHops = 2 } = {}) {
  const isInfra = (n) => n && (n.kind === 'ip' || n.kind === 'domain' || n.kind === 'asn');
  const byId = new Map((graph.nodes || []).map((n) => [n.id, n]));
  const start = (graph.nodes || []).find((n) => n.label === startLabel || n.id === startLabel);
  if (!start) return [];

  // BFS out from the start, collecting the infrastructure it is related to.
  const infra = new Map();
  const seen = new Set([start.id]);
  let frontier = [start.id];
  for (let hop = 0; hop < maxHops; hop += 1) {
    const next = [];
    for (const id of frontier) {
      for (const { id: nid } of neighbors(graph, id)) {
        if (seen.has(nid)) continue;
        seen.add(nid);
        next.push(nid);
        const n = byId.get(nid);
        if (isInfra(n)) infra.set(nid, n);
      }
    }
    frontier = next;
  }

  // Techniques those infra use, each with the infra that reaches them.
  const techMap = new Map();
  for (const [iid, inode] of infra) {
    for (const { id: nid } of neighbors(graph, iid)) {
      const n = byId.get(nid);
      if (n && n.kind === 'technique') {
        if (!techMap.has(nid)) techMap.set(nid, { technique: n, infra: new Map() });
        techMap.get(nid).infra.set(iid, inode);
      }
    }
  }
  const rows = [...techMap.values()].map((r) => ({
    technique: r.technique,
    blind: missedTiers.has(r.technique.meta?.tier || '-'),
    infra: [...r.infra.values()],
  }));
  // Blind spots first, then by how much infra hangs off them.
  rows.sort((a, b) => (b.blind - a.blind) || (b.infra.length - a.infra.length));
  return rows;
}
