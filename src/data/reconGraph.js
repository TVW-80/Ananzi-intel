/**
 * Ananzi FANGS — RECON link-analysis graph model (pure).
 *
 * Turns the correlated events into a node-link graph (adversary ↔ technique ↔
 * infrastructure ↔ malware ↔ CVE ↔ sensor) so an analyst can pivot and see
 * shared infrastructure across incidents — the aggregate of the per-event
 * Diamond Model. Layout is deterministic (type rings), so it is unit-testable
 * and renders the same every time.
 *
 * The centre is the SENSOR that actually observed each event (from its feed
 * `source`), not a generic "you" / monitored location — honest about what is
 * doing the watching. The sensor-labelling helper is shared with the canonical
 * knowledge graph so the two stay in step.
 */
import { DEFAULT_SENSOR, sensorLabel } from './knowledgeGraph.js';

const str = (v) => (v == null ? '' : String(v).trim());
export { DEFAULT_SENSOR };

// Ring order (inner → outer) and colour per node type.
export const NODE_TYPES = ['sensor', 'adversary', 'technique', 'malware', 'cve', 'infra'];
export const TYPE_COLOR = {
  sensor: '#8fd46b', adversary: '#ff2b2b', technique: '#f4cf5e',
  malware: '#c061dd', cve: '#ff8a1f', infra: '#3fd0ff',
};
/** Plain-English name per node type, for the legend and tooltips. */
export const TYPE_LABEL = {
  sensor: 'Sensor', adversary: 'Threat actor', technique: 'ATT&CK technique',
  malware: 'Malware', cve: 'Vulnerability (CVE)', infra: 'Infrastructure (IP / network)',
};

/**
 * Build the graph from correlated events (or an incident's events). The centre
 * node is the sensor that observed each event (derived from its feed `source`);
 * with no source it falls back to the default sensor label.
 * @returns {{nodes:Array<{id,type,label,weight,color}>, edges:Array<{from,to}>}}
 */
export function buildGraph(events = [], { maxNodes = 60 } = {}) {
  const nodes = new Map();
  const edgeSet = new Set();
  const edges = [];
  const sensorIds = new Set();
  const add = (type, label) => {
    const id = `${type}:${label}`;
    if (!nodes.has(id)) nodes.set(id, { id, type, label, weight: 0, color: TYPE_COLOR[type] || '#d4af37' });
    nodes.get(id).weight += 1;
    return id;
  };
  const link = (a, b) => {
    if (!a || !b || a === b) return;
    const key = a < b ? `${a}__${b}` : `${b}__${a}`;
    if (edgeSet.has(key)) return;
    edgeSet.add(key);
    edges.push({ from: a, to: b });
  };

  for (const e of events || []) {
    if (!e) continue;
    const sensor = add('sensor', sensorLabel(e.source));
    sensorIds.add(sensor);
    const adv = e.adversary && e.adversary !== 'Unknown' ? add('adversary', e.adversary) : null;
    const tech = e.technique?.id ? add('technique', e.technique.id) : null;
    const mal = str(e.malware) ? add('malware', str(e.malware)) : null;
    const cve = str(e.cve) ? add('cve', str(e.cve)) : null;
    const infraLabel = str(e.ip) || str(e.asn);
    const infra = infraLabel ? add('infra', infraLabel) : null;
    // Wire the event's entities together and to the sensor that saw it.
    link(adv, tech);
    link(adv, infra);
    link(tech || infra, sensor);
    link(infra, tech);
    link(mal, infra || tech);
    link(cve, tech);
  }

  // Cap: keep every sensor + highest-weight nodes.
  let list = [...nodes.values()].sort((a, b) => b.weight - a.weight);
  if (list.length > maxNodes) {
    const keep = new Set(list.slice(0, maxNodes).map((n) => n.id));
    for (const id of sensorIds) keep.add(id);
    list = list.filter((n) => keep.has(n.id));
    const keptIds = new Set(list.map((n) => n.id));
    return { nodes: list, edges: edges.filter((e) => keptIds.has(e.from) && keptIds.has(e.to)) };
  }
  return { nodes: list, edges };
}

/**
 * Deterministic layout: each node type sits on a ring, spaced evenly.
 * @returns {{nodes:Array<{...,x,y}>, edges}}
 */
export function layoutGraph(graph, { width = 320, height = 260 } = {}) {
  const cx = width / 2;
  const cy = height / 2;
  const rings = NODE_TYPES.map((t, i) => (i === 0 ? 0 : (Math.min(width, height) / 2 - 16) * (i / (NODE_TYPES.length - 1))));
  const byType = new Map();
  for (const n of graph.nodes) {
    if (!byType.has(n.type)) byType.set(n.type, []);
    byType.get(n.type).push(n);
  }
  const placed = graph.nodes.map((n) => {
    const peers = byType.get(n.type);
    const ti = NODE_TYPES.indexOf(n.type);
    let ringR = ti >= 0 ? rings[ti] : rings[rings.length - 1];
    const k = peers.indexOf(n);
    // A lone sensor sits dead-centre; several spread onto a small inner ring.
    if (ringR === 0) {
      if (peers.length <= 1) return { ...n, x: cx, y: cy };
      ringR = 22;
    }
    // Offset each type's ring start so sparse graphs (≈1 node/type) spread into a
    // web instead of stacking into a vertical line straight above the centre.
    const spread = (ti * 2 * Math.PI) / NODE_TYPES.length;
    const angle = (2 * Math.PI * k) / peers.length - Math.PI / 2 + spread;
    return { ...n, x: Math.round(cx + ringR * Math.cos(angle)), y: Math.round(cy + ringR * Math.sin(angle)) };
  });
  const pos = new Map(placed.map((n) => [n.id, n]));
  return { nodes: placed, edges: graph.edges.map((e) => ({ ...e, a: pos.get(e.from), b: pos.get(e.to) })).filter((e) => e.a && e.b) };
}
