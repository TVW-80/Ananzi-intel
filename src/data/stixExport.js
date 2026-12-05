/**
 * Ananzi FANGS — STIX 2.1 export (pure).
 *
 * Turns the knowledge graph into a STIX 2.1 bundle so an analyst can hand FANGS's
 * picture to any threat-intel platform — STIX is the standard language for cyber-
 * threat entities and relationships, and TAXII is how such bundles are exchanged.
 * (A TAXII server is out of scope; this produces the bundle TAXII would carry.)
 *
 * Honest by construction: the graph's provenance survives the translation. Every
 * ASSESSED edge becomes a relationship whose description says it is a lead, not
 * confirmed attribution, and its confidence rides along. Everything is marked
 * TLP:CLEAR because FANGS draws only on public feeds. Ids are deterministic
 * (derived from the entity), so re-exporting the same graph yields the same
 * bundle — diffable and testable.
 */

const NS = 'ananzi-fangs';

/** Deterministic STIX-shaped id: `type--xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx` from a seed. */
function stixId(type, seed) {
  let h = 2166136261;
  const str = `${NS}:${type}:${seed}`;
  for (let i = 0; i < str.length; i += 1) { h ^= str.charCodeAt(i); h = Math.imul(h, 16777619); }
  // expand the 32-bit hash into 32 hex chars deterministically
  let hex = '';
  let x = h >>> 0;
  for (let i = 0; i < 32; i += 1) { x = (Math.imul(x, 48271) + 1) >>> 0; hex += (x & 0xf).toString(16); }
  const u = `${hex.slice(0, 8)}-${hex.slice(8, 12)}-4${hex.slice(13, 16)}-8${hex.slice(17, 20)}-${hex.slice(20, 32)}`;
  return `${type}--${u}`;
}

const TLP_CLEAR_ID = 'marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9'; // the canonical TLP:CLEAR id

// KG node kind → STIX SDO builder. Kinds with no clean STIX mapping are skipped.
const NODE_MAP = {
  ip: (n, t) => ({ type: 'indicator', name: `IP ${n.label}`, pattern: `[ipv4-addr:value = '${n.label}']`, pattern_type: 'stix', valid_from: t, labels: ['malicious-activity'] }),
  domain: (n) => ({ type: 'indicator', name: `Domain ${n.label}`, pattern: `[domain-name:value = '${n.label}']`, pattern_type: 'stix', valid_from: undefined, labels: ['malicious-activity'] }),
  malware: (n) => ({ type: 'malware', name: n.label, is_family: true }),
  technique: (n) => ({ type: 'attack-pattern', name: n.meta?.name ? `${n.label} ${n.meta.name}` : n.label, external_references: [{ source_name: 'mitre-attack', external_id: n.label, url: `https://attack.mitre.org/techniques/${n.label}/` }] }),
  actor: (n) => ({ type: 'intrusion-set', name: n.label }),
  cve: (n) => ({ type: 'vulnerability', name: n.label, external_references: [{ source_name: 'cve', external_id: n.label }] }),
  asn: (n) => ({ type: 'infrastructure', name: n.label, infrastructure_types: ['hosting-malware'] }),
  victim: (n) => ({ type: 'identity', name: n.label, identity_class: 'organization' }),
};

// KG edge rel → STIX relationship_type (fallback 'related-to').
const REL_MAP = {
  'used-technique': 'uses',
  'associated-with': 'uses',
  'delivered-by': 'delivered-by',
  'exploited-via': 'exploits',
  'resolves-to': 'resolves-to',
  'hosted-on': 'consists-of',
  'presented-cert': 'related-to',
  targets: 'targets',
};

/**
 * Build a STIX 2.1 bundle from a knowledge graph.
 * @param {{nodes:Array,edges:Array}} graph buildKnowledgeGraph output
 * @param {{now?:string}} opts
 * @returns {{type:'bundle',id:string,objects:object[]}}
 */
export function toStixBundle(graph, { now = new Date().toISOString() } = {}) {
  const nodes = (graph && graph.nodes) || [];
  const edges = (graph && graph.edges) || [];
  const idByNode = new Map();
  const objects = [];

  // TLP:CLEAR marking — FANGS uses only public feeds.
  objects.push({
    type: 'marking-definition', spec_version: '2.1', id: TLP_CLEAR_ID,
    created: '2022-10-01T00:00:00.000Z', definition_type: 'tlp', name: 'TLP:CLEAR',
    definition: { tlp: 'clear' },
  });

  for (const n of nodes) {
    const make = NODE_MAP[n.kind];
    if (!make) continue;
    const base = make(n, now);
    const id = stixId(base.type, n.id);
    idByNode.set(n.id, id);
    const obj = {
      spec_version: '2.1', id, created: now, modified: now,
      object_marking_refs: [TLP_CLEAR_ID],
      ...base,
    };
    // drop undefined fields (e.g. valid_from on a domain indicator)
    for (const k of Object.keys(obj)) if (obj[k] === undefined) delete obj[k];
    objects.push(obj);
  }

  for (const e of edges) {
    const src = idByNode.get(e.from);
    const tgt = idByNode.get(e.to);
    if (!src || !tgt) continue; // an endpoint had no STIX mapping
    const rel = {
      type: 'relationship', spec_version: '2.1',
      id: stixId('relationship', `${e.from}|${e.rel}|${e.to}`),
      created: now, modified: now,
      relationship_type: REL_MAP[e.rel] || 'related-to',
      source_ref: src, target_ref: tgt,
      object_marking_refs: [TLP_CLEAR_ID],
    };
    if (e.confidence != null) rel.confidence = Number(e.confidence);
    // Provenance survives: assessed links are explicitly leads, not attribution.
    const prov = e.state === 'assessed' ? 'ASSESSED LEAD — correlation, not confirmed attribution.' : 'Observed in a source.';
    rel.description = `${prov}${e.source ? ` Source: ${e.source}.` : ''}${e.reason ? ` ${e.reason}.` : ''}`;
    objects.push(rel);
  }

  return { type: 'bundle', id: stixId('bundle', `${objects.length}:${now}`), objects };
}
