/**
 * Ananzi FANGS — PROVENANCE (evidence trail + canonical record, pure).
 *
 * The principle: every claim should answer "where did this come from, how sure
 * are we, and what corroborates it?". The knowledge graph already stamps each
 * edge with { state, source, confidence, reason }; this assembles those into an
 * evidence trail for a single entity — how many independent sources touch it,
 * whether the basis is observed or merely assessed, the strongest confidence,
 * and the reasons behind any assessed links.
 *
 * `provenanceRecord` is the canonical ledger shape the project is building toward
 * (STIX/provenance fields). Fields default to null until the fetch/parse layer
 * populates them, so the structure is honest about what is and isn't yet tracked
 * — it never fabricates a retrieved_at or a raw hash FANGS didn't record.
 */

/**
 * Canonical provenance record for one observation. Honest defaults (null) where a
 * field is not yet captured; TLP defaults to CLEAR (public feeds).
 */
export function provenanceRecord(fields = {}) {
  return {
    sourceId: null,
    sourceRecordId: null,
    retrievedAt: null,
    observedAt: null,
    validFrom: null,
    validUntil: null,
    license: null,
    attribution: null,
    tlp: 'TLP:CLEAR',
    rawHash: null,
    parserVersion: null,
    normalizationVersion: null,
    confidence: null,
    geoPrecision: null,
    ...fields,
  };
}

/**
 * Assemble an entity's evidence trail from the knowledge-graph edges touching it.
 * @param {{edges:Array<{from,to,state,source,confidence,reason}>}} graph
 * @param {string} nodeId
 * @returns {{corroboration,sources,observed,assessed,forecast,confidence,reasons,basis}}
 *   corroboration = count of distinct sources; basis = observed if any observed
 *   edge touches it, else assessed, else none (a lead or nothing, never asserted).
 */
export function evidenceTrail(graph, nodeId) {
  const sources = new Map();
  let observed = 0;
  let assessed = 0;
  let forecast = 0;
  let confidence = null;
  const reasons = new Set();
  for (const e of (graph && graph.edges) || []) {
    if (e.from !== nodeId && e.to !== nodeId) continue;
    if (e.source) sources.set(e.source, (sources.get(e.source) || 0) + 1);
    if (e.state === 'observed') observed += 1;
    else if (e.state === 'assessed') assessed += 1;
    else if (e.state === 'forecast') forecast += 1;
    if (e.confidence != null && Number.isFinite(Number(e.confidence))) {
      confidence = Math.max(confidence ?? 0, Number(e.confidence));
    }
    if (e.reason) reasons.add(e.reason);
  }
  return {
    corroboration: sources.size,
    sources: [...sources.keys()],
    observed,
    assessed,
    forecast,
    confidence,
    reasons: [...reasons],
    basis: observed > 0 ? 'observed' : assessed > 0 ? 'assessed' : 'none',
  };
}

/** One-line evidence summary, e.g. "observed · 3 sources: honeypot, dshield, ThreatFox · conf 78%". */
export function evidenceLabel(trail) {
  if (!trail || !trail.corroboration) return 'no corroborating sources';
  const bits = [trail.basis, `${trail.corroboration} source${trail.corroboration === 1 ? '' : 's'}: ${trail.sources.slice(0, 4).join(', ')}`];
  if (trail.confidence != null) bits.push(`conf ${trail.confidence}%`);
  return bits.join(' · ');
}
