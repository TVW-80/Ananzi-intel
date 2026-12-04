/**
 * MITRE D3FEND countermeasures — "this technique is live and you'd miss it; here
 * is how to defend against it."
 *
 * The Coverage Lab and Adversary Pressure Index tell an operator WHICH live
 * techniques they are exposed to. D3FEND closes the loop: for an exposed /
 * missed technique it names the recommended defensive countermeasures, grouped
 * by defensive tactic (Harden, Isolate, Detect, Evict ...). Data: MITRE D3FEND's
 * public, keyless per-technique API (d3fend.mitre.org), whose `off_to_def`
 * bindings map each ATT&CK technique to the D3FEND techniques that counter it.
 *
 * Keyless and best-effort, exactly like the RIPEstat enrichment: only the top
 * exposed techniques are queried, each cached for a week (countermeasures change
 * rarely), with bounded concurrency and a short timeout. ANY failure — including
 * the common case where the API host is unreachable — leaves the technique with
 * no countermeasures rather than failing the refresh. This NAMES authoritative
 * public guidance; it never invents a defense.
 *
 * Response shape verified live against the D3FEND API (2026-12-04):
 *   GET /api/offensive-technique/attack/T1110.json
 *   → off_to_def.results.bindings[] = { def_tech_id {value:"D3-PR"},
 *       def_tech_label {value:"Password Rotation"},
 *       def_tech_parent_label {value:"Credential Rotation"},
 *       def_tactic_label {value:"Harden"}, ... }
 */

export const D3FEND_BASE = 'https://d3fend.mitre.org/api/offensive-technique/attack';
const USER_AGENT = 'Ananzi/1.0 (personal threat-intel research dashboard)';
const CACHE_TTL_MS = 7 * 24 * 60 * 60 * 1000; // D3FEND mappings are stable; a week is plenty.

// Defensive-tactic ordering: prevention first (you stop it), then detection
// (you see it), then response (you evict/restore after). Lower = surfaced first.
export const D3FEND_TACTIC_RANK = Object.freeze({
  Model: 0, Harden: 1, Isolate: 2, Deceive: 3, Detect: 4, Evict: 5, Restore: 6,
});

const parentTech = (id) => String(id).split('.')[0].toUpperCase();
const bindVal = (r, k) => (r && r[k] && r[k].value != null ? String(r[k].value) : '');

/**
 * Pure: a D3FEND offensive-technique payload → ranked, de-duplicated
 * countermeasures. Prevention tactics first, then detection, then response.
 * @param {object} payload the API body for one ATT&CK technique
 * @param {{perTechnique?:number}} opts cap per technique (0 = no cap)
 * @returns {{id,name,parent,tactic}[]}
 */
export function parseD3fend(payload, { perTechnique = 4 } = {}) {
  const bindings = payload && payload.off_to_def && payload.off_to_def.results
    && payload.off_to_def.results.bindings;
  if (!Array.isArray(bindings)) return [];
  const seen = new Map();
  for (const r of bindings) {
    const id = bindVal(r, 'def_tech_id');
    if (!id || seen.has(id)) continue;
    seen.set(id, {
      id,
      name: bindVal(r, 'def_tech_label') || id,
      parent: bindVal(r, 'def_tech_parent_label'),
      tactic: bindVal(r, 'def_tactic_label'),
    });
  }
  const rows = [...seen.values()];
  rows.sort((a, b) => (D3FEND_TACTIC_RANK[a.tactic] ?? 9) - (D3FEND_TACTIC_RANK[b.tactic] ?? 9)
    || a.id.localeCompare(b.id));
  return perTechnique > 0 ? rows.slice(0, perTechnique) : rows;
}

/** Run `fn` over `items` with at most `n` in flight; never rejects (best-effort). */
async function pool(items, n, fn) {
  let i = 0;
  const workers = Array.from({ length: Math.min(n, items.length) }, async () => {
    while (i < items.length) {
      const idx = i++;
      try { await fn(items[idx], idx); } catch { /* best-effort: skip this one */ }
    }
  });
  await Promise.all(workers);
}

/**
 * Recommended D3FEND countermeasures for a set of exposed ATT&CK techniques.
 * Sub-techniques fold to their parent; only the first `limit` distinct parents
 * are queried, so cost is bounded no matter how many techniques are exposed.
 * @returns {Map<string,{id,name,parent,tactic}[]>} parent techId → countermeasures
 *          (only techniques that resolved to at least one countermeasure appear)
 */
export async function enrichTechniquesWithD3fend(techIds, {
  fetchImpl = (...a) => fetch(...a),
  cache = new Map(),
  now = Date.now,
  base = D3FEND_BASE,
  limit = 8,
  concurrency = 3,
  timeoutMs = 4000,
  perTechnique = 4,
} = {}) {
  const out = new Map();
  if (!Array.isArray(techIds) || !techIds.length) return out;

  // distinct parent technique ids, order preserved (callers pass hottest first)
  const targets = [];
  const added = new Set();
  for (const raw of techIds) {
    const id = parentTech(raw);
    if (!id || added.has(id)) continue;
    added.add(id);
    targets.push(id);
    if (targets.length >= limit) break;
  }

  const fetchJson = async (url) => {
    const res = await fetchImpl(url, {
      headers: { 'User-Agent': USER_AGENT, Accept: 'application/json' },
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!res.ok) throw new Error(`d3fend HTTP ${res.status}`);
    return res.json();
  };

  await pool(targets, concurrency, async (id) => {
    const hit = cache.get(id);
    let cms;
    if (hit && now() - hit.at < CACHE_TTL_MS) {
      cms = hit.value;
    } else {
      cms = parseD3fend(await fetchJson(`${base}/${id}.json`), { perTechnique });
      cache.set(id, { at: now(), value: cms });
    }
    if (cms && cms.length) out.set(id, cms);
  });

  return out;
}
