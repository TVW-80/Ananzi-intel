/**
 * Ananzi FANGS — SIGMA DETECTION DEPTH (potential vs actual).
 *
 * The Coverage Lab measures what FANGS *actually* detects. This measures what it
 * *could*: the public SigmaHQ corpus ships ready-made detection rules for 170
 * ATT&CK techniques. Joining the two surfaces UNTAPPED DETECTION — techniques
 * with public Sigma rules that the harness does not yet cover, ranked by how
 * many rules are waiting (the cheapest wins first). It is the detection twin of
 * the D3FEND defense recommendation: D3FEND says how to defend, this says which
 * ready-made detections you're leaving on the table.
 *
 * Pure and deterministic. "Potential" is the bundled per-technique rule count
 * (sigmaPotential.generated.js, from the SigmaHQ corpus); "actual" is the
 * Coverage Lab evidence tier (T = detected on real traces). A technique is
 * "tapped" only when FANGS detects it (tier T); everything else with public
 * rules is untapped. Techniques the corpus tags but FANGS's matrix doesn't know
 * (stray/newer tags) are ignored, so the denominator is honest.
 */

import { SIGMA_RULE_COUNTS, SIGMA_CORPUS } from '../data/sigmaPotential.generated.js';

export { SIGMA_CORPUS };

// Coverage Lab tiers that count as "you actually detect this": T = detected on
// real attack traces. Lab-verified (C), explained-only (E), missed (M) and none
// (-) are NOT real detection, so public Sigma rules for them are untapped.
const TAPPED_TIERS = new Set(['T']);

const asRec = (index, id) => (index && typeof index.get === 'function' ? index.get(id) : index && index[id]);

/**
 * Sigma detection depth across the techniques FANGS knows.
 * @param {Map<string,{id,name,ev}>|object} index matrixStats().techniques (techId → record)
 * @param {Record<string,number>} ruleCounts per-technique Sigma rule counts
 * @returns {{potential,tapped,maturity,untapped,corpus}}
 *   potential = techniques with public rules that FANGS's matrix knows;
 *   tapped = those FANGS detects (tier T); maturity = tapped/potential %;
 *   untapped = [{id,name,rules,tier}] with rules available but not detected,
 *   most rules first (the cheapest detection wins).
 */
export function sigmaCoverage(index, ruleCounts = SIGMA_RULE_COUNTS) {
  let potential = 0;
  let tapped = 0;
  const untapped = [];
  for (const [id, rules] of Object.entries(ruleCounts || {})) {
    const rec = asRec(index, id);
    if (!rec) continue; // technique the corpus tags but FANGS's matrix doesn't track
    potential += 1;
    if (TAPPED_TIERS.has(rec.ev)) tapped += 1;
    else untapped.push({ id, name: rec.name || '', rules: Number(rules) || 0, tier: rec.ev || '-' });
  }
  untapped.sort((a, b) => b.rules - a.rules || a.id.localeCompare(b.id));
  const maturity = potential ? Math.round((tapped / potential) * 100) : 0;
  return { potential, tapped, maturity, untapped, corpus: SIGMA_CORPUS };
}
