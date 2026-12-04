/**
 * Ananzi FANGS — ADVERSARY PRESSURE INDEX.
 *
 * Exposure Gaps answers "which techniques would I miss?". The Pressure Index
 * answers the sharper, more actionable question: "which techniques are under the
 * most live attack *and* would I miss?" — fusing live attacker volume with
 * measured detection exposure into one ranked band.
 *
 * Pressure is high only when BOTH are true: lots of honeypot-verified attackers
 * are using a technique right now, AND the detection harness would likely miss
 * it. A technique you detect scores ~0 no matter how loud it is (you'd catch
 * it); a technique nobody is using scores low no matter how blind you are to it
 * (no live pressure). Pure, deterministic, no new data source — it reads the
 * same live byTechnique counts and the same coverage matrix the rest of the app
 * already has.
 */

// Coverage a technique's evidence tier implies: 1 = detected on real traces,
// 0 = blind. Mirrors the Coverage Lab tiers (T/C/E/M/-). Deliberately a tier-
// derived proxy, not an invented per-technique percentage.
export const COVERAGE_BY_TIER = Object.freeze({ T: 1, C: 0.5, E: 0.2, M: 0, '-': 0 });

/** Pressure band from a 0–100 score. Lower rank = hotter (sorts to the top). */
export function pressureBand(score) {
  const s = Number(score) || 0;
  if (s >= 60) return { label: 'CRITICAL', color: '#ff2d55', rank: 0 };
  if (s >= 35) return { label: 'HIGH', color: '#ff7a1f', rank: 1 };
  if (s >= 15) return { label: 'ELEVATED', color: '#ffb300', rank: 2 };
  return { label: 'LOW', color: '#7f93a1', rank: 3 };
}

/**
 * Compute the pressure index across the live technique set.
 * @param {{key:string,count:number}[]} byTechnique live attacker counts (body.trends.byTechnique)
 * @param {Map<string,{ev:string,name?:string}>} index coverage matrix (matrixStats().techniques)
 * @returns rows [{id,name,attackers,tier,coverage,exposure,score,band}] sorted hottest first
 */
export function adversaryPressure(byTechnique = [], index = new Map()) {
  const list = Array.isArray(byTechnique) ? byTechnique.filter((t) => t && t.key) : [];
  const maxCount = list.reduce((m, t) => Math.max(m, Number(t.count) || 0), 0);
  const rows = list.map((t) => {
    const rec = index.get(t.key);
    const tier = rec && COVERAGE_BY_TIER[rec.ev] !== undefined ? rec.ev : '-';
    const attackers = Number(t.count) || 0;
    const coverage = COVERAGE_BY_TIER[tier];
    const exposure = 1 - coverage; // how likely you are to miss it
    const volume = maxCount > 0 ? attackers / maxCount : 0; // live pressure, relative
    const score = Math.round(volume * exposure * 100);
    return { id: t.key, name: rec?.name || '', attackers, tier, coverage, exposure, score, band: pressureBand(score).label };
  });
  rows.sort((a, b) => b.score - a.score || b.attackers - a.attackers);
  return rows;
}
