/**
 * Ananzi FANGS — LIVE GROUP OVERLAP.
 *
 * The RECON board already answers "which known actors share techniques with
 * THIS incident?" (actorsForTechniques). This applies the same conservative
 * matcher to the LIVE technique mix — the techniques honeypot traffic is using
 * across the trends window — to answer "which known groups overlap with what's
 * hitting us right now?"
 *
 * This is a LEAD, never attribution. Many groups share a technique (everyone
 * runs PowerShell), so technique overlap is weak evidence; co-occurrence is not
 * causation. The matcher stays deliberately conservative (it reuses
 * actorsForTechniques unchanged: a real overlap required, specific groups ranked
 * over broad ones), and every surface that shows a lead must show the
 * RECON_DISCLAIMER. The only thing added here is `liveVolume` — the sum of live
 * attacker counts over the techniques that matched — so the board can show how
 * loud each overlap is, hottest first. Pure and deterministic; reads the same
 * body.trends.byTechnique the rest of the board already has, no new data source.
 */

import { actorsForTechniques } from '../data/threatActors.js';

const parent = (id) => String(id).split('.')[0].toUpperCase();

/**
 * Known groups whose techniques overlap with the live technique mix.
 * @param {{key:string,count:number}[]} byTechnique live counts (body.trends.byTechnique)
 * @param {{limit?:number,minOverlap?:number,matcher?:Function}} opts matcher options; `matcher`
 *        is injectable for tests and defaults to the shared actorsForTechniques.
 * @returns rows [{id,name,aliases,country,sponsor,overlap,of,matched,liveVolume}]
 *          strongest overlap first (matcher order), ties broken by live volume.
 */
export function liveGroupOverlap(byTechnique = [], { limit = 6, minOverlap = 2, matcher = actorsForTechniques } = {}) {
  const list = Array.isArray(byTechnique) ? byTechnique.filter((t) => t && t.key) : [];
  if (!list.length) return [];
  // live attacker volume per parent technique id
  const volume = new Map();
  for (const t of list) {
    const id = parent(t.key);
    if (!id) continue;
    volume.set(id, (volume.get(id) || 0) + (Number(t.count) || 0));
  }
  const ids = [...volume.keys()];
  const actors = matcher(ids, { limit, minOverlap }) || [];
  return actors
    .map((a) => ({
      ...a,
      liveVolume: (a.matched || []).reduce((s, techId) => s + (volume.get(parent(techId)) || 0), 0),
    }))
    // keep the matcher's overlap/specificity ranking, but surface the loudest
    // overlaps first where overlap ties (more useful on a live board).
    .sort((x, y) => y.overlap - x.overlap || y.liveVolume - x.liveVolume || x.id.localeCompare(y.id));
}

/** Compact one-line lead label, e.g. "APT28 (RU) — 3 of 7 live techniques". */
export function groupOverlapLabel(a) {
  const tail = a && a.country ? ` (${a.country})` : '';
  return `${a.name}${tail} — ${a.overlap} of ${a.of} live techniques`;
}
