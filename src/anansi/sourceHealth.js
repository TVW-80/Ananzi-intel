/**
 * Ananzi FANGS — SOURCE HEALTH rollup (pure).
 *
 * FANGS pulls from dozens of free feeds. The BRIEF lists each one's status; this
 * rolls them into a single health read so an operator can see at a glance how
 * much of the intelligence picture is actually live, what's degraded, and where
 * adding a free key would buy more coverage. Honest by construction: it only
 * summarises the per-feed status the providers already report — it does not
 * invent uniqueness or false-positive rates FANGS doesn't measure.
 *
 * Buckets each feed status:
 *   ok → live · stale/degraded → degraded (serving last-good / partial)
 *   key-required → keyLimited · off → off · anything else → error
 * Score is the share of feeds that are fully live.
 */

const LIVE = new Set(['ok']);
const DEGRADED = new Set(['stale', 'degraded']);
const KEY_LIMITED = new Set(['key-required']);
const OFF = new Set(['off']);

/**
 * @param {{id:string,label:string,status:string,error?:string,keyEnv?:string}[]} feeds body.feeds
 * @returns {{total,live,score,buckets,down,keyWins}}
 *   buckets: counts per health bucket; down: degraded/errored feeds (with reason);
 *   keyWins: off/key-required feeds where adding the named key would help.
 */
export function sourceHealth(feeds = []) {
  const list = Array.isArray(feeds) ? feeds.filter((f) => f && f.status) : [];
  const buckets = { live: 0, degraded: 0, keyLimited: 0, off: 0, error: 0 };
  const down = [];
  const keyWins = [];
  for (const f of list) {
    const s = String(f.status);
    if (LIVE.has(s)) buckets.live += 1;
    else if (DEGRADED.has(s)) { buckets.degraded += 1; down.push({ id: f.id, label: f.label, reason: f.error || s }); }
    else if (KEY_LIMITED.has(s)) { buckets.keyLimited += 1; if (f.keyEnv) keyWins.push({ id: f.id, label: f.label, keyEnv: f.keyEnv }); }
    else if (OFF.has(s)) { buckets.off += 1; if (f.keyEnv) keyWins.push({ id: f.id, label: f.label, keyEnv: f.keyEnv }); }
    else { buckets.error += 1; down.push({ id: f.id, label: f.label, reason: f.error || s }); }
  }
  const total = list.length;
  const score = total ? Math.round((buckets.live / total) * 100) : 0;
  return { total, live: buckets.live, score, buckets, down, keyWins };
}

/** Band for a health score (for colour/label). */
export function healthBand(score) {
  const s = Number(score) || 0;
  if (s >= 80) return { label: 'HEALTHY', color: '#3fd07a' };
  if (s >= 50) return { label: 'DEGRADED', color: '#f4cf5e' };
  return { label: 'IMPAIRED', color: '#ff7a1f' };
}
