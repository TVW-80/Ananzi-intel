/**
 * Ananzi FANGS — CYBER STABILITY INDEX (pure).
 *
 * God's Eye has a view of the Earth; FANGS should have one of the cyber domain:
 * a single headline read of how stressed the picture is right now. This fuses the
 * concrete stressors the body already carries — BGP routing incidents, attack
 * rate, malware and phishing activity, and the breadth of attack types — into a
 * 0–100 index, banded STABLE / STRAINED / CRITICAL.
 *
 * Deliberately a TRANSPARENT COMPOSITE, not a measurement: it starts at 100 and
 * subtracts a bounded, documented penalty per stressor, and it returns those
 * per-factor penalties so the score can always be read as its parts ("score
 * composition", never a black box). Missing signals simply contribute nothing,
 * so it degrades honestly on a thin body.
 */

const len = (v) => (Array.isArray(v) ? v.length : 0);
const clamp = (x, lo, hi) => Math.max(lo, Math.min(hi, x));

/** Band for a 0–100 stability score. Higher = calmer. */
export function stabilityBand(score) {
  const s = Number(score) || 0;
  if (s >= 75) return { label: 'STABLE', color: '#3fd07a' };
  if (s >= 50) return { label: 'STRAINED', color: '#f4cf5e' };
  return { label: 'CRITICAL', color: '#ff2b2b' };
}

/**
 * @param {object} body the attack-map body
 * @returns {{score,band,factors:[{label,penalty,detail}]}} factors are the penalties
 *          that pulled the score down from 100, largest first.
 */
export function cyberStability(body = {}) {
  const b = body || {};
  const routing = len(b.hijacks) + len(b.leaks);
  const rpm = Number(b.rate && b.rate.perMinute) || 0;
  const malware = len(b.malware);
  const phishing = len(b.phishing);
  const breadth = len(b.attackTypes);

  // Each factor: a bounded penalty with a plain-English detail. Thresholds are
  // documented here, not hidden — the whole point is an explainable index.
  const factors = [
    { label: 'Routing instability', penalty: clamp(routing * 5, 0, 25), detail: `${routing} BGP route incident${routing === 1 ? '' : 's'} (hijacks + leaks)` },
    { label: 'Attack intensity', penalty: clamp(Math.round(rpm / 5), 0, 20), detail: `${rpm} attacks/min on the honeypots` },
    { label: 'Malware activity', penalty: clamp(malware * 2, 0, 20), detail: `${malware} malware / C2 point${malware === 1 ? '' : 's'} live` },
    { label: 'Phishing activity', penalty: clamp(phishing, 0, 15), detail: `${phishing} active phishing site${phishing === 1 ? '' : 's'}` },
    { label: 'Attack breadth', penalty: clamp(breadth * 2, 0, 20), detail: `${breadth} distinct attack type${breadth === 1 ? '' : 's'} active` },
  ].filter((f) => f.penalty > 0).sort((a, b2) => b2.penalty - a.penalty);

  const total = factors.reduce((s, f) => s + f.penalty, 0);
  const score = clamp(Math.round(100 - total), 0, 100);
  return { score, band: stabilityBand(score).label, factors };
}
