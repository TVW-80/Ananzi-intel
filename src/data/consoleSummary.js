/**
 * @module consoleSummary
 *
 * Builds the compact JSON that the CYD (Cheap Yellow Display — ESP32-2432S028R)
 * desk console polls from `/api/console`. Pure data: it takes already-gathered
 * inputs and returns a small object a microcontroller can parse with ArduinoJson
 * in limited RAM. No network, no DOM — so it runs identically in the server
 * endpoint and in unit tests.
 *
 * It fuses the two real, cheap, server-available signals F.A.N.G.S has on hand:
 *   - the measured ATT&CK detection coverage (COVERAGE_DATA.telemetry.captureRecall)
 *   - the Spider Sense field sensor (the Flipper-tethered ESP32's SQW,* stream)
 *
 * Honest by construction: the threat level is a transparent composite of those
 * two signals, documented below and asserted in the tests — not a black box.
 * Global attack-map counters (count / top country / top technique) are a
 * deliberate follow-up: that aggregate lives behind /api/attackmap, which is
 * keyed, heavy and cached, and must not be fetched on every 15s console poll.
 */

/** Threat bands, with a hex colour and an RGB triple for the CYD's LED. */
export const THREAT = Object.freeze({
  CRITICAL: Object.freeze({ level: 'CRITICAL', color: '#ff2b2b', rgb: Object.freeze([255, 43, 43]) }),
  ELEVATED: Object.freeze({ level: 'ELEVATED', color: '#f4cf5e', rgb: Object.freeze([244, 207, 94]) }),
  NOMINAL: Object.freeze({ level: 'NOMINAL', color: '#3fd07a', rgb: Object.freeze([63, 208, 122]) }),
});

/**
 * Spider Sense detection types that are ATTACKS (an adversary acting on your
 * airspace) rather than passive surveillance hardware (Flock, Ring, cameras…).
 * A recent attack-gear hit is what drives the console red.
 */
export const ATTACK_TYPES = Object.freeze(['DEAUTH', 'EVILTWIN', 'EVIL TWIN', 'HACKER']);
const ATTACK_SET = new Set(ATTACK_TYPES);

const ATTACK_WINDOW_MS = 10 * 60 * 1000; // a recent attack-gear hit → CRITICAL
const ACTIVITY_WINDOW_MS = 30 * 60 * 1000; // any recent field detection → ELEVATED

const num = (v, d = 0) => (Number.isFinite(Number(v)) ? Number(v) : d);
const clampPct = (x) => Math.max(0, Math.min(100, Math.round(x)));
const upper = (v) => String(v == null ? '' : v).toUpperCase();

/** Coverage band from the measured capture-recall fraction (0..1). */
export function coverageBand(frac) {
  const pct = clampPct((num(frac) || 0) * 100);
  const band = pct >= 70 ? 'STRONG' : pct >= 40 ? 'FAIR' : 'WEAK';
  return { pct, band };
}

/**
 * The honest threat composite. Order of precedence (documented, testable):
 *   CRITICAL  a Spider Sense ATTACK-gear detection within the last 10 min
 *   ELEVATED  any Spider Sense detection within the last 30 min, OR weak coverage
 *   NOMINAL   otherwise
 */
export function threatLevel({ recent = [], coverage = {}, now = Date.now() } = {}) {
  const list = Array.isArray(recent) ? recent : [];
  const attack = list.find((d) => now - num(d && d.tMs, 0) <= ATTACK_WINDOW_MS
    && ATTACK_SET.has(upper(d && d.type)));
  if (attack) return { ...THREAT.CRITICAL, why: `field attack: ${upper(attack.type)}` };
  const recentCount = list.filter((d) => now - num(d && d.tMs, 0) <= ACTIVITY_WINDOW_MS).length;
  if (recentCount) return { ...THREAT.ELEVATED, why: `${recentCount} recent field detection${recentCount === 1 ? '' : 's'}` };
  if (coverage && coverage.band === 'WEAK') return { ...THREAT.ELEVATED, why: 'weak detection coverage' };
  return { ...THREAT.NOMINAL, why: 'quiet' };
}

function slimDetection(d) {
  return {
    type: upper(d && d.type) || 'UNKNOWN',
    conf: upper(d && d.conf).charAt(0) || null,
    rssi: num(d && d.rssi, null),
    tMs: num(d && d.tMs, 0),
  };
}

/**
 * Build the console summary.
 * @param {object} opts
 * @param {object} [opts.coverage] COVERAGE_DATA (generated); reads telemetry.captureRecall
 * @param {object} [opts.flipper]  { feed, status, recent:[{type,conf,vendor,name,rssi,tMs}] }
 * @param {number} [opts.now]
 * @returns {object} compact, microcontroller-friendly summary
 */
export function buildConsoleSummary({ coverage = {}, flipper = {}, now = Date.now() } = {}) {
  const cov = coverageBand(coverage && coverage.telemetry && coverage.telemetry.captureRecall);
  const feed = (flipper && flipper.feed) || {};
  const status = (flipper && flipper.status) || null;
  const recent = Array.isArray(flipper && flipper.recent) ? flipper.recent : [];
  const det24h = recent.filter((d) => now - num(d && d.tMs, 0) <= 24 * 3600 * 1000).length;
  const last = recent.length ? recent[recent.length - 1] : null;
  const threat = threatLevel({ recent, coverage: cov, now });

  return {
    v: 1,
    generatedAt: now,
    threat: { level: threat.level, color: threat.color, rgb: threat.rgb, why: threat.why },
    coverage: { pct: cov.pct, band: cov.band },
    sensor: {
      name: 'Spider Sense',
      connected: Boolean(feed.connected),
      running: status ? Boolean(status.running) : false,
      framesPerSec: status ? num(status.framesPerSec) : 0,
      channel: status ? num(status.channel) : 0,
      total: num(feed.detections),
      detections24h: det24h,
      last: last ? {
        ...slimDetection(last),
        vendor: (last.vendor || null) || null,
        name: (last.name || null) || null,
      } : null,
      recent: recent.slice(-6).map(slimDetection),
      // Board health — ONLY fields the SQW,STAT protocol actually reports. There
      // is no battery field because the sensor protocol does not send one; we do
      // not invent it. lastLineAgeMs is null until the first line is seen.
      health: {
        uptimeSec: status ? num(status.uptimeSec) : 0,
        hopping: status ? Boolean(status.hopping) : false,
        dropped: status ? num(status.dropped) : 0,
        lines: num(feed.lines),
        lastLineAgeMs: feed.lastLineAt ? Math.max(0, now - num(feed.lastLineAt)) : null,
      },
    },
  };
}
