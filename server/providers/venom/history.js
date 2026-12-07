/**
 * V.E.N.O.M ARSENAL history: momentum without guessing.
 *
 * Mirage only shows a rolling 7-day window, so "is this rising?" needs memory.
 * Each refresh records the world-wide 7-day counts per CVE for that day (the
 * day's latest value wins). Momentum compares today's window with the window
 * 7 days earlier, so the two never overlap.
 *
 * With too little history the answer is "insufficient_history", never a
 * made-up trend. Pure functions on a plain store; createArsenalHistory wraps
 * them with injected file I/O (same pattern as anansi/attacker-history.js).
 */

const DAY_MS = 86_400_000;
export const HISTORY_KEEP_DAYS = 120;
export const MOMENTUM_GAP_DAYS = 7;
const RISING = 0.25; // ±25% before we call it a move

const dayOf = (t) => new Date(t).toISOString().slice(0, 10);
const shiftDay = (day, n) => dayOf(Date.parse(`${day}T00:00:00Z`) + n * DAY_MS);

export function emptyHistory() {
  return { version: 1, days: {} };
}

/** Record today's world-wide tallies (overwrites earlier values for the same day). Pure. */
export function recordDay(store, entries, now = Date.now()) {
  const day = dayOf(now);
  const tally = {};
  for (const e of Array.isArray(entries) ? entries : []) {
    if (!e?.cve) continue;
    tally[e.cve] = {
      shooters: e.shooters || 0,
      hits: e.hits || 0,
      countries: e.countries?.length || 0,
    };
  }
  store.days ||= {};
  store.days[day] = tally;
  return store;
}

export function pruneHistory(store, now = Date.now()) {
  const cutoff = shiftDay(dayOf(now), -HISTORY_KEEP_DAYS);
  for (const d of Object.keys(store.days || {}))
    if (d < cutoff) delete store.days[d];
  return store;
}

/** The recorded day closest to `day` within ±1 day (Mirage refreshes are not exact). */
function nearestDay(store, day) {
  for (const n of [0, -1, 1]) {
    const d = shiftDay(day, n);
    if (store.days?.[d]) return d;
  }
  return null;
}

/**
 * Week-over-week momentum for one CVE.
 *   state: rising | falling | steady | new | gone | insufficient_history
 * Shooters (distinct attacker IPs) are the measure; hits ride along.
 */
export function momentum(store, cve, { now = Date.now() } = {}) {
  const today = nearestDay(store, dayOf(now));
  const before = nearestDay(store, shiftDay(dayOf(now), -MOMENTUM_GAP_DAYS));
  const historyDays = Object.keys(store.days || {}).length;
  if (!today || !before)
    return {
      state: 'insufficient_history',
      historyDays,
      needDays: MOMENTUM_GAP_DAYS + 1,
      basis: 'Needs a recorded day about a week ago to compare against.',
    };
  const cur = store.days[today][cve] || null;
  const prev = store.days[before][cve] || null;
  const base = {
    currentDay: today,
    previousDay: before,
    current: cur ? cur.shooters : 0,
    previous: prev ? prev.shooters : 0,
    hitsCurrent: cur ? cur.hits : 0,
    hitsPrevious: prev ? prev.hits : 0,
    historyDays,
    basis:
      'Distinct attacker IPs in Mirage’s 7-day window, compared with the window a week earlier (world-wide).',
  };
  if (cur && !prev)
    return { ...base, state: 'new', change: base.current, pct: null };
  if (!cur && prev)
    return { ...base, state: 'gone', change: -base.previous, pct: -1 };
  if (!cur && !prev) return { ...base, state: 'steady', change: 0, pct: 0 };
  const change = base.current - base.previous;
  const pct = base.previous ? change / base.previous : null;
  const state =
    pct === null
      ? 'steady'
      : pct >= RISING
        ? 'rising'
        : pct <= -RISING
          ? 'falling'
          : 'steady';
  return {
    ...base,
    state,
    change,
    pct: pct === null ? null : Math.round(pct * 1000) / 1000,
  };
}

/** Daily shooter counts for one CVE over the last `days` (null = no record that day). */
export function series(store, cve, { now = Date.now(), days = 30 } = {}) {
  const end = dayOf(now);
  const out = [];
  for (let i = days - 1; i >= 0; i -= 1) {
    const d = shiftDay(end, -i);
    const rec = store.days?.[d];
    out.push({ day: d, shooters: rec ? (rec[cve]?.shooters ?? 0) : null });
  }
  return out;
}

/** Store wrapper with injected I/O. Load/save errors never break ARSENAL. */
export function createArsenalHistory({
  path = null,
  now = Date.now,
  readFile = null,
  writeFile = null,
} = {}) {
  let store = emptyHistory();
  try {
    if (path && readFile) {
      const parsed = JSON.parse(readFile(path) || 'null');
      if (parsed && typeof parsed === 'object' && parsed.days) store = parsed;
    }
  } catch {
    store = emptyHistory();
  }
  pruneHistory(store, now());
  return {
    record(entries) {
      recordDay(store, entries, now());
      pruneHistory(store, now());
      if (path && writeFile) {
        try {
          writeFile(path, JSON.stringify(store));
        } catch {
          /* history is best-effort */
        }
      }
    },
    momentum: (cve) => momentum(store, cve, { now: now() }),
    series: (cve, days) => series(store, cve, { now: now(), days }),
    days: () => Object.keys(store.days).sort(),
  };
}
