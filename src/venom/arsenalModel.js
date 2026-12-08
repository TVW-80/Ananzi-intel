/**
 * V.E.N.O.M ARSENAL: the pure view model behind the operator console.
 *
 * It turns GET /api/venom/arsenal into rows, chips and drawer sections. No DOM,
 * so all of it is unit-testable. Honesty rules carry through from the server:
 * a state that wasn't checked is never shown as a "no", nothing is collapsed
 * into a hidden score, and every label says what it rests on.
 */
import { msg } from '../i18n/index.js';

export const ARSENAL_URL = '/api/venom/arsenal';

/** Timeline/evidence states → console glyph + tone. Text always rides along. */
export const STATE_UI = Object.freeze({
  found: { glyph: '■', tone: 'hit', label: msg('FOUND') },
  not_found: { glyph: '□', tone: 'miss', label: msg('NOT FOUND') },
  pending: { glyph: '◌', tone: 'wait', label: msg('PENDING') },
  error: { glyph: '✕', tone: 'err', label: msg('SOURCE DOWN') },
  not_configured: { glyph: '⊘', tone: 'off', label: msg('NO KEY') },
  unknown: { glyph: '?', tone: 'wait', label: msg('UNKNOWN') },
});

/** Severity×likelihood quadrants (CVSS ≥ 7, EPSS ≥ 0.1), worst first. */
export const QUADRANT_UI = Object.freeze({
  severe_and_likely: { rank: 0, tone: 'crit', label: msg('SEVERE + LIKELY') },
  likely_but_moderate: { rank: 1, tone: 'high', label: msg('LIKELY') },
  severe_but_unlikely: { rank: 2, tone: 'warn', label: msg('SEVERE') },
  moderate_and_unlikely: { rank: 3, tone: 'low', label: msg('MODERATE') },
  unscored: { rank: 4, tone: 'off', label: msg('UNSCORED') },
});

export const ACTION_UI = Object.freeze({
  act: { tone: 'crit', label: msg('ACT') },
  monitor: { tone: 'warn', label: msg('MONITOR') },
  file: { tone: 'low', label: msg('FILE') },
});

export const MOMENTUM_UI = Object.freeze({
  rising: { glyph: '▲', tone: 'crit', label: msg('Rising') },
  falling: { glyph: '▼', tone: 'low', label: msg('Falling') },
  steady: { glyph: '▬', tone: 'warn', label: msg('Steady') },
  new: { glyph: '✦', tone: 'crit', label: msg('New this week') },
  gone: { glyph: '·', tone: 'off', label: msg('Quiet this week') },
  insufficient_history: {
    glyph: '…',
    tone: 'off',
    label: msg('Building history'),
  },
});

/** The four public weapon sources, in the order an operator would reach for them. */
export const WEAPONS = Object.freeze([
  { id: 'poc', label: msg('PoC') },
  { id: 'exploitdb', label: msg('EDB') },
  { id: 'nuclei', label: msg('NUC') },
  { id: 'metasploit', label: msg('MSF') },
]);

/** present / absent / unknown for each weapon source, never guessed. */
export function weaponState(entry, id) {
  if (id === 'poc') {
    const p = entry?.poc;
    if (!p || !p.checked) return 'unknown';
    return p.count > 0 ? 'present' : 'absent';
  }
  const s = entry?.[id]?.status;
  return s === 'present' || s === 'absent' ? s : 'unknown';
}

/** One list row. */
export function rowView(entry, index = 0) {
  const quadrant = entry?.priority?.severityLikelihood?.quadrant || 'unscored';
  const action = entry?.confidence?.action || 'file';
  const momentum = entry?.momentum?.state || 'insufficient_history';
  const weapons = WEAPONS.map((w) => ({
    ...w,
    state: weaponState(entry, w.id),
  }));
  return {
    rank: index + 1,
    cve: String(entry?.cve || ''),
    target:
      [entry?.vendor, entry?.product].filter(Boolean).join(' ') ||
      String(entry?.name || ''),
    shooters: Number(entry?.shooters) || 0,
    hits: Number(entry?.hits) || 0,
    countries: Array.isArray(entry?.countries) ? entry.countries.length : 0,
    kev: Boolean(entry?.kev?.listed),
    ransomware: Boolean(entry?.kev?.ransomware || entry?.ransomware),
    epss: typeof entry?.epss?.score === 'number' ? entry.epss.score : null,
    cvss: entry?.priority?.impact?.cvss ?? null,
    weapons,
    armedCount: weapons.filter((w) => w.state === 'present').length,
    ot: Array.isArray(entry?.ics) && entry.ics.length > 0,
    quadrant,
    quadrantUi: QUADRANT_UI[quadrant] || QUADRANT_UI.unscored,
    action,
    actionUi: ACTION_UI[action] || ACTION_UI.file,
    momentum,
    momentumUi: MOMENTUM_UI[momentum] || MOMENTUM_UI.insufficient_history,
    pct: entry?.momentum?.pct ?? null,
  };
}

export const FILTERS = Object.freeze([
  { id: 'all', label: msg('ALL') },
  { id: 'kev', label: msg('KEV') },
  { id: 'armed', label: msg('ARMED') },
  { id: 'ransomware', label: msg('RANSOMWARE') },
  { id: 'ot', label: msg('OT/ICS') },
  { id: 'act', label: msg('ACT NOW') },
]);

/** Text search (CVE, vendor, product) plus one quick filter. Keeps server order. */
export function filterRows(rows, { query = '', filter = 'all' } = {}) {
  const q = String(query).trim().toLowerCase();
  return rows.filter((r) => {
    if (q && !`${r.cve} ${r.target}`.toLowerCase().includes(q)) return false;
    switch (filter) {
      case 'kev':
        return r.kev;
      case 'armed':
        return r.armedCount > 0;
      case 'ransomware':
        return r.ransomware;
      case 'ot':
        return r.ot;
      case 'act':
        return r.action === 'act';
      default:
        return true;
    }
  });
}

export const SORTS = Object.freeze({
  rank: (a, b) => a.rank - b.rank,
  shooters: (a, b) => b.shooters - a.shooters || a.rank - b.rank,
  epss: (a, b) => (b.epss ?? -1) - (a.epss ?? -1) || a.rank - b.rank,
  priority: (a, b) => a.quadrantUi.rank - b.quadrantUi.rank || a.rank - b.rank,
  cve: (a, b) => a.cve.localeCompare(b.cve),
});

export function sortRows(rows, by = 'rank') {
  return [...rows].sort(SORTS[by] || SORTS.rank);
}

/** Header strip: the counts an operator reads first. */
export function consoleKpis(body = {}) {
  const s = body.summary || {};
  return {
    cves: Number(s.cvesInUse) || 0,
    kev: Number(s.kevInUse) || 0,
    ransomware: Number(s.ransomwareInUse) || 0,
    shooters: Number(s.shooters) || 0,
    scanners: Number(s.researchScanners) || 0,
    newlyArmed: Number(s.newlyArmed) || 0,
    windowDays: Number(body.observationWindow?.days) || 7,
  };
}

/** Feed health → counts and the list of degraded feeds, for the status bar. */
export function healthLine(health = {}) {
  const feeds = Object.entries(health.feeds || {});
  const by = (h) =>
    feeds
      .filter(([, f]) => f.health === h)
      .map(([id, f]) => ({ id, label: f.label || id, error: f.error || null }));
  return {
    total: feeds.length,
    fresh: by('fresh').length,
    delayed: by('delayed'),
    down: by('down'),
    partial: Boolean(health.partialResults),
  };
}

/** Lockheed Martin Kill Chain phases (as the server names them), plus disclosure before it. */
export const KILL_CHAIN = Object.freeze([
  msg('Disclosure'),
  msg('Reconnaissance'),
  msg('Weaponization'),
  msg('Delivery'),
  msg('Exploitation'),
  msg('Installation'),
  msg('Command and Control'),
  msg('Actions on Objectives'),
]);

/** Timeline grouped by Kill Chain phase, dated events first, in day order. */
export function killChainLanes(timeline = []) {
  const order = KILL_CHAIN;
  const lanes = new Map();
  for (const ev of timeline) {
    const phase = ev?.killChain || 'Disclosure';
    if (!lanes.has(phase)) lanes.set(phase, []);
    lanes.get(phase).push(ev);
  }
  for (const evs of lanes.values())
    evs.sort((a, b) =>
      a.date && b.date
        ? a.date.localeCompare(b.date)
        : a.date
          ? -1
          : b.date
            ? 1
            : 0,
    );
  return [...lanes.entries()]
    .sort(
      ([a], [b]) => (order.indexOf(a) + 1 || 99) - (order.indexOf(b) + 1 || 99),
    )
    .map(([phase, events]) => ({ phase, events }));
}

/** Only http(s) links reach an href; anything else is dropped. */
export function safeHref(url) {
  try {
    const u = new URL(String(url));
    return u.protocol === 'https:' || u.protocol === 'http:' ? u.href : null;
  } catch {
    return null;
  }
}

/** Server level words (high/medium/…, available/unknown, observed/…) → display text. */
export const LEVEL_LABEL = Object.freeze({
  high: msg('HIGH'),
  medium: msg('MEDIUM'),
  moderate: msg('MODERATE'),
  low: msg('LOW'),
  critical: msg('CRITICAL'),
  yes: msg('YES'),
  no: msg('NO'),
  none: msg('NONE'),
  total: msg('TOTAL'),
  partial: msg('PARTIAL'),
  not_applicable: msg('YOURS TO JUDGE'),
  available: msg('AVAILABLE'),
  unknown: msg('UNKNOWN'),
  observed: msg('observed'),
  confirmed: msg('confirmed'),
  reported: msg('reported'),
  inferred: msg('inferred'),
});

export const pct = (v) =>
  typeof v === 'number' ? `${(v * 100).toFixed(v >= 0.1 ? 0 : 1)}%` : '—';
