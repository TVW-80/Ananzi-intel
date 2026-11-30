/**
 * Ananzi FANGS — persistent attacker-IP history.
 *
 * The attack map is otherwise stateless: it renders whatever the feeds show
 * right now. This module remembers every attacker IP across refreshes so the
 * project can answer "is this a repeat offender?" and "what are the trends?":
 *
 *   • per-IP profile — every date/source/country/technique ever seen for an IP,
 *     kept as compact aggregates (one row per IP, not one row per sighting);
 *   • repeat-offender detection — an IP seen on several distinct days across a
 *     span of weeks is a persistent actor, not a one-off scan;
 *   • trends — per-day unique/new IPs, top repeat offenders, country/technique
 *     tallies over a rolling window.
 *
 * The pure functions operate on a plain `{version, ips:{}}` store so they are
 * unit-testable; createHistoryStore wraps them with injected file I/O.
 */

const DAY_MS = 86_400_000;
const dayOf = (now) => new Date(now).toISOString().slice(0, 10);
const spanDays = (first, last) => Math.max(0, Math.round((Date.parse(last) - Date.parse(first)) / DAY_MS));
const str = (v) => (v == null ? '' : String(v).trim());
const uniqPush = (arr, v, cap) => { const s = str(v); if (s && !arr.includes(s)) { arr.push(s); while (arr.length > cap) arr.shift(); } };

export function emptyStore() { return { version: 1, ips: {} }; }

/** Fold one sighting of `ip` (with optional context) into the store. Pure. */
export function recordSighting(store, ip, ctx = {}, now = Date.now()) {
  if (!str(ip)) return store;
  const d = dayOf(now);
  const ips = store.ips || (store.ips = {});
  const e = ips[ip] || (ips[ip] = { first: d, last: d, days: [], count: 0, sources: [], countries: [], techniques: [], maxConfidence: 0, infra: '', asn: '', asname: '' });
  if (d > e.last) e.last = d;
  if (d < e.first) e.first = d;
  e.count += 1;
  if (!e.days.includes(d)) { e.days.push(d); e.days.sort(); while (e.days.length > 90) e.days.shift(); }
  for (const s of ctx.sources || []) uniqPush(e.sources, s, 12);
  uniqPush(e.countries, ctx.country, 8);
  for (const t of ctx.techniques || []) uniqPush(e.techniques, t, 24);
  if (Number(ctx.confidence) > e.maxConfidence) e.maxConfidence = Number(ctx.confidence);
  if (ctx.infra && !e.infra) e.infra = str(ctx.infra);
  // Network identity (from ip-api/Mirage enrichment) — the ASN leaderboard reads these.
  if (ctx.asn && !e.asn) e.asn = str(ctx.asn);
  if (ctx.asname && !e.asname) e.asname = str(ctx.asname);
  return store;
}

/**
 * One sortable 0–100 threat score per IP — the "at a glance" provenance line
 * formalized so networks and offenders can be ranked. Pure, deterministic. The
 * weights reward *corroboration and persistence* over any single loud signal:
 *   • multi-source agreement (≤30) — the strongest honest signal we have;
 *   • repeat-offender persistence (≤30) — distinct days × span, capped;
 *   • honeypot confidence (≤20) — Mirage's own 0–100 verdict;
 *   • technique breadth (≤10) and risky hosting infra (≤10).
 * A one-off single-source IP floors near 0; a persistent, multi-source,
 * honeypot-verified actor on bulletproof hosting approaches 100.
 */
export function threatScore(entry) {
  if (!entry) return 0;
  const sources = Array.isArray(entry.sources) ? entry.sources.length : 0;
  const techniques = Array.isArray(entry.techniques) ? entry.techniques.length : 0;
  const ro = repeatOffender(entry);
  const corroboration = Math.min(sources, 6) / 6 * 30;
  const persistence = ro
    ? Math.min(ro.days, 8) / 8 * 18 + Math.min(ro.spanDays, 60) / 60 * 12
    : 0;
  const confidence = Math.min(Math.max(Number(entry.maxConfidence) || 0, 0), 100) / 100 * 20;
  const breadth = Math.min(techniques, 5) / 5 * 10;
  const infra = /bulletproof|hosting|datacenter|data center|vpn|proxy/i.test(entry.infra || '') ? 10 : 0;
  return Math.round(Math.min(100, corroboration + persistence + confidence + breadth + infra));
}

/**
 * Is this IP a repeat offender? Seen on ≥minDays distinct days across a span of
 * ≥minSpanDays. `persistent` marks the long-haul ones (≥persistentSpanDays).
 * @returns {{days, spanDays, first, last, count, persistent}|null}
 */
export function repeatOffender(entry, { minDays = 2, minSpanDays = 7, persistentSpanDays = 30 } = {}) {
  if (!entry || !Array.isArray(entry.days)) return null;
  const span = spanDays(entry.first, entry.last);
  const days = entry.days.length;
  if (days < minDays || span < minSpanDays) return null;
  return { days, spanDays: span, first: entry.first, last: entry.last, count: entry.count || days, persistent: span >= persistentSpanDays };
}

/** Drop IPs not seen within retentionDays, and cap the store to maxIps. Pure. */
export function pruneHistory(store, { now = Date.now(), retentionDays = 90, maxIps = 50_000 } = {}) {
  const ips = store.ips || (store.ips = {});
  const cutoff = dayOf(now - retentionDays * DAY_MS);
  for (const [ip, e] of Object.entries(ips)) if (!e || e.last < cutoff) delete ips[ip];
  const keys = Object.keys(ips);
  if (keys.length > maxIps) {
    keys.sort((a, b) => ips[a].last.localeCompare(ips[b].last)); // oldest last-seen first
    for (const k of keys.slice(0, keys.length - maxIps)) delete ips[k];
  }
  return store;
}

/** Trends over a rolling window, reconstructed from the per-IP aggregates. Pure. */
export function computeTrends(store, { now = Date.now(), windowDays = 30, topN = 12 } = {}) {
  const ips = store.ips || {};
  const start = dayOf(now - (windowDays - 1) * DAY_MS);
  const perDay = new Map(); // date -> { date, uniqueIps, newIps }
  const offenders = [];
  const byCountry = new Map();
  const byTechnique = new Map();
  const byNetwork = new Map(); // asn -> { asn, asname, ipCount, maxScore, scoreSum }
  for (const [ip, e] of Object.entries(ips)) {
    const ro = repeatOffender(e);
    if (ro) offenders.push({ ip, ...ro, score: threatScore(e), sources: e.sources, country: e.countries[0] || '', techniques: e.techniques });
    for (const d of e.days) {
      if (d < start) continue;
      const pd = perDay.get(d) || { date: d, uniqueIps: 0, newIps: 0 };
      pd.uniqueIps += 1;
      if (e.first === d) pd.newIps += 1;
      perDay.set(d, pd);
    }
    if (e.last >= start) {
      for (const c of e.countries) byCountry.set(c, (byCountry.get(c) || 0) + 1);
      for (const t of e.techniques) byTechnique.set(t, (byTechnique.get(t) || 0) + 1);
      if (e.asn) {
        const n = byNetwork.get(e.asn) || { asn: e.asn, asname: e.asname || '', ipCount: 0, scoreSum: 0, maxScore: 0 };
        const sc = threatScore(e);
        n.ipCount += 1;
        n.scoreSum += sc;
        if (sc > n.maxScore) n.maxScore = sc;
        if (!n.asname && e.asname) n.asname = e.asname;
        byNetwork.set(e.asn, n);
      }
    }
  }
  const topEntries = (m) => [...m.entries()].sort((a, b) => b[1] - a[1]).slice(0, 8).map(([key, count]) => ({ key, count }));
  offenders.sort((a, b) => b.score - a.score || b.days - a.days || b.spanDays - a.spanDays);
  // Worst networks: rank ASNs by how many distinct attacker IPs they host, then by
  // their worst IP's score — a concentration signal (a network hosting many
  // offenders is a likelier bad actor than one hosting a single loud IP).
  const worstNetworks = [...byNetwork.values()]
    .map((n) => ({ asn: n.asn, asname: n.asname, ipCount: n.ipCount, maxScore: n.maxScore, avgScore: Math.round(n.scoreSum / n.ipCount) }))
    .sort((a, b) => b.ipCount - a.ipCount || b.maxScore - a.maxScore)
    .slice(0, topN);
  return {
    tracked: Object.keys(ips).length,
    windowDays,
    perDay: [...perDay.values()].sort((a, b) => a.date.localeCompare(b.date)),
    repeatOffenders: offenders.slice(0, topN),
    repeatCount: offenders.length,
    byCountry: topEntries(byCountry),
    byTechnique: topEntries(byTechnique),
    worstNetworks,
  };
}

/**
 * File-backed store. I/O is injected (readFile/writeFile) so it is testable and
 * so a persistence failure never breaks the map — the history just degrades to
 * in-memory for the session.
 */
export function createHistoryStore({ path = null, now = Date.now, readFile = null, writeFile = null } = {}) {
  let store = emptyStore();
  let dirty = false;
  try {
    if (path && readFile) {
      const txt = readFile(path);
      if (txt) { const parsed = JSON.parse(txt); if (parsed && typeof parsed === 'object') store = parsed; }
    }
  } catch { store = emptyStore(); }
  if (!store.ips) store.ips = {};
  pruneHistory(store, { now: now() });

  return {
    record(ip, ctx) { recordSighting(store, ip, ctx, now()); dirty = true; },
    offender(ip) { return repeatOffender(store.ips[ip]); },
    profile(ip) { return store.ips[ip] || null; },
    trends(opts) { return computeTrends(store, { now: now(), ...opts }); },
    save() {
      if (!dirty || !path || !writeFile) return false;
      pruneHistory(store, { now: now() });
      try { writeFile(path, JSON.stringify(store)); dirty = false; return true; } catch { return false; }
    },
    raw: () => store,
  };
}
