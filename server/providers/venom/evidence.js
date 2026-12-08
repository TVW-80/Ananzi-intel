/**
 * V.E.N.O.M evidence layer (pure, no I/O).
 *
 * Turns ARSENAL's raw milestone statuses into explicit, machine-readable
 * evidence: what state each fact is in, what class of evidence backs it, how
 * confident we are, and where to check it. Nothing here invents a fact: a
 * lookup that has not run is "pending", a failed source is "error", and a
 * source that is not configured is "not_configured".
 */

export const SCHEMA_VERSION = '1.0';

/** Lookup states. A missing fact is never silently "no". */
export const STATES = Object.freeze({
  found: 'found', // the source has it
  not_found: 'not_found', // the source was checked and does not have it
  pending: 'pending', // the source is up, but this lookup has not run yet
  error: 'error', // the source failed and there is no previous value
  not_configured: 'not_configured', // optional source with no key
  unknown: 'unknown', // nothing establishes the fact either way
});

/** What kind of evidence backs a milestone. */
export const EVIDENCE_CLASSES = Object.freeze({
  observed: 'observed', // our own sensors saw it (honeypots)
  confirmed: 'confirmed', // a structured, authoritative catalog records it
  reported: 'reported', // a publisher or third party claims it
  inferred: 'inferred', // V.E.N.O.M correlated it
});

/**
 * Per-milestone provenance. Confidence is a coarse label (high/medium/low),
 * never a made-up percentage.
 */
export const MILESTONE_EVIDENCE = Object.freeze({
  disclosed: {
    killChain: null,
    attack: null,
    evidenceClass: 'confirmed',
    confidence: 'high',
    feed: 'ghsa',
    why: 'Published GitHub security advisory',
  },
  poc: {
    killChain: 'Weaponization',
    attack: 'T1588.005',
    evidenceClass: 'reported',
    confidence: 'medium',
    feed: 'poc',
    why: 'A public repository claims a proof of concept; it may be fake, broken or mislabeled',
  },
  exploitdb: {
    killChain: 'Weaponization',
    attack: 'T1588.005',
    evidenceClass: 'confirmed',
    confidence: 'high',
    feed: 'exploitdb',
    why: 'Curated Exploit-DB archive entry',
  },
  nuclei: {
    killChain: 'Weaponization',
    attack: 'T1595.002',
    evidenceClass: 'confirmed',
    confidence: 'high',
    feed: 'nuclei',
    why: 'Template in the ProjectDiscovery nuclei-templates repository',
  },
  metasploit: {
    killChain: 'Weaponization',
    attack: 'T1588.002',
    evidenceClass: 'confirmed',
    confidence: 'high',
    feed: 'metasploit',
    why: 'Module in the Rapid7 Metasploit Framework',
  },
  vulncheck: {
    killChain: 'Exploitation',
    attack: 'T1190',
    evidenceClass: 'reported',
    confidence: 'medium',
    feed: 'vulncheck',
    why: 'VulnCheck KEV aggregates public exploitation reports',
  },
  kev: {
    killChain: 'Exploitation',
    attack: 'T1190',
    evidenceClass: 'confirmed',
    confidence: 'high',
    feed: 'kev',
    why: 'Listed in the CISA Known Exploited Vulnerabilities catalog',
  },
  honeypot: {
    killChain: 'Exploitation',
    attack: 'T1190',
    evidenceClass: 'observed',
    confidence: 'high',
    feed: 'mirage',
    why: 'Exploit attempts recorded by OffSeq Mirage honeypots (7-day window)',
  },
});

const FEED_OK = new Set(['ok', 'partial', 'stale']);

/**
 * Map a milestone's raw status ('present' | 'absent' | 'unknown') plus its
 * source's feed status into an explicit state.
 *
 * Returns { state, freshness, reason? }.
 */
export function lookupState(rawStatus, feedStatus = 'ok') {
  const freshness = feedStatus === 'stale' ? 'stale' : 'fresh';
  if (rawStatus === 'present') return { state: STATES.found, freshness };
  if (rawStatus === 'absent') return { state: STATES.not_found, freshness };
  if (feedStatus === 'key-required')
    return { state: STATES.not_configured, freshness, reason: 'key-required' };
  if (feedStatus === 'error') return { state: STATES.error, freshness };
  if (FEED_OK.has(feedStatus)) return { state: STATES.pending, freshness };
  return { state: STATES.unknown, freshness };
}

const enc = encodeURIComponent;

/** Where an analyst can check each milestone for themselves. */
export function milestoneLink(id, entry) {
  const cve = entry?.cve || '';
  switch (id) {
    case 'disclosed':
      return `https://github.com/advisories?query=${enc(cve)}`;
    case 'poc':
      return (
        entry?.poc?.top?.[0]?.url ||
        `https://github.com/search?q=${enc(cve)}&type=repositories`
      );
    case 'exploitdb':
      return (
        entry?.exploitdb?.items?.[0]?.url ||
        `https://www.exploit-db.com/search?cve=${enc(cve.replace(/^CVE-/, ''))}`
      );
    case 'nuclei':
      return entry?.nuclei?.path
        ? `https://github.com/projectdiscovery/nuclei-templates/blob/main/${entry.nuclei.path}`
        : null;
    case 'metasploit': {
      const p = entry?.metasploit?.modules?.[0]?.path;
      return p
        ? `https://github.com/rapid7/metasploit-framework/blob/master/${p}`
        : null;
    }
    case 'kev':
      return `https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=${enc(cve)}`;
    case 'vulncheck':
      return null;
    case 'honeypot':
      return 'https://feeds.offseq.com/mirage-feed/latest/attackers-7d.csv';
    default:
      return null;
  }
}

/** ATT&CK names for the techniques the clock uses (the glossary has the long text). */
export const CLOCK_TECHNIQUES = Object.freeze({
  'T1588.005': 'Obtain Capabilities: Exploits',
  'T1588.002': 'Obtain Capabilities: Tool',
  'T1595.002': 'Active Scanning: Vulnerability Scanning',
  T1190: 'Exploit Public-Facing Application',
});

/** The technique Mirage tagged most for this CVE, else T1190. */
function honeypotTechnique(entry) {
  const top = (entry?.techniques || [])
    .map((t) => (Array.isArray(t) ? t[0] : t))
    .find((t) => /^T\d{4}(\.\d{3})?$/.test(String(t)));
  return top || 'T1190';
}

/** The raw status each milestone has inside an ARSENAL entry. */
function rawMilestone(id, entry) {
  const clock = entry?.clock || {};
  const step = (clock.steps || []).find((s) => s.id === id);
  if (step) return { status: 'present', date: step.date, day: step.day };
  if ((clock.undated || []).some((s) => s.id === id))
    return { status: 'present', date: '' };
  if ((clock.absent || []).some((s) => s.id === id))
    return { status: 'absent', date: '' };
  return { status: 'unknown', date: '' };
}

/**
 * The full per-CVE timeline: every milestone in clock order, with its state,
 * date (if any), evidence class, confidence, source and link.
 *
 * `feeds` is { [feedId]: status } so a missing fact can say why it is missing.
 * Milestones whose source is a whole catalog (KEV, honeypots) are "not_found"
 * when that catalog loaded and the CVE is not in it.
 */
export function buildTimeline(entry, feeds = {}, milestones = []) {
  const out = [];
  for (const [id, label, source] of milestones) {
    const ev = MILESTONE_EVIDENCE[id];
    if (!ev) continue;
    const feedStatus = feeds[ev.feed] || 'unknown';
    let raw = rawMilestone(id, entry);
    // whole-catalog sources: loaded + not listed = checked and not there
    if (
      raw.status === 'unknown' &&
      (id === 'kev' || id === 'vulncheck') &&
      FEED_OK.has(feedStatus)
    )
      raw = { status: 'absent', date: '' };
    const { state, freshness, reason } = lookupState(raw.status, feedStatus);
    out.push({
      id,
      label,
      source,
      state,
      freshness,
      ...(reason ? { reason } : {}),
      date: raw.date || null,
      undated: state === STATES.found && !raw.date,
      day: Number.isFinite(raw.day) ? raw.day : null,
      evidenceClass: ev.evidenceClass,
      confidence: ev.confidence,
      basis: ev.why,
      killChain: ev.killChain,
      attack: id === 'honeypot' ? honeypotTechnique(entry) : ev.attack,
      link: state === STATES.found ? milestoneLink(id, entry) : null,
    });
  }
  // dated events in date order, then undated/unresolved ones in clock order
  const dated = out
    .filter((e) => e.date)
    .sort((a, b) => a.date.localeCompare(b.date));
  const rest = out.filter((e) => !e.date);
  return [...dated, ...rest];
}

const DAY_MS = 86_400_000;
const daysAgo = (iso, now) =>
  iso && Number.isFinite(now)
    ? Math.floor((now - Date.parse(`${iso.slice(0, 10)}T00:00:00Z`)) / DAY_MS)
    : null;

/**
 * "Why is this hot?": a list of plain, checkable reasons built only from
 * structured evidence already in the entry. Each reason carries its evidence
 * class so blog claims never read like sensor data.
 */
export function whyHot(entry, { now = Date.now(), recentDays = 14 } = {}) {
  if (!entry) return [];
  const out = [];
  const add = (signal, text, evidenceClass, extra = {}) =>
    out.push({ signal, text, evidenceClass, ...extra });

  if (entry.shooters > 0) {
    const nCountries = entry.countries?.length || 0;
    add(
      'observed_pressure',
      `${entry.shooters} attacker IP${entry.shooters === 1 ? '' : 's'} fired it at honeypots (${entry.hits} hits${nCountries ? `, ${nCountries} countr${nCountries === 1 ? 'y' : 'ies'}` : ''})`,
      'observed',
    );
  }
  const mo = entry.momentum;
  if (mo?.state === 'rising')
    add(
      'momentum',
      `Rising: ${mo.current} attacker IPs this week vs ${mo.previous} the week before${Number.isFinite(mo.pct) ? ` (+${Math.round(mo.pct * 100)}%)` : ''}, world-wide`,
      'observed',
    );
  else if (mo?.state === 'new')
    add(
      'momentum',
      `New this week: not fired at honeypots in the window a week earlier`,
      'observed',
    );
  const fs = daysAgo(entry.honeypot?.firstSeen, now);
  if (fs !== null && fs <= 2)
    add(
      'new_activity',
      `First honeypot hit ${fs === 0 ? 'today' : `${fs} day${fs === 1 ? '' : 's'} ago`} (within Mirage's 7-day window)`,
      'observed',
    );
  if (entry.kev?.listed) {
    const d = daysAgo(entry.kev.dateAdded, now);
    add(
      'confirmed_exploitation',
      `In CISA KEV${d !== null && d <= recentDays ? ` (added ${d} day${d === 1 ? '' : 's'} ago)` : ''}${entry.kev.ransomware ? '; known ransomware use' : ''}`,
      'confirmed',
    );
  } else if (entry.vulncheck?.listed) {
    add(
      'reported_exploitation',
      'Exploitation reported (VulnCheck KEV), not in CISA KEV',
      'reported',
    );
  }
  for (const [key, label] of [
    ['metasploit', 'Metasploit module'],
    ['nuclei', 'Nuclei template'],
  ]) {
    const m = entry[key];
    if (m?.status !== 'present') continue;
    const d = daysAgo(m.date, now);
    add(
      'weapon_available',
      d !== null
        ? `${label} available${d <= recentDays ? ` (landed ${d} day${d === 1 ? '' : 's'} ago)` : ''}`
        : `${label} available (date still being looked up)`,
      'confirmed',
      { recent: d !== null && d <= recentDays },
    );
  }
  if (entry.exploitdb?.status === 'present')
    add(
      'weapon_available',
      `${entry.exploitdb.count} Exploit-DB entr${entry.exploitdb.count === 1 ? 'y' : 'ies'}`,
      'confirmed',
    );
  if (entry.poc?.checked && entry.poc.count > 0)
    add(
      'weapon_available',
      `${entry.poc.count} public PoC repositor${entry.poc.count === 1 ? 'y' : 'ies'} on GitHub (unverified)`,
      'reported',
    );
  if (entry.epss && entry.epss.percentile >= 0.9)
    add(
      'forecast_pressure',
      `EPSS ${(entry.epss.score * 100).toFixed(1)}% chance of exploitation in the next 30 days (top ${Math.max(0.1, (1 - entry.epss.percentile) * 100).toFixed(1)}%)`,
      'inferred',
    );
  const lag = entry.clock?.nucleiToHoneypotDays;
  if (Number.isFinite(lag) && lag >= 0)
    add(
      'lag',
      `Honeypot hits seen ${lag} day${lag === 1 ? '' : 's'} after the Nuclei template landed (timing only, not proof of cause)`,
      'inferred',
    );
  return out;
}

/**
 * Separate signal dimensions instead of one opaque score. Every number here
 * traces back to a field in the entry.
 */
export function signalStack(entry) {
  const weapons = ['exploitdb', 'nuclei', 'metasploit'].filter(
    (k) => entry?.[k]?.status === 'present',
  );
  if (entry?.poc?.checked && entry.poc.count > 0) weapons.unshift('poc');
  return {
    observedPressure: {
      shooters: entry?.shooters || 0,
      hits: entry?.hits || 0,
      countries: entry?.countries?.length || 0,
      asns: entry?.asns?.length || 0,
    },
    weaponAvailability: { available: weapons, count: weapons.length },
    momentum: entry?.momentum
      ? {
          state: entry.momentum.state,
          change: entry.momentum.change ?? null,
          pct: entry.momentum.pct ?? null,
          scope: entry.momentum.scope || 'world',
        }
      : null,
    confirmedExploitation: {
      kev: Boolean(entry?.kev?.listed),
      reported: Boolean(entry?.vulncheck?.listed),
      ransomware: Boolean(entry?.ransomware),
    },
    forecastPressure: entry?.epss
      ? {
          epss: entry.epss.score,
          percentile: entry.epss.percentile,
          horizonDays: 30,
        }
      : null,
  };
}

// ── Provider health ─────────────────────────────────────────────────────────

/** Freshness targets per feed (ms). Past 2x the target a feed reads "delayed". */
export const FRESHNESS_TARGET = Object.freeze({
  mirage: 60 * 60_000,
  kev: 6 * 60 * 60_000,
  vulncheck: 6 * 60 * 60_000,
  exploitdb: 24 * 60 * 60_000,
  nuclei: 24 * 60 * 60_000,
  metasploit: 24 * 60 * 60_000,
});

/**
 * One health line per feed: fresh | delayed | down | not_configured | partial.
 *   feeds: { id: { label, status, lastSuccess?, lastAttempt?, error?, checked?, of? } }
 */
export function providerHealth(feeds = {}, { now = Date.now() } = {}) {
  const out = {};
  let degraded = 0;
  for (const [id, f] of Object.entries(feeds)) {
    let health;
    if (f.status === 'key-required') health = 'not_configured';
    else if (f.status === 'error') health = 'down';
    else if (f.status === 'partial') health = 'partial';
    else if (f.status === 'stale') health = 'delayed';
    else {
      const target = FRESHNESS_TARGET[id];
      const last = f.lastSuccess ? Date.parse(f.lastSuccess) : NaN;
      health =
        target && Number.isFinite(last) && now - last > 2 * target
          ? 'delayed'
          : 'fresh';
    }
    if (health === 'down' || health === 'delayed' || health === 'partial')
      degraded += 1;
    out[id] = {
      label: f.label || id,
      health,
      lastSuccess: f.lastSuccess || null,
      lastAttempt: f.lastAttempt || null,
      error: f.error || null,
      ...(Number.isFinite(f.checked)
        ? { coverage: { checked: f.checked, of: f.of } }
        : {}),
      ...(f.keyEnv ? { keyEnv: f.keyEnv } : {}),
    };
  }
  return {
    feeds: out,
    degraded,
    partialResults: degraded > 0,
  };
}

// ── Confidence: timeliness, relevance, accuracy (CySA+ OBJ 1.4) ─────────────

const LEVEL = { high: 3, medium: 2, low: 1 };
const lowest = (...lv) =>
  lv.reduce((a, b) => (LEVEL[b] < LEVEL[a] ? b : a), 'high');

/**
 * How far to trust and act on one ARSENAL entry, on the three dimensions
 * analysts use: is it current, does it apply to me, is the source reliable?
 *   action: act (all high) | monitor (any medium) | file (any low)
 * `region` is the active country filter (null = world, so relevance is medium:
 * nothing has tailored it to you yet).
 */
export function assessConfidence(
  entry,
  { now = Date.now(), region = null, stack = null } = {},
) {
  // Timeliness: when did our sensors last see it?
  const age = daysAgo(entry?.honeypot?.lastSeen, now);
  const timeliness = {
    level:
      age === null ? 'low' : age <= 2 ? 'high' : age <= 7 ? 'medium' : 'low',
    ageDays: age,
    basis:
      'Days since the last honeypot hit (IOC-level intelligence ages fast).',
  };

  // Relevance: does it touch the selected region or the user's stack?
  const vendor = String(entry?.vendor || '').toLowerCase();
  const product = String(entry?.product || '').toLowerCase();
  const name = String(entry?.name || '').toLowerCase();
  const stackHit = Array.isArray(stack)
    ? stack.some((s) => {
        const k = String(s || '')
          .toLowerCase()
          .trim();
        return (
          k && (vendor.includes(k) || product.includes(k) || name.includes(k))
        );
      })
    : false;
  const inRegion =
    Array.isArray(region) && region.length > 0 && entry?.shooters > 0;
  const relevance = {
    level: stackHit ? 'high' : inRegion ? 'high' : 'medium',
    basis: stackHit
      ? 'Matches a vendor or product in your stack.'
      : inRegion
        ? 'Seen firing from the selected region.'
        : 'World-wide view; pick a region or add your stack to tailor it.',
  };

  // Accuracy: how many independent sources agree it is being exploited?
  const sources = [];
  if (entry?.shooters > 0) sources.push({ id: 'honeypot', class: 'observed' });
  if (entry?.kev?.listed) sources.push({ id: 'kev', class: 'confirmed' });
  if (entry?.vulncheck?.listed)
    sources.push({ id: 'vulncheck', class: 'reported' });
  const strong = sources.filter((x) => x.class !== 'reported').length;
  const accuracy = {
    level: strong >= 2 ? 'high' : strong === 1 ? 'medium' : 'low',
    corroboration: sources.length,
    sources: sources.map((x) => x.id),
    basis:
      'Independent sources agreeing on exploitation; reported claims count less than observed or confirmed ones.',
  };

  const overall = lowest(timeliness.level, relevance.level, accuracy.level);
  return {
    timeliness,
    relevance,
    accuracy,
    overall,
    action:
      overall === 'high' ? 'act' : overall === 'medium' ? 'monitor' : 'file',
  };
}

// ── Prioritization: the five CySA+ OBJ 2.3 criteria + severity × likelihood ──

const EPSS_LIKELY = 0.1; // common practice threshold for accelerated patching
const CVSS_SEVERE = 7;

/**
 * Five criteria side by side, never blended into one number:
 * exploitability, active exploitation, asset value, impact, patch availability.
 * Plus the CVSS (severity) × EPSS (likelihood) quadrant.
 */
export function prioritization(entry) {
  const rec = entry?.cveRecord || null;
  const cvss = rec?.cvss || null;
  const ssvc = rec?.ssvc || null;

  let exploitability = {
    level: 'unknown',
    basis: 'No CVSS vector on record yet.',
  };
  if (cvss) {
    const net = cvss.attackVector === 'N';
    const easy =
      net && cvss.privilegesRequired === 'N' && cvss.userInteraction === 'N';
    exploitability = {
      level: easy ? 'high' : net ? 'medium' : 'low',
      vector: cvss.vector,
      automatable: ssvc?.automatable || null,
      basis: easy
        ? 'Network, no privileges, no user interaction (AV:N/PR:N/UI:N).'
        : net
          ? 'Reachable over the network, but needs privileges or a user action.'
          : 'Needs local, adjacent or physical access.',
    };
  }

  const activeSources = [];
  if (entry?.shooters > 0) activeSources.push('honeypot (observed)');
  if (entry?.kev?.listed) activeSources.push('CISA KEV (confirmed)');
  if (ssvc?.exploitation === 'active') activeSources.push('CISA SSVC: active');
  const activeExploitation = {
    level: activeSources.length
      ? 'yes'
      : ssvc?.exploitation === 'poc'
        ? 'poc'
        : 'not_seen',
    sources: activeSources,
  };

  const impact = cvss
    ? {
        level:
          cvss.score >= 9
            ? 'critical'
            : cvss.score >= 7
              ? 'high'
              : cvss.score >= 4
                ? 'medium'
                : 'low',
        cvss: cvss.score,
        severity: cvss.severity,
        cia: cvss.impact,
        technicalImpact: ssvc?.technicalImpact || null,
      }
    : { level: 'unknown', technicalImpact: ssvc?.technicalImpact || null };

  const patch = {
    state: rec ? rec.patch : 'unknown',
    source: rec ? 'CVE record (affected versions)' : null,
  };

  const sev = cvss?.score;
  const lik = entry?.epss?.score;
  let quadrant = 'unscored';
  if (Number.isFinite(sev) && Number.isFinite(lik)) {
    const s = sev >= CVSS_SEVERE;
    const l = lik >= EPSS_LIKELY;
    quadrant =
      s && l
        ? 'severe_and_likely'
        : s
          ? 'severe_but_unlikely'
          : l
            ? 'likely_but_moderate'
            : 'moderate_and_unlikely';
  }

  return {
    exploitability,
    activeExploitation,
    assetValue: {
      level: 'not_applicable',
      basis: 'Depends on your own systems; V.E.N.O.M has no asset inventory.',
    },
    impact,
    patch,
    severityLikelihood: {
      quadrant,
      severity: Number.isFinite(sev) ? sev : null,
      likelihood: Number.isFinite(lik) ? lik : null,
      thresholds: { cvss: CVSS_SEVERE, epss: EPSS_LIKELY },
      basis:
        'CVSS measures severity; EPSS estimates the chance of exploitation in the next 30 days. Neither is risk on its own.',
    },
  };
}
