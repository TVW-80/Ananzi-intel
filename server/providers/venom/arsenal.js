/**
 * V.E.N.O.M — ARSENAL: the attacker's weapons rack.
 *
 * "Which exploits are attackers actually firing this week, how dangerous are
 * they, and how fast did they get armed?" Built ONLY from feeds Ananzi already
 * pulls:
 *
 *   OffSeq Mirage   honeypot-verified attackers + the CVEs each one fired (7-day window)
 *   CISA KEV        exploited-in-the-wild catalog: date added, ransomware use
 *   VulnCheck KEV   superset of KEV: earlier exploitation dates, ransomware use (key-gated)
 *   FIRST EPSS      probability of exploitation in the next 30 days
 *   GitHub search   public proof-of-concept repos named after the CVE (reference only)
 *   GitHub GHSA     advisory publish date ≈ public disclosure
 *
 * Pure: no network, no clock (callers pass `now`). Honest by construction —
 * every field says where it came from, and a source that wasn't checked is
 * "unknown", never "no".
 */

const CVE_RE = /^CVE-\d{4}-\d{4,7}$/;
const DAY_MS = 86_400_000;
const str = (v) => (v === null || v === undefined ? '' : String(v).trim());
const isoDay = (s) =>
  /^\d{4}-\d{2}-\d{2}/.test(str(s)) ? str(s).slice(0, 10) : '';
const dayMs = (d) => (d ? Date.parse(`${d}T00:00:00Z`) : NaN);

/** CISA KEV payload → Map(CVE → { dateAdded, name, vendor, product, ransomware }). Whole catalog, unsorted. */
export function kevIndex(payload) {
  const m = new Map();
  for (const v of Array.isArray(payload?.vulnerabilities)
    ? payload.vulnerabilities
    : []) {
    const cve = str(v?.cveID).toUpperCase();
    if (!CVE_RE.test(cve)) continue;
    m.set(cve, {
      dateAdded: isoDay(v.dateAdded),
      name: str(v.vulnerabilityName),
      vendor: str(v.vendorProject),
      product: str(v.product),
      ransomware: str(v.knownRansomwareCampaignUse).toLowerCase() === 'known',
    });
  }
  return m;
}

/** normalizeVulncheckKev rows → Map(CVE → row). */
export function vulncheckIndex(rows) {
  const m = new Map();
  for (const r of Array.isArray(rows) ? rows : [])
    if (CVE_RE.test(str(r?.cve))) m.set(r.cve, r);
  return m;
}

/**
 * GitHub repository search for one CVE → PoC summary. `checked:false` means the
 * search wasn't run (rate limit, error) — the UI must say "unknown", not "none".
 */
export function pocFromSearch(cve, payload) {
  const want = str(cve).toUpperCase();
  if (!CVE_RE.test(want))
    return { checked: false, count: 0, firstCreated: '', top: [] };
  // GitHub search is fuzzy: keep exact-CVE matches only (CVE-2024-3400 must not match CVE-2024-34001).
  const exact = new RegExp(`${want}(?!\\d)`);
  const repos = [];
  for (const r of Array.isArray(payload?.items) ? payload.items : []) {
    const hay = `${str(r?.name)} ${str(r?.description)}`.toUpperCase();
    if (!exact.test(hay)) continue;
    if (r?.fork) continue;
    repos.push({
      repo: str(r.full_name),
      created: isoDay(r.created_at),
      stars: Number(r.stargazers_count) || 0,
      url: str(r.html_url),
    });
  }
  repos.sort((a, b) => a.created.localeCompare(b.created));
  return {
    checked: true,
    count: repos.length,
    firstCreated: repos[0]?.created || '',
    top: [...repos].sort((a, b) => b.stars - a.stars).slice(0, 3),
  };
}

/** GitHub Security Advisories (filtered by cve_id) → earliest published day, or ''. */
export function disclosureFromGhsa(payload) {
  const days = (Array.isArray(payload) ? payload : [])
    .map((a) => isoDay(a?.published_at))
    .filter(Boolean)
    .sort();
  return days[0] || '';
}

/**
 * Mirage attacker rows (parseMirage output) → per-CVE firing stats.
 * @returns {Map<string, {shooters:Set<string>, hits:number, countries:Map, asns:Map, services:Map, techniques:Map, firstSeen:string, lastSeen:string}>}
 */
export function firingByCve(mirage) {
  const by = new Map();
  for (const a of Array.isArray(mirage) ? mirage : []) {
    for (const cve of Array.isArray(a?.cves) ? a.cves : []) {
      if (!CVE_RE.test(cve)) continue;
      let e = by.get(cve);
      if (!e)
        by.set(
          cve,
          (e = {
            shooters: new Set(),
            hits: 0,
            countries: new Map(),
            asns: new Map(),
            services: new Map(),
            techniques: new Map(),
            firstSeen: '',
            lastSeen: '',
          }),
        );
      if (e.shooters.has(a.ip)) continue;
      e.shooters.add(a.ip);
      e.hits += Number(a.hits) || 0;
      bump(e.countries, a.country || '??');
      if (a.asn) bump(e.asns, `AS${a.asn}${a.asOrg ? ` ${a.asOrg}` : ''}`);
      for (const s of str(a.services)
        .split(/[;,\s]+/)
        .filter(Boolean))
        bump(e.services, s.toLowerCase());
      for (const t of Array.isArray(a.attack) ? a.attack : [])
        bump(e.techniques, t);
      const f = str(a.firstSeen),
        l = str(a.lastSeen);
      if (f && (!e.firstSeen || f < e.firstSeen)) e.firstSeen = f;
      if (l && l > e.lastSeen) e.lastSeen = l;
    }
  }
  return by;
}

function bump(m, k) {
  m.set(k, (m.get(k) || 0) + 1);
}
const top = (m, n) =>
  [...m.entries()]
    .sort((a, b) => b[1] - a[1] || String(a[0]).localeCompare(String(b[0])))
    .slice(0, n)
    .map(([key, count]) => ({ key, count }));

/**
 * The weaponization clock for one CVE: every dated milestone we actually have,
 * in order, with days since disclosure (or since the earliest known milestone
 * when disclosure is unknown). Missing milestones are listed, not invented.
 */
export function weaponizationClock({
  disclosed = '',
  pocFirst = '',
  kevAdded = '',
  vulncheckAdded = '',
  honeypotFirst = '',
  pocChecked = false,
} = {}) {
  const raw = [
    ['disclosed', 'Publicly disclosed', 'GitHub Security Advisory', disclosed],
    ['poc', 'First public PoC repo', 'GitHub search', pocFirst],
    ['vulncheck', 'Exploitation reported', 'VulnCheck KEV', vulncheckAdded],
    ['kev', 'Added to CISA KEV', 'CISA KEV', kevAdded],
    [
      'honeypot',
      'Seen firing at honeypots',
      'OffSeq Mirage (7-day window)',
      isoDay(honeypotFirst),
    ],
  ];
  const known = raw
    .filter(([, , , d]) => isoDay(d))
    .map(([id, label, source, d]) => ({ id, label, source, date: isoDay(d) }));
  known.sort(
    (a, b) =>
      a.date.localeCompare(b.date) ||
      raw.findIndex((r) => r[0] === a.id) - raw.findIndex((r) => r[0] === b.id),
  );
  const anchor = known.find((s) => s.id === 'disclosed') || known[0];
  const steps = known.map((s) => ({
    ...s,
    day: anchor ? Math.round((dayMs(s.date) - dayMs(anchor.date)) / DAY_MS) : 0,
  }));
  const unknown = raw
    .filter(([id, , , d]) => !isoDay(d) && !(id === 'poc' && pocChecked))
    .map(([id, label, source]) => ({ id, label, source }));
  const noPoc = pocChecked && !pocFirst;
  const pocStep = steps.find((s) => s.id === 'poc');
  const disc = steps.find((s) => s.id === 'disclosed');
  return {
    anchor: anchor ? { id: anchor.id, date: anchor.date } : null,
    steps,
    unknown,
    noPublicPoc: noPoc,
    // headline durations, only when both ends are known
    daysToPoc: disc && pocStep ? pocStep.day : null,
    daysToHoneypot:
      disc && steps.find((s) => s.id === 'honeypot')
        ? steps.find((s) => s.id === 'honeypot').day
        : null,
    // the honeypot step is bounded by Mirage's rolling window, so it is "no later than"
    honeypotIsWindowBound: steps.some((s) => s.id === 'honeypot'),
  };
}

/**
 * Build the ARSENAL: one entry per CVE seen fired at honeypots, enriched and
 * ranked. Ranking is transparent: shooters (distinct attacker IPs) first, then
 * total hits. Flags (KEV, ransomware, EPSS, PoC) are shown, never folded into a
 * hidden score.
 */
export function buildArsenal({
  mirage = [],
  kev = new Map(),
  vulncheck = new Map(),
  epss = new Map(),
  poc = new Map(),
  disclosure = new Map(),
  limit = 40,
} = {}) {
  const firing = firingByCve(mirage);
  const out = [];
  for (const [cve, f] of firing) {
    const k = kev.get(cve) || null;
    const vc = vulncheck.get(cve) || null;
    const e = epss.get(cve) || null;
    const p = poc.get(cve) || {
      checked: false,
      count: 0,
      firstCreated: '',
      top: [],
    };
    const disclosed = disclosure.get(cve) || '';
    out.push({
      cve,
      name: k?.name || vc?.name || '',
      vendor: k?.vendor || vc?.vendor || '',
      product: k?.product || vc?.product || '',
      shooters: f.shooters.size,
      hits: f.hits,
      countries: top(f.countries, 8),
      asns: top(f.asns, 5),
      services: top(f.services, 5),
      techniques: top(f.techniques, 6),
      honeypot: {
        firstSeen: f.firstSeen,
        lastSeen: f.lastSeen,
        source: 'OffSeq Mirage (CC BY 4.0)',
      },
      kev: k
        ? { listed: true, dateAdded: k.dateAdded, ransomware: k.ransomware }
        : { listed: false },
      vulncheck: vc
        ? { listed: true, dateAdded: vc.dateAdded, ransomware: vc.ransomware }
        : null,
      ransomware: Boolean(k?.ransomware || vc?.ransomware),
      epss: e ? { score: e.epss, percentile: e.percentile } : null,
      poc: p,
      clock: weaponizationClock({
        disclosed,
        pocFirst: p.firstCreated,
        pocChecked: p.checked,
        kevAdded: k?.dateAdded || '',
        vulncheckAdded: vc?.dateAdded || '',
        honeypotFirst: f.firstSeen,
      }),
    });
  }
  out.sort(
    (a, b) =>
      b.shooters - a.shooters || b.hits - a.hits || a.cve.localeCompare(b.cve),
  );
  return out.slice(0, limit);
}

/** Region filter: keep only shooters from the given ISO2 countries (shooter counts become per-region). */
export function filterArsenalByCountries(mirage, countries) {
  const want = new Set([...countries].map((c) => str(c).toUpperCase()));
  return (Array.isArray(mirage) ? mirage : []).filter((a) =>
    want.has(str(a?.country).toUpperCase()),
  );
}

/** Headline counters for the HUD. */
export function arsenalSummary(entries, { now, mirage = [] } = {}) {
  const list = Array.isArray(entries) ? entries : [];
  const recentCutoff = Number.isFinite(now)
    ? new Date(now - 7 * DAY_MS).toISOString().slice(0, 10)
    : '';
  return {
    cvesInUse: list.length,
    kevInUse: list.filter((e) => e.kev.listed).length,
    ransomwareInUse: list.filter((e) => e.ransomware).length,
    withPublicPoc: list.filter((e) => e.poc.checked && e.poc.count > 0).length,
    newlyArmed: recentCutoff
      ? list.filter(
          (e) => e.poc.firstCreated && e.poc.firstCreated >= recentCutoff,
        ).length
      : null,
    // distinct attacker IPs that fired at least one CVE (exploit shooters, not all scanners)
    shooters: new Set(
      (Array.isArray(mirage) ? mirage : [])
        .filter((a) => a?.cves?.length)
        .map((a) => a.ip),
    ).size,
  };
}
