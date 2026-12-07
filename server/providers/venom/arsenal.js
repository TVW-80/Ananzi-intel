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
 * when disclosure is unknown). Nothing is invented:
 *   steps    dated milestones
 *   undated  present in a source, but its date isn't known yet (e.g. commit lookup pending)
 *   absent   checked, and the source has no entry ("no Metasploit module as of today")
 *   unknown  not checked (source unavailable / not yet looked up)
 */
export const CLOCK_MILESTONES = Object.freeze([
  ['disclosed', 'Publicly disclosed', 'GitHub Security Advisory'],
  ['poc', 'First public PoC repo', 'GitHub search'],
  ['exploitdb', 'Exploit-DB entry published', 'Exploit-DB'],
  [
    'nuclei',
    'Nuclei template landed (mass scanning)',
    'ProjectDiscovery nuclei-templates',
  ],
  [
    'metasploit',
    'Metasploit module added (point-and-click)',
    'Rapid7 metasploit-framework',
  ],
  ['vulncheck', 'Exploitation reported', 'VulnCheck KEV'],
  ['kev', 'Added to CISA KEV', 'CISA KEV'],
  ['honeypot', 'Seen firing at honeypots', 'OffSeq Mirage (7-day window)'],
]);

/** A milestone input: a date string (legacy) or { status: 'present'|'absent'|'unknown', date }. */
function milestone(v, checkedFlag) {
  if (v && typeof v === 'object')
    return { status: v.status || 'unknown', date: isoDay(v.date) };
  const d = isoDay(v);
  if (d) return { status: 'present', date: d };
  return { status: checkedFlag ? 'absent' : 'unknown', date: '' };
}

export function weaponizationClock({
  disclosed = '',
  pocFirst = '',
  pocChecked = false,
  exploitdb,
  nuclei,
  metasploit,
  kevAdded = '',
  vulncheckAdded = '',
  honeypotFirst = '',
} = {}) {
  const inputs = {
    disclosed: milestone(disclosed, false),
    poc: milestone(pocFirst, pocChecked),
    exploitdb: milestone(exploitdb, false),
    nuclei: milestone(nuclei, false),
    metasploit: milestone(metasploit, false),
    vulncheck: milestone(vulncheckAdded, false),
    kev: milestone(kevAdded, false),
    honeypot: milestone(honeypotFirst, false),
  };
  const order = (id) => CLOCK_MILESTONES.findIndex((m) => m[0] === id);
  const known = [];
  const undated = [];
  const absent = [];
  const unknown = [];
  for (const [id, label, source] of CLOCK_MILESTONES) {
    const m = inputs[id];
    if (m.date) known.push({ id, label, source, date: m.date });
    else if (m.status === 'present') undated.push({ id, label, source });
    else if (m.status === 'absent') absent.push({ id, label, source });
    else unknown.push({ id, label, source });
  }
  known.sort(
    (a, b) => a.date.localeCompare(b.date) || order(a.id) - order(b.id),
  );
  const anchor = known.find((s) => s.id === 'disclosed') || known[0];
  const steps = known.map((s) => ({
    ...s,
    day: anchor ? Math.round((dayMs(s.date) - dayMs(anchor.date)) / DAY_MS) : 0,
  }));
  const disc = steps.find((s) => s.id === 'disclosed');
  const dayOf = (id) =>
    disc && steps.find((s) => s.id === id)
      ? steps.find((s) => s.id === id).day
      : null;
  return {
    anchor: anchor ? { id: anchor.id, date: anchor.date } : null,
    steps,
    undated,
    absent,
    unknown,
    noPublicPoc: inputs.poc.status === 'absent',
    daysToPoc: dayOf('poc'),
    daysToNuclei: dayOf('nuclei'),
    daysToMetasploit: dayOf('metasploit'),
    daysToHoneypot: dayOf('honeypot'),
    // Nuclei landed → honeypot hits: a LEAD (temporal coincidence), not proof of cause.
    nucleiToHoneypotDays:
      inputs.nuclei.date && inputs.honeypot.date
        ? Math.round(
            (dayMs(inputs.honeypot.date) - dayMs(inputs.nuclei.date)) / DAY_MS,
          )
        : null,
    // the honeypot step is bounded by Mirage's rolling window, so it is "no later than"
    honeypotIsWindowBound: steps.some((s) => s.id === 'honeypot'),
  };
}

// ── Milestone sources: Exploit-DB, Nuclei, Metasploit (pure parsers) ─────────

/** RFC 4180 CSV → array of rows (quoted fields, "" escapes, newlines inside quotes). */
export function parseCsv(text) {
  const rows = [];
  let row = [];
  let field = '';
  let q = false;
  const s = String(text ?? '');
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (q) {
      if (c === '"') {
        if (s[i + 1] === '"') {
          field += '"';
          i++;
        } else q = false;
      } else field += c;
    } else if (c === '"') q = true;
    else if (c === ',') {
      row.push(field);
      field = '';
    } else if (c === '\n' || c === '\r') {
      if (c === '\r' && s[i + 1] === '\n') i++;
      row.push(field);
      field = '';
      if (row.length > 1 || row[0] !== '') rows.push(row);
      row = [];
    } else field += c;
  }
  if (field !== '' || row.length) {
    row.push(field);
    rows.push(row);
  }
  return rows;
}

const cvesIn = (text) => [
  ...new Set(
    String(text ?? '')
      .toUpperCase()
      .match(/CVE-\d{4}-\d{4,7}/g) || [],
  ),
];

/**
 * Exploit-DB files_exploits.csv → Map(CVE → { date, count, items }). Columns are
 * located by header name (id, description, date_published, type, platform,
 * verified, codes), so a reordered upstream file still parses.
 */
export function exploitdbIndex(csvText) {
  const rows = parseCsv(csvText);
  const m = new Map();
  if (!rows.length) return m;
  const h = rows[0].map((x) => x.trim().toLowerCase());
  const col = (name) => h.indexOf(name);
  const ci = {
    id: col('id'),
    desc: col('description'),
    date: col('date_published'),
    type: col('type'),
    platform: col('platform'),
    verified: col('verified'),
    codes: col('codes'),
  };
  if (ci.codes < 0 || ci.id < 0) return m; // unknown layout: report nothing rather than guess
  for (const r of rows.slice(1)) {
    for (const cve of cvesIn(r[ci.codes])) {
      const item = {
        id: str(r[ci.id]),
        description: str(r[ci.desc]),
        date: isoDay(r[ci.date]),
        type: str(r[ci.type]),
        platform: str(r[ci.platform]),
        verified: str(r[ci.verified]) === '1',
        url: `https://www.exploit-db.com/exploits/${str(r[ci.id])}`,
      };
      const e = m.get(cve) || { date: '', count: 0, items: [] };
      e.count += 1;
      if (item.date && (!e.date || item.date < e.date)) e.date = item.date;
      if (e.items.length < 3) e.items.push(item);
      m.set(cve, e);
    }
  }
  return m;
}

/** nuclei-templates cves.json (JSON lines) → Map(CVE → { name, severity, path }). No dates in this file. */
export function nucleiIndex(text) {
  const m = new Map();
  for (const line of String(text ?? '').split(/\r?\n/)) {
    if (!line.trim()) continue;
    let j;
    try {
      j = JSON.parse(line);
    } catch {
      continue;
    }
    const cve = str(j?.ID).toUpperCase();
    if (!CVE_RE.test(cve) || m.has(cve)) continue;
    m.set(cve, {
      name: str(j?.Info?.Name),
      severity: str(j?.Info?.Severity).toLowerCase(),
      path: str(j?.file_path),
    });
  }
  return m;
}

const MSF_RANKS = Object.freeze({
  600: 'excellent',
  500: 'great',
  400: 'good',
  300: 'normal',
  200: 'average',
  100: 'low',
  0: 'manual',
});

/** metasploit-framework db/modules_metadata_base.json → Map(CVE → modules[]). Exploits first. */
export function metasploitIndex(json) {
  const m = new Map();
  for (const mod of Object.values(
    json && typeof json === 'object' ? json : {},
  )) {
    const refs = Array.isArray(mod?.references) ? mod.references : [];
    for (const cve of cvesIn(
      refs.filter((r) => /^CVE-/i.test(str(r))).join(' '),
    )) {
      const list = m.get(cve) || [];
      list.push({
        fullname: str(mod.fullname),
        name: str(mod.name),
        type: str(mod.type),
        rank: MSF_RANKS[mod.rank] || '',
        path: str(mod.path).replace(/^\//, ''),
        check: Boolean(mod.check),
      });
      m.set(cve, list);
    }
  }
  for (const list of m.values())
    list.sort(
      (a, b) =>
        (a.type === 'exploit' ? 0 : 1) - (b.type === 'exploit' ? 0 : 1) ||
        a.fullname.localeCompare(b.fullname),
    );
  return m;
}

/** GitHub commits?path=… (newest first) → day the file was first committed, or ''. */
export function firstCommitDate(payload) {
  const days = (Array.isArray(payload) ? payload : [])
    .map((c) => isoDay(c?.commit?.author?.date || c?.commit?.committer?.date))
    .filter(Boolean)
    .sort();
  return days[0] || '';
}

/**
 * One milestone source's view of a CVE: { status, date, ... }.
 *   index === null      → source not loaded → 'unknown'
 *   CVE not in index    → 'absent'
 *   CVE in index        → 'present' (date from the index, or a commit lookup, or '' = undated)
 */
export function milestoneFor(index, cve, { dates = new Map() } = {}) {
  if (!(index instanceof Map)) return { status: 'unknown', date: '' };
  const hit = index.get(cve);
  if (!hit) return { status: 'absent', date: '' };
  const date = isoDay(hit.date) || isoDay(dates.get(cve)) || '';
  return { status: 'present', date, detail: hit };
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
  exploitdb = null,
  nuclei = null,
  metasploit = null,
  nucleiDates = new Map(),
  metasploitDates = new Map(),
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
    const edb = milestoneFor(exploitdb, cve);
    const nuc = milestoneFor(nuclei, cve, { dates: nucleiDates });
    const msf = milestoneFor(metasploit, cve, { dates: metasploitDates });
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
      exploitdb: {
        status: edb.status,
        date: edb.date,
        count: edb.detail?.count || 0,
        items: edb.detail?.items || [],
      },
      nuclei: {
        status: nuc.status,
        date: nuc.date,
        severity: nuc.detail?.severity || '',
        path: nuc.detail?.path || '',
      },
      metasploit: {
        status: msf.status,
        date: msf.date,
        modules: Array.isArray(msf.detail) ? msf.detail.slice(0, 4) : [],
      },
      armed: nuc.status === 'present' || msf.status === 'present',
      clock: weaponizationClock({
        disclosed,
        pocFirst: p.firstCreated,
        pocChecked: p.checked,
        exploitdb: edb,
        nuclei: nuc,
        metasploit: msf,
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
    withExploitDb: list.filter((e) => e.exploitdb?.status === 'present').length,
    withNucleiTemplate: list.filter((e) => e.nuclei?.status === 'present')
      .length,
    withMetasploitModule: list.filter((e) => e.metasploit?.status === 'present')
      .length,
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
