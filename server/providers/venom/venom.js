/**
 * V.E.N.O.M server: GET /api/venom/arsenal[?countries=US,CA]
 *
 * Fetches the feeds ARSENAL needs (the same public sources the F.A.N.G.S attack
 * map already uses), caches each one on its own clock, and serves the pure
 * buildArsenal() result. Honest degradation: every source fails independently;
 * a failed source keeps its last good data ("stale") or is reported "unknown" —
 * it never blanks the panel and never turns into a false "no".
 *
 * Keys (all optional): VULNCHECK_API_KEY (expanded KEV), GITHUB_TOKEN (more
 * PoC/advisory lookups per hour). Without them ARSENAL still works.
 */
import {
  URLS,
  parseMirage,
  normalizeVulncheckKev,
  normalizeEpss,
  parseFeodoIps,
  parseSslbl,
  parseC2Intel,
  normalizeThreatFox,
} from '../anansi/attack-sources.js';
import { buildC2Dossiers } from './c2.js';
import { buildVenomGlobe } from './globe.js';
import { createIpGeo } from '../anansi/ip-geo.js';
import {
  kevIndex,
  vulncheckIndex,
  pocFromSearch,
  disclosureFromGhsa,
  buildArsenal,
  filterArsenalByCountries,
  arsenalSummary,
  exploitdbIndex,
  nucleiIndex,
  metasploitIndex,
  firstCommitDate,
  CLOCK_MILESTONES,
} from './arsenal.js';
import {
  SCHEMA_VERSION,
  buildTimeline,
  whyHot,
  signalStack,
  providerHealth,
  assessConfidence,
  prioritization,
} from './evidence.js';
import { cveRecordUrl, parseCveRecord } from './cve-record.js';
import {
  buildScannerIndex,
  splitScanners,
  gitSparseLists,
} from './scanner-lists.js';
import {
  ATTACK_URL,
  PYRAMID_OF_PAIN,
  compactAttack,
  heatMap,
  huntStarter,
} from './attack-catalog.js';
import {
  CSAF_BASE,
  parseCsafChanges,
  parseCsafAdvisory,
  icsCveIndex,
  sectorTally,
  icsHoneypot,
} from './ics.js';
import { createArsenalHistory } from './history.js';
import { parseAddLog, gitRepoHistory } from './repo-history.js';
import fs from 'node:fs';
import nodePath from 'node:path';

const USER_AGENT = 'Ananzi-VENOM/0.1 (+https://github.com/TVW-80/Ananzi-intel)';
const TIMEOUT_MS = 15_000;
const HOUR = 3_600_000;
const TTL = Object.freeze({
  snapshot: 10 * 60_000,
  mirage: HOUR,
  kev: 6 * HOUR,
  vulncheck: 6 * HOUR,
  epss: 24 * HOUR,
  poc: 24 * HOUR,
  ghsa: 7 * 24 * HOUR,
  exploitdb: 24 * HOUR,
  nuclei: 24 * HOUR,
  metasploit: 24 * HOUR,
  // a file's first-commit date never changes once known
  nucleiDate: 30 * 24 * HOUR,
  cverecord: 7 * 24 * HOUR,
  attack: 7 * 24 * HOUR,
  icsChanges: 6 * HOUR,
  c2: HOUR,
  metasploitDate: 30 * 24 * HOUR,
});
// GitHub's unauthenticated search allows ~10 requests/minute: look up a few
// CVEs per refresh and let the cache fill over time (unchecked = "unknown").
const LOOKUPS_PER_REFRESH = Object.freeze({ keyless: 6, token: 20 });
// GitHub's keyless core API is 60 requests/hour, shared by advisories + both
// commit-date lookups: 3 each per 10-minute refresh stays under it.
const CORE_LOOKUPS_PER_REFRESH = Object.freeze({ keyless: 3, token: 20 });

// Milestone sources (all public, keyless). Exploit-DB's canonical archive is on GitLab.
export const MILESTONE_URLS = Object.freeze({
  exploitdb:
    'https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv',
  nuclei:
    'https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/cves.json',
  metasploit:
    'https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json',
});
const commitsUrl = (repo, path) =>
  `https://api.github.com/repos/${repo}/commits?path=${encodeURIComponent(path)}&per_page=100`;

export const VENOM_FEEDS = Object.freeze({
  mirage: 'OffSeq Mirage honeypot (CC BY 4.0)',
  kev: 'CISA KEV',
  vulncheck: 'VulnCheck KEV',
  epss: 'FIRST EPSS',
  poc: 'GitHub PoC search',
  ghsa: 'GitHub Security Advisories',
  exploitdb: 'Exploit-DB',
  nuclei: 'ProjectDiscovery nuclei-templates',
  metasploit: 'Rapid7 Metasploit modules',
  cverecord: 'CVE List (CVSS, CISA SSVC, fixes)',
  ics: 'CISA ICS advisories (CSAF)',
  feodo: 'abuse.ch Feodo Tracker',
  sslbl: 'abuse.ch SSLBL',
  threatfox: 'abuse.ch ThreatFox',
  c2intel: 'C2IntelFeeds',
});

const ghSearchUrl = (cve) =>
  `https://api.github.com/search/repositories?q=${encodeURIComponent(`${cve} in:name,description`)}&sort=stars&order=desc&per_page=30`;
const ghsaUrl = (cve) =>
  `https://api.github.com/advisories?cve_id=${encodeURIComponent(cve)}&per_page=5`;

export function parseCountriesParam(raw) {
  const list = String(raw || '')
    .split(',')
    .map((c) => c.trim().toUpperCase())
    .filter((c) => /^[A-Z]{2}$/.test(c));
  return list.length ? [...new Set(list)].slice(0, 250) : null;
}

/** "Palo Alto, fortinet,ivanti" → ['palo alto','fortinet','ivanti'] (max 20, plain words only). */
export function parseStackParam(raw) {
  const list = String(raw || '')
    .split(',')
    .map((s) => s.trim().toLowerCase())
    .filter((s) => /^[a-z0-9][a-z0-9 ._-]{1,39}$/.test(s));
  return list.length ? [...new Set(list)].slice(0, 20) : null;
}

export function createVenomService({
  fetchImpl = (...a) => fetch(...a),
  envSource = process.env,
  clock = Date.now,
  history = null,
  nucleiHistory = null, // () => Promise<git log text>; null = per-CVE API lookups only
  scannerLists = null, // () => Promise<[{name, list}]>; null = no research-scanner filter
  icsCache = null, // { read: () => obj|null, write: (obj) => void } for CSAF advisories
  ipGeo = null, // { resolve(ips, errors) → Map(ip → {lat, lon, city, country}) }; null = built-in
  icsPerRefresh = 1000,
} = {}) {
  const env = (n) => String(envSource[n] || '').trim();
  const feeds = new Map(); // id -> { at, value, status, error }
  const perCve = {
    epss: new Map(),
    poc: new Map(),
    ghsa: new Map(),
    nucleiDate: new Map(),
    metasploitDate: new Map(),
    cverecord: new Map(),
  }; // CVE -> { at, value }
  // CISA ICS advisories: path → { updated, adv }, filled a batch per refresh
  const ics = new Map();
  try {
    const cached = icsCache?.read?.();
    for (const [path, v] of Object.entries(cached?.advisories || {}))
      if (v && v.adv) ics.set(path, v);
  } catch {
    /* a bad cache only means refetching */
  }
  // Public IP geolocation for C2 servers (GeoLite2 if configured, else ip-api's
  // keyless batch, cached 30 days). Placement only: nothing contacts the servers.
  const geo =
    ipGeo ||
    createIpGeo({
      getJson: (url, opts) =>
        opts?.method === 'POST'
          ? postJson(url, JSON.parse(opts.body))
          : getJson(url),
      env: envSource,
      clock,
    });
  let snapshot = null; // { at, base }
  let inflight = null;

  async function getText(url, headers = {}, timeoutMs = TIMEOUT_MS) {
    let res;
    try {
      res = await fetchImpl(url, {
        headers: { 'User-Agent': USER_AGENT, Accept: '*/*', ...headers },
        signal: AbortSignal.timeout(timeoutMs),
      });
    } catch (err) {
      throw new Error(
        `${new URL(url).host}: ${err?.cause?.code || err?.name || 'fetch failed'}`,
      );
    }
    if (!res.ok) throw new Error(`${new URL(url).host}: HTTP ${res.status}`);
    return res.text();
  }
  async function postJson(url, body, headers = {}) {
    const res = await fetchImpl(url, {
      method: 'POST',
      headers: {
        'User-Agent': USER_AGENT,
        'Content-Type': 'application/json',
        Accept: 'application/json',
        ...headers,
      },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
    if (!res.ok) throw new Error(`${new URL(url).host}: HTTP ${res.status}`);
    return JSON.parse(await res.text());
  }
  const getJson = async (url, headers) =>
    JSON.parse(await getText(url, headers));
  const ghHeaders = () => ({
    Accept: 'application/vnd.github+json',
    ...(env('GITHUB_TOKEN')
      ? { Authorization: `Bearer ${env('GITHUB_TOKEN')}` }
      : {}),
  });

  /** One whole-feed source on its own TTL; failures keep the last good value. */
  async function feed(id, ttl, load) {
    const prev = feeds.get(id);
    if (prev && prev.status === 'ok' && clock() - prev.at < ttl) return prev;
    const attempt = clock();
    try {
      const value = await load();
      if (value === undefined) {
        const next = {
          at: clock(),
          value: null,
          status: 'key-required',
          error: null,
          attempt,
          success: null,
        };
        feeds.set(id, next);
        return next;
      }
      const next = {
        at: clock(),
        value,
        status: 'ok',
        error: null,
        attempt,
        success: clock(),
      };
      feeds.set(id, next);
      return next;
    } catch (err) {
      const next = prev?.value
        ? { ...prev, status: 'stale', error: err.message, attempt }
        : {
            at: clock(),
            value: null,
            status: 'error',
            error: err.message,
            attempt,
            success: prev?.success || null,
          };
      feeds.set(id, next);
      return next;
    }
  }

  const fresh = (m, cve, ttl) => {
    const hit = m.get(cve);
    return hit && clock() - hit.at < ttl;
  };

  async function enrichEpss(cves) {
    const missing = cves.filter((c) => !fresh(perCve.epss, c, TTL.epss));
    for (let i = 0; i < missing.length; i += 40) {
      const chunk = missing.slice(i, i + 40);
      const m = normalizeEpss(await getJson(URLS.epss(chunk)));
      for (const c of chunk)
        perCve.epss.set(c, { at: clock(), value: m.get(c) || null });
    }
  }

  /** CVE List records from the raw GitHub mirror: no API budget, a few at a time. */
  async function enrichCveRecords(cves, max = 40) {
    const todo = cves
      .filter((c) => !fresh(perCve.cverecord, c, TTL.cverecord))
      .slice(0, max);
    const errors = [];
    for (let i = 0; i < todo.length; i += 8) {
      await Promise.all(
        todo.slice(i, i + 8).map(async (cve) => {
          const url = cveRecordUrl(cve);
          if (!url) return;
          try {
            perCve.cverecord.set(cve, {
              at: clock(),
              value: parseCveRecord(await getJson(url)),
            });
          } catch (err) {
            // 404 = not in the List mirror yet: remember "no record", retry next week
            if (/HTTP 404/.test(err.message))
              perCve.cverecord.set(cve, { at: clock(), value: null });
            else errors.push(err.message);
          }
        }),
      );
    }
    return errors;
  }

  /** Fetch new/changed ICS advisories from the last two calendar years. */
  async function refreshIcs(changes) {
    const since = new Date(clock()).getUTCFullYear() - 1;
    const todo = changes
      .filter((c) => Number(c.path.slice(0, 4)) >= since)
      .filter((c) => ics.get(c.path)?.updated !== c.updated)
      .slice(0, icsPerRefresh);
    const errors = [];
    for (let i = 0; i < todo.length; i += 8)
      await Promise.all(
        todo.slice(i, i + 8).map(async (c) => {
          try {
            const adv = parseCsafAdvisory(
              await getJson(`${CSAF_BASE}/${c.path}`),
            );
            if (adv) ics.set(c.path, { updated: c.updated, adv });
          } catch (err) {
            errors.push(err.message);
          }
        }),
      );
    // keep only the window
    for (const path of ics.keys())
      if (Number(path.slice(0, 4)) < since) ics.delete(path);
    if (todo.length && icsCache?.write) {
      try {
        icsCache.write({ advisories: Object.fromEntries(ics) });
      } catch {
        /* best effort */
      }
    }
    const pending = changes.filter(
      (c) =>
        Number(c.path.slice(0, 4)) >= since &&
        ics.get(c.path)?.updated !== c.updated,
    ).length;
    return { errors, pending };
  }

  async function enrichGithub(kind, cves, budget, load) {
    let used = 0;
    const errors = [];
    for (const cve of cves) {
      if (fresh(perCve[kind], cve, TTL[kind])) continue;
      if (used >= budget) break;
      used += 1;
      try {
        perCve[kind].set(cve, { at: clock(), value: await load(cve) });
      } catch (err) {
        errors.push(err.message);
        if (/HTTP (403|429)/.test(err.message)) break; // rate limited: stop, try next refresh
      }
    }
    return errors;
  }

  async function build() {
    const errors = [];
    const [
      mirage,
      kev,
      vulncheck,
      exploitdb,
      nuclei,
      metasploit,
      nucHist,
      scan,
      attack,
      icsChanges,
      feodo,
      sslbl,
      threatfox,
      c2intel,
    ] = await Promise.all([
      feed('mirage', TTL.mirage, async () =>
        parseMirage(await getText(URLS.mirage), { limit: 5000 }),
      ),
      feed('kev', TTL.kev, async () => kevIndex(await getJson(URLS.kev))),
      feed('vulncheck', TTL.vulncheck, async () => {
        const key = env('VULNCHECK_API_KEY');
        if (!key) return undefined;
        return vulncheckIndex(
          normalizeVulncheckKev(
            await getJson(URLS.vulncheckKev(2000), {
              Authorization: `Bearer ${key}`,
              Accept: 'application/json',
            }),
            2000,
          ),
        );
      }),
      feed('exploitdb', TTL.exploitdb, async () =>
        exploitdbIndex(await getText(MILESTONE_URLS.exploitdb)),
      ),
      feed('nuclei', TTL.nuclei, async () =>
        nucleiIndex(await getText(MILESTONE_URLS.nuclei)),
      ),
      feed('metasploit', TTL.metasploit, async () =>
        metasploitIndex(await getJson(MILESTONE_URLS.metasploit)),
      ),
      feed('nucleiHistory', TTL.nuclei, async () =>
        nucleiHistory ? parseAddLog(await nucleiHistory()) : undefined,
      ),
      feed('scanners', TTL.nuclei, async () =>
        scannerLists ? buildScannerIndex(await scannerLists()) : undefined,
      ),
      // ~55 MB once a week, compacted right away
      feed('attack', TTL.attack, async () =>
        compactAttack(JSON.parse(await getText(ATTACK_URL, {}, 120_000))),
      ),
      feed('icsChanges', TTL.icsChanges, async () =>
        parseCsafChanges(await getText(`${CSAF_BASE}/changes.csv`)),
      ),
      // C2 trackers for the Diamond Model dossiers (lists only; nothing is contacted)
      feed('feodo', TTL.c2, async () =>
        parseFeodoIps(await getJson(URLS.feodoIps)),
      ),
      feed('sslbl', TTL.c2, async () => {
        const key = env('ABUSECH_AUTH_KEY');
        return parseSslbl(
          await getText(URLS.sslbl, key ? { 'Auth-Key': key } : {}),
        );
      }),
      feed('threatfox', TTL.c2, async () => {
        const key = env('ABUSECH_AUTH_KEY');
        if (!key) return undefined;
        return normalizeThreatFox(
          await postJson(
            URLS.threatfox,
            { query: 'get_iocs', days: 1 },
            { 'Auth-Key': key },
          ),
        );
      }),
      feed('c2intel', TTL.c2, async () =>
        parseC2Intel(await getText(URLS.c2intel)),
      ),
    ]);
    for (const [id, f] of [
      ['feodo', feodo],
      ['sslbl', sslbl],
      ['threatfox', threatfox],
      ['c2intel', c2intel],
    ])
      if (f.error) errors.push(`${VENOM_FEEDS[id]}: ${f.error}`);
    const c2Ips = [
      ...new Set(
        [feodo, threatfox, c2intel]
          .flatMap((f) => f.value || [])
          .map((r) => r?.ip)
          .filter(Boolean),
      ),
    ];
    let c2Geo = new Map();
    try {
      c2Geo = await geo.resolve(c2Ips, errors);
    } catch (err) {
      errors.push(`ip-geo: ${err?.message || err}`);
    }
    let icsState = { errors: [], pending: 0 };
    if (Array.isArray(icsChanges.value))
      icsState = await refreshIcs(icsChanges.value);
    if (icsChanges.error)
      errors.push(`${VENOM_FEEDS.ics}: ${icsChanges.error}`);
    if (icsState.errors.length)
      errors.push(`${VENOM_FEEDS.ics}: ${icsState.errors[0]}`);
    if (attack.error) errors.push(`MITRE ATT&CK: ${attack.error}`);
    if (scan.error) errors.push(`research-scanner lists: ${scan.error}`);
    const nucleiHist =
      nucHist.value instanceof Map && nucHist.value.size ? nucHist.value : null;
    if (nucHist.error)
      errors.push(
        `${VENOM_FEEDS.nuclei} history (git): ${nucHist.error}; using per-CVE lookups`,
      );
    for (const [id, f] of [
      ['mirage', mirage],
      ['kev', kev],
      ['vulncheck', vulncheck],
      ['exploitdb', exploitdb],
      ['nuclei', nuclei],
      ['metasploit', metasploit],
    ])
      if (f.error) errors.push(`${VENOM_FEEDS[id]}: ${f.error}`);

    // Known research scanners are counted separately, not as attackers.
    const scanIdx = scan.value?.ranges?.length ? scan.value : null;
    const { attackers: rows, scanners: scannerRows } = splitScanners(
      mirage.value || [],
      scanIdx,
    );
    // Enrich the CVEs in the world-wide ranking first (most-fired first).
    const world = buildArsenal({ mirage: rows, limit: 200 });
    const ranked = world.map((e) => e.cve);
    // Only fresh honeypot data goes into history: a stale repeat is not a new day.
    if (history && mirage.status === 'ok' && rows.length) {
      try {
        history.record(world);
      } catch (err) {
        errors.push(`history: ${err.message}`);
      }
    }
    const budget = env('GITHUB_TOKEN')
      ? LOOKUPS_PER_REFRESH.token
      : LOOKUPS_PER_REFRESH.keyless;
    const coreBudget = env('GITHUB_TOKEN')
      ? CORE_LOOKUPS_PER_REFRESH.token
      : CORE_LOOKUPS_PER_REFRESH.keyless;
    const enrichStatus = {
      epss: 'ok',
      poc: 'ok',
      ghsa: 'ok',
      nucleiDate: 'ok',
      metasploitDate: 'ok',
      cverecord: 'ok',
    };
    try {
      await enrichEpss(ranked);
    } catch (err) {
      enrichStatus.epss = 'error';
      errors.push(`${VENOM_FEEDS.epss}: ${err.message}`);
    }
    const cveRecErrs = await enrichCveRecords(ranked);
    if (cveRecErrs.length) {
      enrichStatus.cverecord = 'partial';
      errors.push(`${VENOM_FEEDS.cverecord}: ${cveRecErrs[0]}`);
    }
    const pocErrs = await enrichGithub('poc', ranked, budget, async (cve) =>
      pocFromSearch(cve, await getJson(ghSearchUrl(cve), ghHeaders())),
    );
    const ghsaErrs = await enrichGithub(
      'ghsa',
      ranked,
      coreBudget,
      async (cve) =>
        disclosureFromGhsa(await getJson(ghsaUrl(cve), ghHeaders())),
    );
    if (pocErrs.length) {
      enrichStatus.poc = 'partial';
      errors.push(`${VENOM_FEEDS.poc}: ${pocErrs[0]}`);
    }
    if (ghsaErrs.length) {
      enrichStatus.ghsa = 'partial';
      errors.push(`${VENOM_FEEDS.ghsa}: ${ghsaErrs[0]}`);
    }
    // When did the Nuclei template / Metasploit module land? = its file's first commit.
    const nucleiIdx = nuclei.value instanceof Map ? nuclei.value : null;
    const msfIdx = metasploit.value instanceof Map ? metasploit.value : null;
    const nucleiErrs = nucleiIdx
      ? await enrichGithub(
          'nucleiDate',
          // git history covers almost everything; the API only fills the gaps
          ranked.filter((c) => nucleiIdx.has(c) && !nucleiHist?.has(c)),
          coreBudget,
          async (cve) =>
            firstCommitDate(
              await getJson(
                commitsUrl(
                  'projectdiscovery/nuclei-templates',
                  nucleiIdx.get(cve).path,
                ),
                ghHeaders(),
              ),
            ),
        )
      : [];
    const msfErrs = msfIdx
      ? await enrichGithub(
          'metasploitDate',
          ranked.filter((c) => msfIdx.get(c)?.[0]?.path),
          coreBudget,
          async (cve) =>
            firstCommitDate(
              await getJson(
                commitsUrl(
                  'rapid7/metasploit-framework',
                  msfIdx.get(cve)[0].path,
                ),
                ghHeaders(),
              ),
            ),
        )
      : [];
    if (nucleiErrs.length) {
      enrichStatus.nucleiDate = 'partial';
      errors.push(`${VENOM_FEEDS.nuclei} dates: ${nucleiErrs[0]}`);
    }
    if (msfErrs.length) {
      enrichStatus.metasploitDate = 'partial';
      errors.push(`${VENOM_FEEDS.metasploit} dates: ${msfErrs[0]}`);
    }

    const coverage = (m) => ranked.filter((c) => m.has(c)).length;
    const iso = (t) => (Number.isFinite(t) ? new Date(t).toISOString() : null);
    const times = (f) => ({
      lastSuccess: iso(f.success),
      lastAttempt: iso(f.attempt),
      error: f.error || null,
    });
    const feedStatus = {
      mirage: {
        label: VENOM_FEEDS.mirage,
        status: mirage.status,
        updatedAt: mirage.value ? new Date(mirage.at).toISOString() : null,
        ...times(mirage),
      },
      kev: { label: VENOM_FEEDS.kev, status: kev.status, ...times(kev) },
      vulncheck: {
        label: VENOM_FEEDS.vulncheck,
        status: vulncheck.status,
        keyEnv: 'VULNCHECK_API_KEY',
        ...times(vulncheck),
      },
      epss: {
        label: VENOM_FEEDS.epss,
        status: enrichStatus.epss,
        checked: coverage(perCve.epss),
        of: ranked.length,
      },
      poc: {
        label: VENOM_FEEDS.poc,
        status: enrichStatus.poc,
        checked: coverage(perCve.poc),
        of: ranked.length,
        keyEnv: 'GITHUB_TOKEN',
      },
      ghsa: {
        label: VENOM_FEEDS.ghsa,
        status: enrichStatus.ghsa,
        checked: coverage(perCve.ghsa),
        of: ranked.length,
      },
      cverecord: {
        label: VENOM_FEEDS.cverecord,
        status: enrichStatus.cverecord,
        checked: coverage(perCve.cverecord),
        of: ranked.length,
      },
      exploitdb: {
        label: VENOM_FEEDS.exploitdb,
        status: exploitdb.status,
        ...times(exploitdb),
      },
      nuclei: {
        label: VENOM_FEEDS.nuclei,
        status: nuclei.status,
        datesStatus: enrichStatus.nucleiDate,
        historyStatus: nucHist.status,
        historyDated: nucleiHist ? nucleiHist.size : 0,
        ...times(nuclei),
        dated: nucleiIdx
          ? ranked.filter(
              (c) =>
                nucleiIdx.has(c) &&
                (nucleiHist?.has(c) || perCve.nucleiDate.has(c)),
            ).length
          : 0,
        present: nucleiIdx ? ranked.filter((c) => nucleiIdx.has(c)).length : 0,
      },
      metasploit: {
        label: VENOM_FEEDS.metasploit,
        status: metasploit.status,
        datesStatus: enrichStatus.metasploitDate,
        ...times(metasploit),
        dated: msfIdx
          ? ranked.filter((c) => msfIdx.has(c) && perCve.metasploitDate.has(c))
              .length
          : 0,
        present: msfIdx ? ranked.filter((c) => msfIdx.has(c)).length : 0,
      },
    };
    return {
      at: clock(),
      rows,
      kev: kev.value || new Map(),
      vulncheck: vulncheck.value || new Map(),
      exploitdb: exploitdb.value instanceof Map ? exploitdb.value : null,
      nuclei: nucleiIdx,
      metasploit: msfIdx,
      nucleiHist,
      scannerRows,
      attack: attack.value?.techniques?.size ? attack.value : null,
      icsAdvisories: [...ics.values()].map((v) => v.adv),
      c2Geo,
      c2: {
        feodo: feodo.value || [],
        sslbl: sslbl.value || [],
        threatfox: threatfox.value || [],
        c2intel: c2intel.value || [],
        status: Object.fromEntries(
          [
            ['feodo', feodo],
            ['sslbl', sslbl],
            ['threatfox', threatfox],
            ['c2intel', c2intel],
          ].map(([id, f]) => [
            id,
            {
              label: VENOM_FEEDS[id],
              status: f.status,
              ...(id === 'threatfox' ? { keyEnv: 'ABUSECH_AUTH_KEY' } : {}),
              ...times(f),
            },
          ]),
        ),
      },
      icsStatus: {
        status: icsChanges.status,
        advisories: ics.size,
        pending: icsState.pending,
        ...times(icsChanges),
      },
      scannerFilter: {
        status: scan.status,
        lists: scanIdx ? scanIdx.lists : 0,
        ranges: scanIdx ? scanIdx.ranges.length : 0,
      },
      feeds: feedStatus,
      errors,
    };
  }

  function render(base, countries, stack = null) {
    const rows = countries
      ? filterArsenalByCountries(base.rows, countries)
      : base.rows;
    const scanRows = countries
      ? filterArsenalByCountries(base.scannerRows || [], countries)
      : base.scannerRows || [];
    const scanByCve = new Map();
    for (const r of scanRows)
      for (const cve of r.cves || []) {
        const x = scanByCve.get(cve) || { ips: new Set(), lists: new Map() };
        x.ips.add(r.ip);
        x.lists.set(r.scanner, (x.lists.get(r.scanner) || 0) + 1);
        scanByCve.set(cve, x);
      }
    const pick = (m) =>
      new Map(
        [...m]
          .filter(([, v]) => v.value !== null && v.value !== '')
          .map(([k, v]) => [k, v.value]),
      );
    const entries = buildArsenal({
      mirage: rows,
      kev: base.kev,
      vulncheck: base.vulncheck,
      epss: pick(perCve.epss),
      poc: new Map([...perCve.poc].map(([k, v]) => [k, v.value])),
      disclosure: pick(perCve.ghsa),
      exploitdb: base.exploitdb,
      nuclei: base.nuclei,
      metasploit: base.metasploit,
      nucleiDates: new Map([
        ...pick(perCve.nucleiDate),
        ...(base.nucleiHist || new Map()),
      ]),
      metasploitDates: pick(perCve.metasploitDate),
    });
    const now = clock();
    const icsIdx = icsCveIndex(base.icsAdvisories || []);
    const feedStates = Object.fromEntries(
      Object.entries(base.feeds).map(([id, f]) => [id, f.status]),
    );
    for (const e of entries) {
      e.momentum = {
        scope: 'world',
        ...(history
          ? history.momentum(e.cve)
          : { state: 'insufficient_history', historyDays: 0 }),
      };
      e.trend = history ? history.series(e.cve, 30) : [];
      const rec = perCve.cverecord.get(e.cve);
      e.cveRecord = rec ? rec.value : undefined; // undefined = not looked up yet, null = no record
      if (rec?.value) {
        e.vendor ||= rec.value.vendor;
        e.product ||= rec.value.product;
      }
      e.ics = icsIdx.get(e.cve) || [];
      e.priority = prioritization(e);
      e.hunt =
        base.attack && entries.indexOf(e) < 10
          ? huntStarter(e, base.attack)
          : null;
      const sc = scanByCve.get(e.cve);
      e.researchScanners = {
        count: sc ? sc.ips.size : 0,
        lists: sc ? [...sc.lists].sort((a, b) => b[1] - a[1]).slice(0, 5) : [],
        excludedFromShooters: true,
      };
      e.timeline = buildTimeline(e, feedStates, CLOCK_MILESTONES);
      e.whyHot = whyHot(e, { now });
      e.signals = signalStack(e);
      e.confidence = assessConfidence(e, { now, region: countries, stack });
    }
    const health = providerHealth(base.feeds, { now });
    const live = base.rows.length > 0;
    return {
      schemaVersion: SCHEMA_VERSION,
      status: !live
        ? 'error'
        : base.feeds.mirage.status === 'ok'
          ? 'ok'
          : 'stale',
      updatedAt: new Date(base.at).toISOString(),
      observationWindow: {
        source: VENOM_FEEDS.mirage,
        days: 7,
        note: 'Honeypot activity is a rolling 7-day window; earlier activity is not visible.',
      },
      region: countries ? { countries } : { countries: null, label: 'World' },
      summary: {
        ...arsenalSummary(entries, { now: clock(), mirage: rows }),
        researchScanners: new Set(
          scanRows.filter((r) => r.cves?.length).map((r) => r.ip),
        ).size,
      },
      scannerFilter: base.scannerFilter,
      attackHeatMap: base.attack ? heatMap(rows, base.attack) : null,
      pyramidOfPain: PYRAMID_OF_PAIN,
      ot: {
        advisories: base.icsStatus?.advisories || 0,
        pending: base.icsStatus?.pending || 0,
        status: base.icsStatus?.status || 'unknown',
        cvesInUse: entries.filter((e) => e.ics.length).map((e) => e.cve),
        sectors90d: sectorTally(base.icsAdvisories || [], {
          since: new Date(now - 90 * 86_400_000).toISOString().slice(0, 10),
        }),
        protocols: icsHoneypot(rows),
        basis:
          'CISA ICS advisories (CSAF) from the last two years, and honeypot hits on industrial protocols. Passive only.',
      },
      globe: buildVenomGlobe({
        c2: base.c2,
        geo: base.c2Geo,
        rows,
        entries,
        now,
      }),
      c2Dossiers: base.c2
        ? {
            ...buildC2Dossiers({ ...base.c2, honeypot: rows }),
            feeds: base.c2.status,
          }
        : null,
      entries,
      feeds: base.feeds,
      health,
      dataQuality: {
        partialResults: health.partialResults,
        degradedFeeds: Object.entries(health.feeds)
          .filter(([, f]) => ['down', 'delayed', 'partial'].includes(f.health))
          .map(([id]) => id),
      },
      errors: base.errors,
      honesty:
        'Countries come from the attacker IP’s registration (country-level). Honeypot dates are bounded by Mirage’s rolling 7-day window. PoC, advisory and template/module dates fill in over time. Each timeline event has a state: "found", "not_found" (checked, not there), "pending" (not looked up yet), "error" (source down), "not_configured" (optional key missing); "undated" means found but its date is still being looked up. Evidence classes: observed (our honeypots), confirmed (authoritative catalog), reported (third-party claim), inferred (V.E.N.O.M correlation). A Nuclei template landing before honeypot hits is a lead, not proof of cause. Known research scanners (MISP warning lists: Shodan, Censys, Shadowserver, universities…) are counted separately and not as attackers.',
      credits: [
        'OffSeq Mirage (CC BY 4.0)',
        'CISA KEV',
        'FIRST EPSS',
        'GitHub',
        'VulnCheck (when keyed)',
        'Exploit-DB',
        'ProjectDiscovery nuclei-templates (MIT)',
        'Rapid7 Metasploit Framework (BSD)',
        'CVE Program (CVE List; CISA ADP vulnrichment)',
        'MISP warning lists (research scanners)',
        'MITRE ATT&CK® (Enterprise)',
        'CISA ICS advisories (CSAF)',
        'abuse.ch Feodo Tracker, SSLBL, ThreatFox (when keyed)',
        'C2IntelFeeds',
      ],
    };
  }

  return {
    /** Rebuild the snapshot from the feeds (one at a time). */
    refresh() {
      inflight ??= build()
        .then((base) => {
          snapshot = { at: clock(), base };
        })
        .finally(() => {
          inflight = null;
        });
      return inflight;
    },
    /**
     * Read the snapshot. Only the very first request waits for the feeds;
     * after that an old snapshot is served at once while a refresh runs in
     * the background (stale-while-revalidate).
     */
    async get({ countries = null, stack = null } = {}) {
      if (!snapshot) await this.refresh();
      else if (clock() - snapshot.at >= TTL.snapshot)
        this.refresh().catch(() => {});
      const body = render(snapshot.base, countries, stack);
      body.snapshot = {
        builtAt: new Date(snapshot.at).toISOString(),
        ageSeconds: Math.max(0, Math.round((clock() - snapshot.at) / 1000)),
        refreshing: Boolean(inflight),
        historyDays: history ? history.days().length : 0,
      };
      return body;
    },
    /** Warm the snapshot and keep it fresh without waiting for requests. */
    start() {
      this.refresh().catch(() => {});
      const t = setInterval(() => this.refresh().catch(() => {}), TTL.snapshot);
      t.unref?.();
      return () => clearInterval(t);
    },
  };
}

export function createVenomMiddleware(options) {
  const service = createVenomService(options);
  venomMiddleware.start = () => service.start();
  return venomMiddleware;
  async function venomMiddleware(req, res) {
    const send = (status, body) => {
      if (res.headersSent) return;
      res.writeHead(status, {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store',
      });
      res.end(JSON.stringify(body));
    };
    if (req.method !== 'GET') return send(405, { error: 'method not allowed' });
    const url = new URL(req.url || '/', 'http://local');
    if (url.pathname !== '/arsenal' && url.pathname !== '/arsenal/')
      return send(404, { error: 'unknown V.E.N.O.M endpoint' });
    try {
      return send(
        200,
        await service.get({
          countries: parseCountriesParam(url.searchParams.get('countries')),
          stack: parseStackParam(url.searchParams.get('stack')),
        }),
      );
    } catch (err) {
      return send(500, { error: `venom error: ${err?.message || err}` });
    }
  }
}

/** A tiny JSON file cache (atomic rename), for the ICS advisories. */
export function jsonFileCache(file) {
  return {
    read: () =>
      fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, 'utf8')) : null,
    write: (obj) => {
      fs.mkdirSync(nodePath.dirname(file), { recursive: true });
      fs.writeFileSync(`${file}.tmp`, JSON.stringify(obj));
      fs.renameSync(`${file}.tmp`, file);
    },
  };
}

/** File-backed ARSENAL history under the (gitignored) .gev-cache folder. */
export function defaultArsenalHistory(
  dir = nodePath.join(process.cwd(), '.gev-cache', 'venom'),
) {
  return createArsenalHistory({
    path: nodePath.join(dir, 'arsenal-history.json'),
    readFile: (p) => (fs.existsSync(p) ? fs.readFileSync(p, 'utf8') : ''),
    writeFile: (p, txt) => {
      fs.mkdirSync(dir, { recursive: true });
      fs.writeFileSync(`${p}.tmp`, txt);
      fs.renameSync(`${p}.tmp`, p);
    },
  });
}

export function venomProxy() {
  const middleware = createVenomMiddleware({
    history: defaultArsenalHistory(),
    scannerLists: gitSparseLists({
      dir: nodePath.join(
        process.cwd(),
        '.gev-cache',
        'venom',
        'misp-warninglists',
      ),
    }),
    icsCache: jsonFileCache(
      nodePath.join(
        process.cwd(),
        '.gev-cache',
        'venom',
        'ics-advisories.json',
      ),
    ),
    nucleiHistory: gitRepoHistory({
      dir: nodePath.join(
        process.cwd(),
        '.gev-cache',
        'venom',
        'nuclei-templates.git',
      ),
      url: 'https://github.com/projectdiscovery/nuclei-templates.git',
    }),
  });
  let stop = null;
  const startOnce = () => {
    stop ??= middleware.start();
  };
  return {
    name: 'ananzi-venom',
    configureServer(server) {
      server.middlewares.use('/api/venom', middleware);
      startOnce();
    },
    configurePreviewServer(server) {
      server.middlewares.use('/api/venom', middleware);
      startOnce();
    },
  };
}
