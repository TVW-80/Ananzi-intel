# V.E.N.O.M — Validated Emulation & Network Offense Modeling

The offensive-intelligence layer of Ananzi: F.A.N.G.S shows what attackers did;
V.E.N.O.M shows **what they are armed with, how fast they armed up, and where
they are aiming**, worldwide. It uses only the public feeds Ananzi already
pulls. It is passive: no scanning, no exploitation, and no packets sent to anyone.

## Status

| # | Piece | State |
|---|---|---|
| 1 | **ARSENAL**: CVEs fired at honeypots this week, ranked | ✅ engine + `/api/venom/arsenal` |
| 2 | **Weaponization Clock**: disclosed → PoC → Exploit-DB → Nuclei → Metasploit → exploited → KEV → honeypot | ✅ (inside ARSENAL) |
| 2a | **Evidence layer**: `schemaVersion`, explicit states, per-CVE timeline with provenance, "why it's hot", signal stack, provider health | ✅ |
| 2b | **Snapshot endpoint + history**: background refresh, stale-while-revalidate, week-over-week momentum, 30-day trend | ✅ |
| 2c | **Nuclei repo history**: template landing dates from git (blobless clone), API lookups only fill gaps | ✅ |
| 2d | ARSENAL list + detail drawer UI | next |
| 2e | Story linker + research/news feeds (CVE-first) | planned (last: hardest) |
| 3 | C2 Dossiers (+ C2 framework release watch, OpenSSF malicious packages) | planned |
| 4 | Gang Playbooks | planned |
| 5 | Demand vs. Supply (attacked ports × exposure counts) | planned |
| 6 | Phish Kit Market | planned |
| 7 | Region engine (world / continent / country / drawn box) | country filter ✅; rest planned |
| 8–18 | Globe layers (pew-pew) + HUD | planned |
| 19 | SOC wall mode | planned |
| 21 | STIX export of C2 graph + ARSENAL | planned |

## Evidence model (`server/providers/venom/evidence.js`)

Every response carries `schemaVersion`. Each ARSENAL entry adds:

- `timeline[]`: one event per milestone with `state`, `freshness`, `date`, `undated`, `evidenceClass`, `confidence`, `basis`, `link`.
  - States: `found`, `not_found` (checked, not there), `pending` (source up, lookup not run yet), `error` (source down, no prior value), `not_configured` (optional key missing), `unknown`.
  - Evidence classes: `observed` (our honeypots), `confirmed` (authoritative catalog: KEV, Exploit-DB, Nuclei, Metasploit, GitHub advisory), `reported` (third-party claim: GitHub PoC repos, VulnCheck), `inferred` (V.E.N.O.M correlation: EPSS reading, Nuclei→honeypot lag).
  - Confidence is a coarse label (high/medium/low), never an invented percentage.
- `whyHot[]`: plain-language reasons built only from structured evidence, each with its evidence class.
- `signals`: separate dimensions (observed pressure, weapon availability, confirmed exploitation, forecast pressure). There is deliberately no single blended score.

Top level adds `observationWindow`, `health` (per feed: `fresh` / `delayed` / `down` / `partial` / `not_configured`, with last success, last attempt and error) and `dataQuality.partialResults`.

## Snapshots and history (`server/providers/venom/history.js`)

- The dev/preview server refreshes ARSENAL every 10 minutes in the background. Only the very first request waits for the feeds; after that the stored snapshot is served at once, and a refresh starts if it is old (`snapshot.builtAt`, `ageSeconds`, `refreshing`). `npm run build` never touches the network.
- Each refresh with fresh honeypot data records world-wide per-CVE counts for the day in `.gev-cache/venom/arsenal-history.json` (gitignored, 120 days kept).
- `momentum` compares this week's Mirage window with the one a week earlier: `rising` / `falling` (±25%), `steady`, `new`, `gone`, or `insufficient_history` until about 8 days are recorded. It never guesses a trend.
- `trend` is 30 daily points; days with no record are `null`, not zero.

## Nuclei landing dates (`server/providers/venom/repo-history.js`)

The dev/preview server keeps a blobless bare clone of `projectdiscovery/nuclei-templates` in `.gev-cache/venom/nuclei-templates.git` (about 170 MB, commits and trees only; first run about 15 s, then incremental fetches). One `git log --diff-filter=A --no-renames` pass dates about 5,100 CVE templates; the earliest addition wins, so later folder reorganizations don't move a date (Log4Shell: 2021-12-12). Requires `git` on the PATH; without it, or offline, ARSENAL falls back to per-CVE GitHub lookups and says so in `errors` and `feeds.nuclei.historyStatus`.

## `GET /api/venom/arsenal[?countries=US,CA]`

- **Sources:** OffSeq Mirage (attackers plus the CVEs each one fired), CISA KEV
  (whole catalog), VulnCheck KEV (`VULNCHECK_API_KEY`, optional), FIRST EPSS,
  GitHub repo search (PoCs), and GitHub Security Advisories (disclosure date).
  `GITHUB_TOKEN` is optional and raises the lookups per refresh from 6 to 20.
- **Weapon milestones:**
  - Exploit-DB archive (`files_exploits.csv`, GitLab)
  - ProjectDiscovery `nuclei-templates` CVE index, with the "template landed" date taken from the template file's first commit
  - Rapid7 Metasploit module metadata, with the "module added" date taken from the module file's first commit, plus its rank (excellent/great/…)
  - Each milestone is `present` (dated or `undated` while the date lookup is pending), `absent` (checked, not there) or `unknown` (source unavailable).
  - A Nuclei template landing before honeypot hits is shown as a lead (`nucleiToHoneypotDays`), not as cause.
- **Ranking:** distinct shooters (attacker IPs), then total hits. KEV, ransomware,
  EPSS and PoC are shown as separate flags, never folded into a hidden score.
- **Honesty:**
  - Countries are the attacker IP's registration (country-level).
  - The honeypot date is bounded by Mirage's 7-day window.
  - A PoC or advisory that hasn't been looked up yet is `unknown` (`poc.checked: false`), never "none".
  - A failed source keeps its last good data (`stale`) or reports `error`/`key-required`. It never blanks the panel.

Code: `server/providers/venom/arsenal.js` (pure, tested) and
`server/providers/venom/venom.js` (fetch/cache/serve).
`parseMirage` in `server/providers/anansi/attack-sources.js` gained
`cves`, `kev`, `firstSeen` and `lastSeen`. The change only adds fields, and the attack map ignores them.
