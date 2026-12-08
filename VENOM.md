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
| 2f | **Analyst layer (CySA+/Security+ driven)**: confidence (timeliness/relevance/accuracy), Kill Chain + ATT&CK labels, CVSS/SSVC prioritization quadrant, research-scanner filter, ATT&CK heat map + Pyramid of Pain, hunt starter, OT/ICS lens, C2 Diamond dossiers | ✅ |
| 2d | **ARSENAL operator console** (`src/venom/arsenalConsole.js`): full-screen console with its own look: TARGETS (ranked list, filters, target-lock drawer), C2 DOSSIERS, OT/ICS and ATT&CK MATRIX tabs; es/ru/zh-CN. Opened from the VENOM HUD, not from F.A.N.G.S | ✅ |
| 2g | **VENOM globe layer** (`venom-arsenal`, its own entry under *Offensive* in the layer panel, a peer of F.A.N.G.S): beaconing C2 reticles, rotating red-team framework reticles, fang-burst exploit strikes, falling weapon drops; its own HUD (KPIs, sub-layer switches, OPEN ARSENAL) | ✅ |
| 2e | Story linker + research/news feeds (CVE-first) | next (last: hardest) |
| 3 | C2 Dossiers: Diamond Model core ✅; C2 framework release watch, OpenSSF malicious packages planned | partial |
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

## Globe layer

VENOM is its own data layer on the globe, separate from F.A.N.G.S. Turning it on
draws four things and opens its HUD (bottom-left). Data: the `globe` block of
`/api/venom/arsenal`, built by `server/providers/venom/globe.js`.

| On the globe | What it is | Where it's placed |
|---|---|---|
| crimson reticle, beaconing | malware C2 servers (Feodo Tracker, ThreatFox, SSLBL), grouped by family and place | city from public IP geolocation when known, else the country centroid (flagged) |
| rotating diamond reticle, acid core | red-team framework C2 (Cobalt Strike, Sliver, Metasploit, Havoc, Mythic, Brute Ratel C4, PoshC2; C2IntelFeeds) | same |
| fang burst + shockwaves | honeypot attackers by origin country, with the CVEs they fired and how armed each is | the attacker's country centroid. **Origin only**: Mirage doesn't say which sensor was hit, so there is no arc to a made-up victim |
| falling acid drop + splash | a CVE that gained a public PoC / Exploit-DB / Nuclei / Metasploit weapon in the last 14 days | the vendor's home country (curated table); unknown vendor → counted as unplaced, never guessed |

Honesty rules on the globe:
- Every popup says whether its position is city-level or country-level. Anything that can't be placed is counted in the HUD, not dropped silently.
- C2 nodes and drops sit on a small ring around a country centroid; the centroid itself is the strike origin, so nothing hides another.
- Framework C2 is labelled dual-use: pentesters run the same tools. No node claims attribution; correlation is a lead.
- "Armed n/4" counts only sources that answered; the rest are shown as unknown, not as "no".
- The FANGS Diamond worksheet is turned off for VENOM popups: it assumes an inbound scan of a local sensor and would mislabel C2 servers and drops.
- C2 IPs are geolocated with the same passive lookup FANGS uses (GeoLite2 if `GEOLITE2_CITY_DB` is set, else ip-api.com's keyless batch, cached). Nothing contacts the servers themselves.

## Analyst layer

Each one is pure and tested, and each says what it is built from.

- **Confidence** (`evidence.js assessConfidence`): the three CySA+ intel-quality
  tests, each scored separately. *Timeliness* is how recent the honeypot and
  source data are. *Relevance* is the region filter, plus your stack
  (`?stack=fortinet,ivanti` matches vendor, product or name). *Accuracy* is how
  many independent, authoritative sources agree. These lead to an action
  (`act` / `monitor` / `file`), not a hidden score.
- **Kill Chain + ATT&CK**: every timeline milestone carries its Lockheed Martin
  Kill Chain phase and ATT&CK technique. The honeypot event uses the technique
  attackers were actually seen using.
- **Prioritization** (`prioritization`): exploitability (CVSS vector
  AV:N/PR:N/UI:N, SSVC *automatable*), active exploitation (KEV/SSVC), impact,
  and patch availability. The severity×likelihood quadrant uses CVSS ≥ 7 and
  EPSS ≥ 0.1. Asset value is `not_applicable`: Ananzi doesn't know your assets.
  CVSS, SSVC and fixes come from the CVE List (`cve-record.js`, CNA first, then
  the CISA ADP). A fix that hasn't been found is `unknown`, never "none".
- **Research-scanner filter** (`scanner-lists.js`): MISP warning lists (about
  86 lists, 46k ranges: Shodan, Censys, Shadowserver, universities…) separate
  benign scanners from attackers. Scanners are counted, not ranked.
- **ATT&CK heat map + Pyramid of Pain** (`attack-catalog.js`): techniques the
  honeypots observed, laid out in matrix order (ATT&CK Enterprise, compacted
  from the weekly STIX bundle). Each VENOM indicator is placed on the Pyramid
  of Pain, so you can see how costly it is for an attacker to change.
- **Hunt starter** (`huntStarter`): for the top 10 CVEs, a hypothesis, the
  technique's ATT&CK detection strategy and analytics (log sources), its
  mitigations, the follow-on techniques, and the IOCs to pivot on. Detection
  content only; no exploit code.
- **OT/ICS lens** (`ics.js`): CISA ICS advisories (machine-readable CSAF,
  `cisagov/CSAF`, last two years, fetched incrementally and cached in
  `.gev-cache/venom/ics-advisories.json`) link ARSENAL CVEs to their
  advisories, critical-infrastructure sectors and vendors. Also a 90-day
  sector tally, and honeypot attackers per industrial protocol (Modbus, S7,
  DNP3, IEC-104, BACnet, EtherNet/IP, Niagara Fox, OPC UA, MQTT, ATG).
- **C2 dossiers** (`c2.js`): public C2 tracker listings (abuse.ch Feodo
  Tracker, SSLBL, ThreatFox with `ABUSECH_AUTH_KEY`, C2IntelFeeds) grouped by
  family on the Diamond Model:
  - *capability*: the family, with a flag for dual-use red-team frameworks
  - *infrastructure*: servers, hosting countries, ports, last seen; an unknown
    country is counted, not guessed
  - *adversary*: always `unattributed`, because trackers list servers, not
    operators
  - *victim*: only Ananzi's own honeypot sensors

  Confidence rises when several lists agree. Nothing contacts the servers.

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
