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
| 2b | Story linker + research/news feeds (adds "first writeup" / "first news" milestones) | next |
| 3 | C2 Dossiers (+ C2 framework release watch, OpenSSF malicious packages) | planned |
| 4 | Gang Playbooks | planned |
| 5 | Demand vs. Supply (attacked ports × exposure counts) | planned |
| 6 | Phish Kit Market | planned |
| 7 | Region engine (world / continent / country / drawn box) | country filter ✅; rest planned |
| 8–18 | Globe layers (pew-pew) + HUD | planned |
| 19 | SOC wall mode | planned |
| 21 | STIX export of C2 graph + ARSENAL | planned |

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
