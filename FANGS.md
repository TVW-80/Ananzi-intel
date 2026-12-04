<div align="center">

# F.A.N.G.S

### Fast Adversary Network Graphing Suite

**A live cyber-attack map, OSINT intelligence globe, and detection-gap monitor — rendered on a photorealistic 3D Earth.**

<em>Codename: Anansi</em> · v0.3.0

</div>

---

## Credit where it's due — built on God's Eye View

FANGS is **my idea and my build**, but it does not start from a blank page. It is built on top of **[God's Eye View](https://github.com/bilawalsidhu/gods-eye-view) by [Bilawal Sidhu](https://x.com/bilawalsidhu)** — the photorealistic, voice-controlled 3D intelligence globe that reached #1 on GitHub Trending in August 2026 and grew out of his viral God's Eye View video series.

To be unambiguous about who made what:

- **The platform is Bilawal Sidhu's.** The photorealistic Cesium globe, the live aircraft / ships / satellites / earthquakes / public-camera layers, the hands-free voice agent, the local-first "public data only" architecture, and the provider/MCP server design all come from God's Eye View. That work is his, it is **MIT-licensed (© 2026 Bilawal Sidhu)**, and FANGS inherits it with gratitude — it does not claim it.
- **Anansi is mine.** The idea, the name, and the build are my own. Everything under the **Anansi** namespace — the cyber attack map, the threat-intelligence feeds, the attacker-history engine, the MITRE ATT&CK detection harness, the exposure-gap fusion, and the SOC console — is my original concept, built on top of his foundation. God's Eye View is the platform I chose to build it on; FANGS/Anansi is the thing I set out to make.

Put simply: **God's Eye View is the eye. Anansi is what it's hunting for.**

---

## What FANGS is

God's Eye View shows you the world as it is right now. FANGS points that same lens at the adversary internet: it ingests live threat-intelligence and honeypot feeds, plots attacker infrastructure on the globe, builds a running profile of who keeps coming back, and — the part no one else can easily copy — measures those live attacks against your own detection coverage to show you, in real time, the techniques attackers are using that **you would miss**.

It is a map, a profiler, and a detection-gap monitor in one console.

---

## What I built — the Anansi layer

### Live attack map & threat feeds
A worldwide scatter of attacker infrastructure, continuously refreshed from **keyless-first** public sources, merged and de-duplicated into one picture: CINS Army, Emerging Threats, blocklist.de, Feodo Tracker, DigitalSide, **OffSeq Mirage** honeypot (attackers, payload/C2 URLs), **NadSec-Online** honeypot top-threats, TweetFeed, IPsum, phishunt, URLhaus/ThreatFox, ransomware victims (ThreatCluster), BGP hijacks & route leaks and network outages (Cloudflare Radar), and certificate-transparency watch. Every source degrades honestly — if a key or feed is missing, the map says so rather than faking it.

### Attacker intelligence & trends
The first persistent state in the project: a file-backed **attacker-history store** that remembers every attacker IP across refreshes, so the map can answer *"has this one come back?"* — surfacing **repeat offenders**, a sortable **0–100 threat score** (corroboration + persistence + honeypot confidence + technique breadth + risky hosting), a **"worst networks" ASN leaderboard**, per-day volume, and country/technique breakdowns.

### Enrichment
Infrastructure geolocation and network-type classification (ip-api), **Cloudflare IP Intelligence** as a second-opinion threat verdict, GreyNoise / VirusTotal / CrowdSec signals, reverse-DNS, and certificate-transparency pivots — all framed honestly: an IP locates **infrastructure, not a person**, and correlation is a labeled hypothesis, never attribution.

### Vulnerability intelligence
CVE context with **CISA KEV** and **VulnCheck KEV** known-exploited flags, EPSS scoring, and a vulnerability scorecard.

### The detection harness — the differentiator
FANGS owns **both halves** of the detection story, which is what makes its signature view possible:
- A **Coverage Lab** that maps detection evidence to the full **MITRE ATT&CK** matrix, evaluated against real honeypot capture telemetry (EVTX-ATTACK-SAMPLES) and Sigma rules — each technique tiered as *detected on real telemetry / missed / lab-verified / explained-only / no coverage*.
- **EXPOSURE GAPS** — the fusion. The honeypot feeds tag every live attacker with ATT&CK techniques; the harness knows its own recall per technique. Join them and the console can say: *"T1190 is being used by N honeypot-verified attackers right now, and your detectors would miss it."* That turns FANGS from an attack map into a **live detection-gap monitor**.

### The SOC console
A full-screen **TRENDS BOARD** — the roomy counterpart to the in-HUD briefing — with KPIs, a daily-volume chart, worst-networks / origins / exposure-gap leaderboards, and a sortable repeat-offender table, all fed live. Plus an AI security copilot, an incident timeline, a recon graph, and a **Hampton Roads / 757** regional theme. The aesthetic is a deliberate **Cyberpunk-2077-style SOC** — Samurai yellow, holo cyan, danger red on cold near-black — with the "TOP SECRET" flavor kept clearly cosmetic.

---

## What comes from God's Eye View (and stays his)

Everything FANGS stands on, credited plainly:

- The **photorealistic 3D globe** (CesiumJS) and its camera, lighting, and terrain.
- The live **civilian-world layers** — aircraft, ships, satellites, earthquakes, traffic, and public cameras.
- The **hands-free voice control** and realtime AI agent.
- The **local-first, public-data-only** security model and the **provider + MCP server** architecture that FANGS's own data sources plug into.

If you want the globe itself, go star **[God's Eye View](https://github.com/bilawalsidhu/gods-eye-view)** — that's the real foundation here.

---

## How the two fit together

FANGS follows God's Eye View's own extension pattern rather than forking against the grain. New capabilities live in `server/providers/anansi/*` (data) and `src/anansi/*` (console), registered through the same module-boundary system, honoring the same keyless-first, honest-degradation ethos, and sharing the same Content-Security-Policy and local-first posture. The globe doesn't know or care that it's being used to hunt adversaries — which is rather the point.

---

## Honest by design

- **Infrastructure, not people.** Geolocation places servers. The owner of an attacking IP is often a victim too; FANGS never frames a location as pinpointing a human.
- **Correlation is a hypothesis.** Shared infrastructure, timing, or techniques are presented as leads to investigate, never as proven attribution.
- **Honest degradation.** Missing keys or dead feeds are shown as such. The console would rather say "no data" than fabricate precision.
- **The spy-thriller styling is cosmetic.** The data underneath is real, public, and sourced; the "TOP SECRET" chrome is for mood, not a claim.

---

## Credits & license

- **God's Eye View** — © 2026 **Bilawal Sidhu**, MIT License. The globe, the civilian-world layers, the voice agent, and the platform architecture. <https://github.com/bilawalsidhu/gods-eye-view>
- **F.A.N.G.S / Anansi layer** — © 2026 **[TVW-80](https://github.com/TVW-80)**. The cyber-intelligence, threat-feed, attacker-history, detection-harness, and SOC-console work described above. MIT License, as a derivative of God's Eye View.

FANGS is distributed under the **MIT License**, the same terms it inherits. See [`LICENSE`](LICENSE). This is a tool for exploration, research, and learning with **public** data — not a hardened production service, and not an offensive capability.

<div align="center">
<sub>God's Eye View is the eye. Anansi is what it's hunting for.</sub>
</div>
