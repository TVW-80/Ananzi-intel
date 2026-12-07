<div align="center">
  <img src="anansi-3.0/media/fangs-badge.png" alt="F.A.N.G.S — Fast Adversary Network Graphing Suite" width="260">

  # F.A.N.G.S
  **Fast Adversary Network Graphing Suite**

  *The cyber core of the **Ananzi 3.0** intelligence platform.*

  [**▶ Live site**](https://tvw-80.github.io/Ananzi-intel/) · [**Project debrief**](https://tvw-80.github.io/Ananzi-intel/anansi-3.0/debrief/)
</div>

---

## What it is

**F.A.N.G.S** turns 25+ free public threat feeds and a regional honeypot into a live "attack map" where every event explains itself twice — once in **simplified** language, once in technical **MITRE ATT&CK** terms — and runs through the Diamond Model, the Cyber Kill Chain, the Pyramid of Pain, and a CySA+ confidence score.

It is the cyber core of **Ananzi 3.0**, a private CesiumJS 3D globe over Hampton Roads (built on **God's Eye View** by Bilawal Sidhu, with full credit). The globe is the eye — F.A.N.G.S is what it's hunting for.

## Highlights

- **Attack map** — worldwide attack origins, DDoS & BGP arcs, malware C2 and phishing markers, each with a Diamond Model and ATT&CK technique.
- **SITREP** — one pane of glass: ATT&CK heat, patch-priority queue, service status, rolling simplified card feed.
- **RECON** — correlated incidents, kill-chain reconstruction, a scrubbable timeline that replays on the globe, a link-analysis graph, and case-file export.
- **TRENDS** — persistent attacker history, repeat-offender scoring, a worst-networks ASN leaderboard, and a full-screen SOC board.
- **COVERAGE** — F.A.N.G.S's own detections measured against real honeypot traces, scored on the MITRE ATT&CK matrix.

## Engineering

A **Vite provider-plugin backend** proxies every feed through its own keyless, cached `/api/*` endpoint, so it runs with **no API keys** and each source fails independently. Built **honest by construction** — it never shows precision the data doesn't support; correlation is a labeled lead, not attribution. Hardened with ~9,000 automated tests and enforced module boundaries.

**Stack:** JavaScript · CesiumJS · Vite · Node · HTML/CSS/SVG
**Frameworks:** MITRE ATT&CK · Diamond Model · Cyber Kill Chain · Pyramid of Pain · CySA+

## Credits

- Globe base: **God's Eye View** by Bilawal Sidhu — extended as Ananzi with full credit.
- Inspiration for F.A.N.G.S: **Robert Boettger** and his Daily Threat Intelligence & IOC pipeline.

---

<div align="center"><sub>the Ananzi series · F.A.N.G.S</sub></div>
