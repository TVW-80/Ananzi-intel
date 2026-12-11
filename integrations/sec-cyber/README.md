# SEC 8-K Cyber Disclosures → F.A.N.G.S (via n8n)

Puts **public-company material cyber-incident disclosures** on the globe as the
**SEC Cyber Disclosures** layer (§). Since late 2023, public companies must file
an **8-K Item 1.05** when they have a material cybersecurity incident — so this
is an authoritative, *confirmed* feed, distinct from the news-lead incidents
layer. One dot per state (the filer's business state).

Unlike HHS, this one runs end-to-end out of the box — EDGAR has clean JSON APIs,
so n8n does it all with no scraping.

## The contract

F.A.N.G.S fetches `GET /api/n8n/sec-cyber` → your n8n webhook returns:

```json
{ "items": [ { "entity": "Example Corp", "state": "CA", "date": "2026-12-05", "url": "https://www.sec.gov/Archives/edgar/data/..." } ] }
```

Only `state` is required to place a record (2-letter code or full name). F.A.N.G.S
groups by state and marks each **approximate** (filer's business state, not an
incident address).

## Import

1. n8n → **Workflows → Import from File** → `n8n-sec-cyber.json`.
2. Open the **"EDGAR → items"** Code node and set a **real contact** in the
   `UA` constant — SEC **requires** a descriptive User-Agent and blocks generic
   or empty ones.
3. **Activate**. Webhook path is `sec-cyber`.
4. Point `N8N_WEBHOOK_BASE` at your n8n (default `http://localhost:5678/webhook`),
   restart F.A.N.G.S, and toggle **SEC Cyber Disclosures** on. DEGRADED until the
   workflow is active.

## How it works

1. EDGAR full-text search: `q="Item 1.05" forms=8-K` → recent cyber 8-Ks.
2. For each hit, parse the filer + CIK, then fetch
   `https://data.sec.gov/submissions/CIK##########.json` to resolve the filer's
   **business state**.
3. Return `{ items }`.

Notes:
- Requires an **n8n 1.x** Code node ("Run Once for All Items"); it uses
  `this.helpers.httpRequest`.
- EDGAR asks for ≤10 requests/sec — the workflow caps at 60 filings, well under.
- `date` is the filing date; `url` points at the filing on EDGAR.
- These are **confirmed disclosures**, not leads — pairs well with *US Cyber
  Incidents* (news) and *US Health Breaches* (HHS).
