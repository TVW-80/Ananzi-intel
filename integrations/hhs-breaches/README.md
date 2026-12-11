# HHS Healthcare Breaches → F.A.N.G.S (via n8n)

Puts confirmed **US healthcare data breaches** (the federal HHS OCR "wall of
shame" — breaches affecting 500+ individuals) on the globe as the **US Health
Breaches** layer (✚), one dot per state.

The HHS breach portal is a JSF web app, not a clean API, so F.A.N.G.S doesn't
scrape it directly. Instead **n8n does the fetch + CSV parse** and exposes clean
JSON on the local n8n bridge; F.A.N.G.S just plots it — reliable, and off the
browser's network entirely.

## The contract

F.A.N.G.S fetches `GET /api/n8n/hhs-breaches`, which the Vite server forwards to
your n8n webhook at `<N8N_WEBHOOK_BASE>/hhs-breaches`. The webhook must return:

```json
{
  "items": [
    {
      "entity": "Example Health System",
      "state": "NC",                 // 2-letter code OR full name (required to place it)
      "type": "Healthcare Provider", // covered-entity type (optional)
      "individuals": 1200,           // people affected (optional)
      "breachType": "Hacking/IT Incident", // (optional)
      "submitted": "2026-12-01"      // breach submission date (optional)
    }
  ]
}
```

Only `state` is required for a record to appear (F.A.N.G.S groups by state and
places each at the state centroid, labeled **approximate** — HHS gives the
organisation's state, not an address). Everything else enriches the popover.

## Import

1. In n8n: **Workflows → Import from File** → `n8n-hhs-breaches.json`.
2. Open the **"Fetch HHS CSV (ADJUST)"** node — this is the one piece to finalize
   (see below), because HHS's export isn't a static file.
3. **Activate** the workflow. Confirm the webhook path is `hhs-breaches`
   (Production URL ends `/webhook/hhs-breaches`).
4. Make sure `N8N_WEBHOOK_BASE` on the F.A.N.G.S server points at your n8n
   (default `http://localhost:5678/webhook`), then restart F.A.N.G.S.
5. Toggle **US Health Breaches** on in the Data Layers panel. Until the workflow
   is active it shows **DEGRADED** (honest — the feed is simply not up yet).

## Finalizing the HHS fetch (the "ADJUST" node)

The OCR portal (`ocrportal.hhs.gov/ocr/breach/breach_report.jsf`) exports CSV via
a JSF **POST** with a view-state token, which is awkward to script. Pick whichever
is easiest for you — the Code node downstream just needs the CSV **text** in
`$json.data`:

- **Easiest / most reliable:** download the CSV from the portal yourself
  periodically and host it somewhere n8n can GET (an internal URL, an S3/HTTP
  mirror, or an n8n **Read Binary File**). Point the node at that.
- **Direct:** reproduce the portal's CSV POST (method `POST`, the JSF form
  fields + `javax.faces.ViewState`) in the HTTP node. Fragile across HHS changes.
- The Code node already maps the standard HHS columns: *Name of Covered Entity,
  State, Covered Entity Type, Individuals Affected, Breach Submission Date, Type
  of Breach.* If HHS renames a column, adjust the `col('…')` lookups.

If your source is already JSON (not CSV), replace the Code node body with a map
to the contract shape above.

## Notes

- Data: HHS OCR Breach Portal, breaches affecting 500+ individuals (CC-public).
- These are **confirmed filings**, not news leads — distinct from the *US Cyber
  Incidents* layer (GDELT + cyber-news RSS).
- Honest placement: state-level, `approximate: true`. No address is invented.
