# State AG Breach Notices → F.A.N.G.S (via n8n)

Plots **data-breach notifications filed with state Attorneys General** on the
globe as the **State AG Breach Notices** layer (⚖). Most states require breach
notification to the state AG by law and publish the notices, so this fills in
states that federal (HHS/SEC) and news feeds miss. One dot per state (the
notifying entity's state), marked **approximate** — the notice gives a state,
not an address.

This is **one config-driven workflow**, not 50 scrapers. A `SOURCES` registry in
the Code node lists each state's portal and how to read it; adding a state is one
entry. A source that fails or is blocked is skipped — it never takes down the
others.

## The contract

F.A.N.G.S fetches `GET /api/n8n/ag-breaches` → your n8n webhook returns:

```json
{ "items": [ { "entity": "Example Corp", "state": "CA", "individuals": 3000, "submitted": "2026-11-20", "breachType": "Hacking/IT Incident", "url": "https://oag.ca.gov/..." } ] }
```

Only `state` is required to place a record (2-letter code or full name). F.A.N.G.S
groups by state, sums `individuals`, and keeps the notice `url` on each item.

## Import

1. n8n → **Workflows → Import from File** → `n8n-ag-breaches.json`.
2. Open the **"AG portals → items"** Code node — the `SOURCES` registry at the
   top is the part you finalize (see below).
3. **Activate**. Webhook path is `ag-breaches`.
4. Point `N8N_WEBHOOK_BASE` at your n8n (default `http://localhost:5678/webhook`),
   restart F.A.N.G.S, and toggle **State AG Breach Notices** on. DEGRADED until
   the workflow is active and at least one source resolves.

## Finalizing the source registry (important)

Every entry in `SOURCES` is **best-effort and must be validated against the live
portal** — this is the honest catch with "every state that publishes a usable
list." The n8n box can reach these portals; confirm each one there. The URLs,
columns, and HTML selectors shipped here are starting points, **not verified**,
and several will need adjusting. A wrong selector yields an empty source, not an
error, so check each returns rows before relying on it.

Each `SOURCES` entry is `{ state, type, url, options }`:

- **`type: 'csv'`** — `options.columns` maps `{ entity, individuals?, submitted?, breachType? }`
  to the export's header names; `options.hasHeader` drops the header row. Best
  case (e.g. **Maine**, the most complete US breach list — companies notify ME
  for any ME resident, so it captures most national breaches).
- **`type: 'json'`** — `options.path` is a dotted path to the array
  (e.g. `"result.records"`); `options.fields` maps `{ entity, state?, individuals?, submitted?, breachType?, url? }`.
  Prefer this whenever a portal has a JSON/API endpoint.
- **`type: 'html'`** — `options.rowRe` is a regex (named groups `entity`,
  `individuals?`, `submitted?`) run over the page. Fragile; finalize per portal,
  and switch to `csv`/`json` if the portal offers either.

Seeded states: **ME** (csv), **CA, WA, OR, MA, VT, MD** (html stubs). Add more by
appending entries — that is how this grows toward "every state that publishes."

Notes:
- Set a real contact in the `UA` constant if a portal rejects a generic agent.
- `MAX_PER_STATE` caps rows per source (default 300) so one huge list can't swamp
  the response.
- Requires an **n8n 1.x** Code node ("Run Once for All Items") — it uses
  `this.helpers.httpRequest` and top-level `await`, same as the SEC workflow.
- Placement is state-level/approximate by design; the F.A.N.G.S side drops any
  record whose `state` isn't a US state (e.g. territories not in the centroid
  table).
