# GDELT cyber — resilient cache (via n8n)

Puts n8n in front of GDELT for the **US Cyber Incidents** layer's primary feed
(`incidents-cyber`). GDELT GEO is a single fragile fetch that 404s and
times-out often — that's the DEGRADED flapping you've seen. This workflow
fetches the **same** GDELT query F.A.N.G.S uses, with retries, and caches the
last good result, so a transient GDELT failure no longer drops the layer.

It returns the **raw GDELT GeoJSON unchanged**, so F.A.N.G.S's existing
`normalizeGdeltCyber` consumes it exactly as if it had called GDELT directly —
you keep GDELT's city-precise points.

## Behavior

| GDELT state | What n8n returns | F.A.N.G.S result |
|---|---|---|
| Fresh fetch OK | the fresh GeoJSON (and caches it) | city-precise GDELT points |
| GDELT down, recent cache (<6h) | the last good GeoJSON | last good city-precise points |
| GDELT down, no usable cache | HTTP 500 (Code node throws) | **falls back to the RSS cyber feed**, exactly as today |

That last row matters: the proxy never silently returns empty. When it has
nothing real to serve it surfaces an error, which preserves F.A.N.G.S's existing
GEO→RSS fallback instead of masking an outage with a blank map.

## Setup

1. n8n → **Workflows → Import from File** → `n8n-gdelt-cyber.json`. **Activate.**
   Webhook path is `gdelt-cyber`.
2. In F.A.N.G.S, set env **`GDELT_CYBER_N8N=1`** and restart. That flips the
   `incidents-cyber` primary from `api.gdeltproject.org` to
   `<N8N_WEBHOOK_BASE>/gdelt-cyber`. **Opt-in:** without the flag, F.A.N.G.S
   calls GDELT directly, exactly as before — nothing changes for setups without
   n8n.

## Notes

- The query is kept in sync by hand with `gdeltCyberUrl()` in
  `server/providers/anansi/incidents.js` (same terms, `sourcecountry:US`,
  `timespan=72h`). If you change the F.A.N.G.S query, update the `QUERY`
  constant here too.
- `MAX_CACHE_AGE_MS` (6h) bounds how stale a cached result may be before the
  proxy prefers to error out and let RSS take over.
- Cache lives in the workflow's static data, so it survives across calls but is
  scoped to this workflow. Requires an **n8n 1.x** Code node (uses
  `this.getWorkflowStaticData` + `this.helpers.httpRequest` + top-level await).
- Unlike the SEC/HHS/AG feeds this isn't a new layer — it only hardens an
  existing one, so there's no F.A.N.G.S layer wiring, just the env flag.
