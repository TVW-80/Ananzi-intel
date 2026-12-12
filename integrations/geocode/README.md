# Geocode helper (via n8n)

A small reusable workflow that turns a **real** US city or street address into
coordinates, so a source workflow can attach `lat`/`lon` to a record and
F.A.N.G.S plots it **precisely** instead of at the state centroid.

```
GET /geocode?q=Asheville, NC
-> { "q": "Asheville, NC", "lat": 35.5951, "lon": -82.5515, "matched": true, "source": "nominatim" }
```

If nothing matches, it returns `matched:false` with `lat/lon: null`. The caller
then leaves the record state-level — **a miss never becomes a guessed point.**

## Why two services

- **US Census geocoder** (first) — authoritative for US street addresses, free,
  no key. Great when a notice includes a real address.
- **OpenStreetMap Nominatim** (fallback) — resolves bare city names like
  "Asheville, NC". Respect its usage policy: descriptive User-Agent, low volume.
  Results are cached in the workflow's static data, which keeps the call rate
  down; set a real contact in `UA` if you run any volume.

Out-of-range and null-island `(0,0)` results are rejected, so a bad parse can't
turn into a point in the ocean.

## Setup

1. n8n → **Import from File** → `n8n-geocode.json`. **Activate.** Path: `geocode`.
2. It's a utility, not a layer — nothing to toggle in F.A.N.G.S. It becomes useful
   when a source workflow calls it (below).

## Using it from a source workflow

F.A.N.G.S already plots any record that carries a valid `lat`/`lon` precisely
(`approximate:false`), falling back to the state centroid when they're absent —
see `normalizeAgBreaches` / `itemLatLon` in `server/providers/anansi/incidents.js`.
So a source workflow only has to attach coordinates. Drop this into the Code node
of e.g. the AG workflow, after items are built, to geocode the ones that have a
city (capped and cached so you don't hammer the services):

```js
// opt-in: resolve coordinates for items that name a city/address
const GEOCODE = true;
const GEOCODE_BASE = 'http://localhost:5678/webhook/geocode';
const MAX_GEOCODE = 60; // cap lookups per run
if (GEOCODE) {
  let done = 0;
  for (const it of items) {
    if (done >= MAX_GEOCODE) break;
    const q = it.city ? `${it.city}, ${it.state}` : it.address;
    if (!q || (it.lat && it.lon)) continue;
    try {
      const g = await this.helpers.httpRequest({ method: 'GET', url: GEOCODE_BASE + '?q=' + encodeURIComponent(q), json: true, timeout: 15000 });
      if (g && g.matched) { it.lat = g.lat; it.lon = g.lon; it.place = q; done++; }
    } catch (e) { /* leave it state-level */ }
  }
}
```

Records that geocode get a precise dot; the rest stay state-level and
`approximate:true`. This is why the AG `html` source parsers are worth extending
to capture a city column when a portal has one — that's what unlocks precise
placement for that state.

## Note on scope

Feeds that only ever carry a state (HHS, SEC filer state) can't be made more
precise by geocoding — there's nothing to resolve. Geocoding helps feeds that
expose a city or address (AG notices that list one, and any future news/RSS path
routed through n8n). It never invents precision a source doesn't provide.
