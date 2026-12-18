// Anansi: incident feed normalizers (pure, no I/O).
//
// Two keyless sources feed the "Incidents" layers, in the same point shape the
// threat-intel layers use ({ points: [...], total }):
//
//   NWS alerts   api.weather.gov active alerts (US-wide, or the 757 point)
//   News events  GDELT GEO 2.0 geolocated news clusters (US-wide, or 757 box)
//
// Nothing here invents a location: NWS alerts without a point are placed at
// their state's center (approximate), and news clusters keep GDELT's own
// coordinates. Both are labeled with their source in the popover.
import { usStateCentroid, detectUsState } from './threat-feeds.js';

export { detectUsState }; // defined in threat-feeds.js (shared with ransomware); re-exported for callers here

/** Norfolk, VA: the center of the 757 focus. */
export const NORFOLK = Object.freeze({ lat: 36.85, lon: -76.29 });
/** Hampton Roads bounding box used to keep only 757 news clusters. */
export const HAMPTON_ROADS_BBOX = Object.freeze({
  south: 36.4,
  north: 37.5,
  west: -77.2,
  east: -75.8,
});

const MAX_ITEMS = 8;
const str = (v) => (v === null || v === undefined ? '' : String(v).trim());

// Accept only http(s) URLs from untrusted feeds. Anything else — javascript:,
// data:, mailto:, relative paths, junk — becomes undefined, so a hostile or
// compromised feed can never deliver a URL that ends up as an anchor href in
// the UI. Centralizes the href-safety gate at the data source, independent of
// the page CSP and of each UI sink remembering to re-check.
const safeLink = (v) => {
  const s = str(v);
  return /^https?:\/\//i.test(s) ? s : undefined;
};
const toTime = (v) => {
  const n = Date.parse(str(v));
  return Number.isFinite(n) ? new Date(n).toISOString() : null;
};

export const NWS_SEVERITY = Object.freeze({
  extreme: 1,
  severe: 0.8,
  moderate: 0.55,
  minor: 0.3,
});
const nwsSeverity = (v) => NWS_SEVERITY[str(v).toLowerCase()] ?? 0.2;

/** State codes an alert touches, from its UGC zone/county codes (e.g. VAZ095, NCC073). */
export function alertStates(properties) {
  const codes = new Set();
  for (const ugc of properties?.geocode?.UGC || []) {
    const code = str(ugc).slice(0, 2).toUpperCase();
    if (usStateCentroid(code)) codes.add(code);
  }
  return [...codes];
}

function alertItem(p) {
  const head = str(p.headline) || str(p.event) || 'Weather alert';
  return {
    text: head,
    time: toTime(p.sent || p.effective),
    plain:
      [str(p.severity), str(p.urgency)]
        .filter((s) => s && s !== 'Unknown')
        .join(' · ') || undefined,
    tech: str(p.areaDesc).slice(0, 160) || undefined,
  };
}

/**
 * NWS active alerts (GeoJSON). World/US focus: one point per state with the
 * worst severity and the top alerts. 757 focus: the feed was requested for
 * Norfolk's point, so every alert applies there and becomes one point.
 */
export function normalizeNwsAlerts(payload, focus = 'world') {
  const features = (Array.isArray(payload?.features) ? payload.features : [])
    .map((f) => f?.properties)
    .filter(
      (p) =>
        p &&
        str(p.status || 'Actual') === 'Actual' &&
        str(p.messageType || 'Alert') !== 'Cancel',
    );
  if (!features.length) return { points: [], total: 0 };

  if (focus === '757') {
    const sorted = [...features].sort(
      (a, b) => nwsSeverity(b.severity) - nwsSeverity(a.severity),
    );
    const latest =
      sorted
        .map((p) => toTime(p.sent || p.effective))
        .filter(Boolean)
        .sort()
        .at(-1) || null;
    return {
      total: features.length,
      points: [
        {
          id: 'incidents-alerts:757',
          lat: NORFOLK.lat,
          lon: NORFOLK.lon,
          title: `${features.length} active NWS alert${features.length === 1 ? '' : 's'} · Hampton Roads`,
          detail: str(sorted[0].event),
          count: features.length,
          severity: nwsSeverity(sorted[0].severity),
          country: 'US',
          place: 'Hampton Roads, VA',
          time: latest,
          approximate: false,
          items: sorted.slice(0, MAX_ITEMS).map(alertItem),
        },
      ],
    };
  }

  const byState = new Map();
  let placed = 0;
  for (const p of features) {
    const states = alertStates(p);
    if (!states.length) continue;
    placed += 1;
    for (const code of states) {
      let g = byState.get(code);
      if (!g)
        byState.set(
          code,
          (g = { code, alerts: [], severity: 0, latest: null }),
        );
      g.alerts.push(p);
      g.severity = Math.max(g.severity, nwsSeverity(p.severity));
      const t = toTime(p.sent || p.effective);
      if (t && (!g.latest || t > g.latest)) g.latest = t;
    }
  }
  const points = [...byState.values()].map((g) => {
    const center = usStateCentroid(g.code);
    const sorted = [...g.alerts].sort(
      (a, b) => nwsSeverity(b.severity) - nwsSeverity(a.severity),
    );
    return {
      id: `incidents-alerts:${g.code}`,
      lat: center.lat,
      lon: center.lon,
      title: `${g.alerts.length} active NWS alert${g.alerts.length === 1 ? '' : 's'} · ${center.name}`,
      detail: str(sorted[0].event),
      count: g.alerts.length,
      severity: g.severity,
      country: 'US',
      place: center.name,
      time: g.latest,
      approximate: true, // state-level position by design
      items: sorted.slice(0, MAX_ITEMS).map(alertItem),
    };
  });
  return { points, total: placed };
}

/** Pull article links out of a GDELT GEO `html` blob. Tolerant: falls back to the place name. */
export function parseGdeltLinks(html) {
  const out = [];
  for (const m of str(html).matchAll(
    /<a\s[^>]*href=["']([^"']+)["'][^>]*>([^<]{3,})<\/a>/gi,
  )) {
    let url;
    try {
      url = new URL(m[1]);
    } catch {
      continue;
    }
    if (!['http:', 'https:'].includes(url.protocol)) continue;
    out.push({
      text: m[2].replace(/\s+/g, ' ').trim().slice(0, 180),
      url: url.href,
    });
    if (out.length >= MAX_ITEMS) break;
  }
  return out;
}

const inBox = (lat, lon, b) =>
  lat >= b.south && lat <= b.north && lon >= b.west && lon <= b.east;

/**
 * GDELT GEO 2.0 point data (GeoJSON): one point per geolocated news cluster.
 * 757 focus keeps only clusters inside Hampton Roads.
 */
export function normalizeGdeltEvents(payload, focus = 'world') {
  const features = Array.isArray(payload?.features) ? payload.features : [];
  const rows = [];
  for (const f of features) {
    const [lon, lat] = f?.geometry?.coordinates || [];
    if (!Number.isFinite(lat) || !Number.isFinite(lon)) continue;
    if (focus === '757' && !inBox(lat, lon, HAMPTON_ROADS_BBOX)) continue;
    const props = f.properties || {};
    const count = Math.max(1, Number(props.count) || 1);
    rows.push({
      lat,
      lon,
      count,
      name: str(props.name) || 'Unnamed place',
      links: parseGdeltLinks(props.html),
    });
  }
  const maxCount = Math.max(1, ...rows.map((r) => r.count));
  const points = rows
    .sort((a, b) => b.count - a.count)
    .slice(0, 200)
    .map((r, i) => ({
      id: `incidents-news:${r.lat.toFixed(2)},${r.lon.toFixed(2)}:${i}`,
      lat: r.lat,
      lon: r.lon,
      title: r.links[0]?.text || `News activity · ${r.name}`,
      detail: `${r.count} article${r.count === 1 ? '' : 's'}`,
      count: r.count,
      severity: Math.min(1, Math.log10(r.count + 1) / Math.log10(maxCount + 1)),
      country: 'US',
      place: r.name,
      time: null, // GEO point data is a rolling window, not per-article times
      approximate: false,
      items: (r.links.length
        ? r.links
        : [
            {
              text: `${r.count} recent article${r.count === 1 ? '' : 's'} mention this place`,
            },
          ]
      ).map((l) => ({ text: l.text })),
    }));
  return { points, total: rows.length };
}

// Lean on purpose: GDELT's GEO API 404s on over-complex queries (the old
// 10-clause list with quoted phrases was returning HTTP 404). Five single-word
// terms cover the major physical emergencies and reliably return.
const EVENT_TERMS = 'shooting OR explosion OR wildfire OR tornado OR flooding';
const HAMPTON_ROADS_TERMS =
  '(Norfolk OR "Virginia Beach" OR Chesapeake OR "Newport News" OR Hampton OR Portsmouth OR Suffolk OR Williamsburg)';

/** NWS alerts URL: US-wide, or only the alerts covering Norfolk's point. */
export function nwsAlertsUrl(focus) {
  const params = new URLSearchParams({
    status: 'actual',
    message_type: 'alert',
  });
  if (focus === '757') params.set('point', `${NORFOLK.lat},${NORFOLK.lon}`);
  return `https://api.weather.gov/alerts/active?${params}`;
}

/** GDELT GEO URL: US incident-type news, or Hampton Roads place names over 48h. */
export function gdeltGeoUrl(focus) {
  const query =
    focus === '757'
      ? `${HAMPTON_ROADS_TERMS} sourcecountry:US`
      : `(${EVENT_TERMS}) sourcecountry:US`;
  const params = new URLSearchParams({
    query,
    format: 'GeoJSON',
    timespan: focus === '757' ? '48h' : '24h',
  });
  return `https://api.gdeltproject.org/api/v2/geo/geo?${params}`;
}

// Reported US cyber incidents (ransomware, breaches, hacks on towns, schools,
// hospitals, utilities). Deliberately LEAN — GDELT's GEO API 404s on
// over-complex queries, so a short term list is both more reliable and cyber-
// focused. These are NEWS LEADS geolocated to where GDELT places the story, not
// attack telemetry: titles are the real headlines, honestly labeled as reports.
const CYBER_TERMS = '(cyberattack OR ransomware OR "data breach" OR hacked)';
const CYBER_QUERY = `${CYBER_TERMS} sourcecountry:US`;
const NEWS_QUERY = `(${EVENT_TERMS}) sourcecountry:US`;

/** GDELT GEO URL for reported US cyber incidents (US-wide, 72h — cyber news is sparser). */
export function gdeltCyberUrl() {
  const params = new URLSearchParams({ query: CYBER_QUERY, format: 'GeoJSON', timespan: '72h' });
  return `https://api.gdeltproject.org/api/v2/geo/geo?${params}`;
}

/**
 * Reuse the GDELT GEO normalizer, then re-label as cyber incidents: a distinct
 * id namespace (so the layer is its own), and a "Reported cyber incident · place"
 * title where there is no headline. Real headlines are kept verbatim — these are
 * leads, cited to their source, never presented as confirmed telemetry.
 */
export function normalizeGdeltCyber(payload) {
  const base = normalizeGdeltEvents(payload, 'world');
  const points = base.points.map((p) => ({
    ...p,
    id: p.id.replace(/^incidents-news:/, 'incidents-cyber:'),
    title: /^News activity ·/.test(p.title) ? `Reported cyber incident · ${p.place}` : p.title,
    kind: 'reported-cyber',
  }));
  return { points, total: base.total };
}

// ── Fallback: GDELT DOC 2.0 API ────────────────────────────────────────────
// GEO 2.0 (the geolocated feed) can 404 for long stretches. The DOC 2.0 API is
// the maintained full-text sibling, but it returns ARTICLES with no coordinates.
// So we place each article at the US state named in its headline (honest —
// position from the place in the story, like GDELT does), or the US centroid
// when no state is named. Always marked approximate; it never claims a precise
// spot. When GEO recovers, the city-precise layer takes over again.

const US_CENTROID = Object.freeze({ lat: 39.83, lon: -98.58 });

/** GDELT seendate ("20261210T153000Z") → ISO, or null. */
function gdeltDate(v) {
  const m = /^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z$/.exec(str(v));
  return m ? `${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6]}Z` : null;
}

/** GDELT DOC 2.0 API URL (maintained full-text API) — the fallback when GEO is down. */
export function gdeltDocUrl(query, timespan = '72h') {
  const params = new URLSearchParams({
    query, mode: 'ArtList', format: 'json', timespan, maxrecords: '75', sort: 'datedesc',
  });
  return `https://api.gdeltproject.org/api/v2/doc/doc?${params}`;
}

export const gdeltCyberDocUrl = () => gdeltDocUrl(CYBER_QUERY, '72h');
export const gdeltNewsDocUrl = () => gdeltDocUrl(NEWS_QUERY, '24h');

/**
 * Normalize DOC 2.0 ArtList JSON into the shared point shape. No coordinates in
 * the source, so every point is `approximate: true`, placed at the headline's US
 * state (or the US centroid). Real headlines are kept and cited.
 */
export function normalizeGdeltDocIncidents(payload, { idPrefix = 'incidents-doc', titlePrefix = '' } = {}) {
  const articles = Array.isArray(payload?.articles) ? payload.articles : [];
  const seen = new Set();
  const points = [];
  for (const a of articles) {
    const title = str(a?.title);
    const url = str(a?.url);
    const key = url || title;
    if (!title || seen.has(key)) continue;
    seen.add(key);
    const code = detectUsState(title);
    const center = code ? usStateCentroid(code) : null;
    points.push({
      id: `${idPrefix}:doc:${points.length}`,
      lat: center ? center.lat : US_CENTROID.lat,
      lon: center ? center.lon : US_CENTROID.lon,
      title: titlePrefix ? `${titlePrefix}${title}` : title,
      detail: center ? `${center.name} · reported (approx.)` : 'United States · reported (approx.)',
      count: 1,
      severity: 0.5,
      country: 'US',
      place: center ? center.name : 'United States (approx.)',
      time: gdeltDate(a?.seendate),
      approximate: true, // DOC has no coordinates — state/US-level placement only
      items: [{ text: title, url: url || undefined }],
      kind: 'reported-doc',
    });
    if (points.length >= 60) break;
  }
  return { points, total: points.length };
}

// ── Fallback source #2: a cyber-news RSS feed on a DIFFERENT host ────────────
// GDELT's DOC fallback shares GEO's host (api.gdeltproject.org), so a host-level
// connect timeout kills both. This RSS feed is on an unrelated, reliable host, so
// it keeps working exactly when GDELT is unreachable. Default: The Record, which
// covers US municipal / school / hospital / utility incidents (the cases that
// prompted this). Override with INCIDENTS_CYBER_RSS if you prefer another outlet.
export const RSS_CYBER_FEEDS = Object.freeze([
  'https://therecord.media/feed/',
  'https://www.bleepingcomputer.com/feed/',
  'https://www.databreaches.net/feed/',
  'https://statescoop.com/feed/', // US state & local government tech/cyber
  'https://edscoop.com/feed/', // US K-12 + higher-ed cyber
  'https://krebsonsecurity.com/feed/',
]);
export const RSS_CYBER_URL = RSS_CYBER_FEEDS[0]; // back-compat (single-feed callers/tests)

function decodeEntities(s) {
  return String(s || '')
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&lt;/g, '<').replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"').replace(/&#0?39;/g, "'").replace(/&apos;/g, "'")
    .replace(/&amp;/g, '&')
    .replace(/\s+/g, ' ')
    .trim();
}

/** Minimal RSS 2.0 / Atom reader → [{ title, link, desc, time }]. Tolerant by design. */
export function parseRssCyberItems(xml) {
  const items = String(xml || '').match(/<(item|entry)\b[\s\S]*?<\/\1>/gi) || [];
  const out = [];
  for (const item of items) {
    const tag = (n) => item.match(new RegExp(`<${n}\\b[^>]*>([\\s\\S]*?)</${n}>`, 'i'))?.[1] ?? '';
    const title = decodeEntities(tag('title'));
    if (!title) continue;
    const href = item.match(/<link\b[^>]*href="([^"]+)"/i)?.[1];
    const link = decodeEntities(href || tag('link'));
    const date = Date.parse(decodeEntities(tag('pubDate') || tag('updated') || tag('published')));
    out.push({
      title,
      link: /^https:\/\//.test(link) ? link : '',
      desc: decodeEntities(tag('description') || tag('summary')),
      time: Number.isFinite(date) ? new Date(date).toISOString() : null,
    });
  }
  return out;
}

/**
 * Normalize HHS OCR healthcare-breach records (served by the n8n `hhs-breaches`
 * webhook — n8n does the scraping/CSV parsing; F.A.N.G.S just plots clean JSON).
 * Accepts `{ items: [...] }` or a bare array; each record carries at least a US
 * `state` (code or name). One dot per state: breach count + affected total +
 * the entities, at the state centroid. Approximate (HHS gives the covered
 * entity's state, not an address) and honest — these are confirmed filings.
 */
export function normalizeHhsBreaches(payload) {
  const items = Array.isArray(payload) ? payload : Array.isArray(payload?.items) ? payload.items : [];
  const byState = new Map();
  for (const it of items) {
    const c = usStateCentroid(str(it?.state));
    if (!c) continue; // need a US state to place it
    if (!byState.has(c.code)) byState.set(c.code, []);
    byState.get(c.code).push(it);
  }
  const points = [];
  for (const [, recs] of byState) {
    const c = usStateCentroid(recs[0].state);
    const affected = recs.reduce((n, r) => n + (Number(r.individuals) || 0), 0);
    let latest = null;
    for (const r of recs) {
      const t = Date.parse(str(r.submitted || r.date || ''));
      if (Number.isFinite(t)) {
        const iso = new Date(t).toISOString();
        if (!latest || iso > latest) latest = iso;
      }
    }
    points.push({
      id: `hhs-breaches:${c.code}`,
      lat: c.lat,
      lon: c.lon,
      country: 'US',
      place: c.name,
      title: `${recs.length} breach${recs.length > 1 ? 'es' : ''}`,
      detail: affected ? `${c.name} · ${affected.toLocaleString('en-US')} affected` : c.name,
      count: recs.length,
      severity: 0.6,
      time: latest,
      approximate: true, // HHS gives the covered entity's state, not an address
      items: recs.slice(0, 12).map((r) => ({
        text: `${str(r.entity) || str(r.name) || 'Unknown entity'}${r.individuals ? ` — ${Number(r.individuals).toLocaleString('en-US')}` : ''}${r.breachType || r.type ? ` · ${str(r.breachType || r.type)}` : ''}`,
      })),
      kind: 'hhs-breach',
    });
  }
  return { points, total: points.length };
}

// State Attorney General breach-notification notices, aggregated across many
// state portals by a config-driven n8n workflow and served as one clean feed.
// Same contract as HHS but each notice may carry a `url` to the AG filing.
// State-level/approximate: AG notices give the covered entity's state, not an
// address. DEGRADED until the n8n workflow is imported + active.
// A finite, in-range coordinate pair from an item, or null. Used to place a
// record precisely only when an upstream step (the n8n geocoder) actually
// resolved a real city/address — never guessed. Everything else stays
// state-level/approximate.
function itemLatLon(it) {
  const lat = Number(it?.lat), lon = Number(it?.lon);
  if (!Number.isFinite(lat) || !Number.isFinite(lon)) return null;
  if (lat < -90 || lat > 90 || lon < -180 || lon > 180) return null;
  if (lat === 0 && lon === 0) return null; // null-island sentinel, not a place
  return { lat, lon };
}

export function normalizeAgBreaches(payload) {
  const items = Array.isArray(payload) ? payload : Array.isArray(payload?.items) ? payload.items : [];
  const points = [];
  const byState = new Map();
  for (const it of items) {
    const geo = itemLatLon(it);
    if (geo) {
      // Precise placement: a real geocoded location (city/address), not a centroid.
      const label = str(it.place) || str(it.city) || str(it.state) || 'US';
      points.push({
        id: `ag-breach:geo:${points.length}`,
        lat: geo.lat,
        lon: geo.lon,
        country: 'US',
        place: label,
        title: str(it.entity) || str(it.name) || 'AG breach notice',
        detail: `${label}${it.individuals ? ` · ${Number(it.individuals).toLocaleString('en-US')} affected` : ''}`,
        count: 1,
        severity: 0.55,
        time: (() => { const t = Date.parse(str(it.submitted || it.date || it.reported || '')); return Number.isFinite(t) ? new Date(t).toISOString() : null; })(),
        approximate: false,
        precision: 'exact',
        items: [{ text: `${str(it.entity) || str(it.name) || 'Unknown entity'}${it.breachType || it.type ? ` · ${str(it.breachType || it.type)}` : ''}`, url: safeLink(it.url) }],
        kind: 'ag-breach',
      });
      continue;
    }
    const c = usStateCentroid(str(it?.state));
    if (!c) continue; // no coords and no US state → can't place it honestly
    if (!byState.has(c.code)) byState.set(c.code, []);
    byState.get(c.code).push(it);
  }
  for (const [, recs] of byState) {
    const c = usStateCentroid(recs[0].state);
    const affected = recs.reduce((n, r) => n + (Number(r.individuals) || 0), 0);
    let latest = null;
    for (const r of recs) {
      const t = Date.parse(str(r.submitted || r.date || r.reported || ''));
      if (Number.isFinite(t)) {
        const iso = new Date(t).toISOString();
        if (!latest || iso > latest) latest = iso;
      }
    }
    points.push({
      id: `ag-breach:${c.code}`,
      lat: c.lat,
      lon: c.lon,
      country: 'US',
      place: c.name,
      title: `${recs.length} AG notice${recs.length > 1 ? 's' : ''}`,
      detail: affected ? `${c.name} · ${affected.toLocaleString('en-US')} affected` : c.name,
      count: recs.length,
      severity: 0.55,
      time: latest,
      approximate: true, // AG notice gives the entity's state, not an address
      precision: 'state',
      items: recs.slice(0, 12).map((r) => ({
        text: `${str(r.entity) || str(r.name) || 'Unknown entity'}${r.individuals ? ` — ${Number(r.individuals).toLocaleString('en-US')}` : ''}${r.breachType || r.type ? ` · ${str(r.breachType || r.type)}` : ''}`,
        url: safeLink(r.url),
      })),
      kind: 'ag-breach',
    });
  }
  return { points, total: points.length };
}

/**
 * Normalize SEC 8-K cyber-incident disclosures (Item 1.05), served by the n8n
 * `sec-cyber` webhook. These are public companies disclosing a MATERIAL cyber
 * incident — authoritative and distinct from news leads. n8n resolves each
 * filer's state (from EDGAR); F.A.N.G.S groups by state. Approximate (filer's
 * business state, not an incident address).
 */
export function normalizeSecCyber(payload) {
  const items = Array.isArray(payload) ? payload : Array.isArray(payload?.items) ? payload.items : [];
  const byState = new Map();
  for (const it of items) {
    const c = usStateCentroid(str(it?.state));
    if (!c) continue;
    if (!byState.has(c.code)) byState.set(c.code, []);
    byState.get(c.code).push(it);
  }
  const points = [];
  for (const [, recs] of byState) {
    const c = usStateCentroid(recs[0].state);
    let latest = null;
    for (const r of recs) {
      const t = Date.parse(str(r.date || r.filed || ''));
      if (Number.isFinite(t)) {
        const iso = new Date(t).toISOString();
        if (!latest || iso > latest) latest = iso;
      }
    }
    points.push({
      id: `sec-cyber:${c.code}`,
      lat: c.lat,
      lon: c.lon,
      country: 'US',
      place: c.name,
      title: `${recs.length} disclosure${recs.length > 1 ? 's' : ''}`,
      detail: `${c.name} · SEC 8-K Item 1.05`,
      count: recs.length,
      severity: 0.6,
      time: latest,
      approximate: true, // filer's business state, not an incident address
      items: recs.slice(0, 12).map((r) => ({ text: str(r.entity) || 'Unknown filer', url: safeLink(r.url) })),
      kind: 'sec-cyber',
    });
  }
  return { points, total: points.length };
}

/**
 * Normalize a cyber-news RSS feed into the shared point shape. Keeps only items
 * naming a US state (honest: that's the location, from the story itself), places
 * them at the state centroid, marks them approximate, and cites the headline.
 */
export function normalizeRssCyber(xml) {
  const seen = new Set();
  const points = [];
  for (const it of parseRssCyberItems(xml)) {
    const key = it.link || it.title;
    if (seen.has(key)) continue;
    const code = detectUsState(`${it.title} ${it.desc}`);
    if (!code) continue; // no US state named → can't place it honestly; skip
    seen.add(key);
    const center = usStateCentroid(code);
    points.push({
      id: `incidents-cyber:rss:${points.length}`,
      lat: center.lat,
      lon: center.lon,
      title: it.title,
      detail: `${center.name} · reported (approx.)`,
      count: 1,
      severity: 0.5,
      country: 'US',
      place: center.name,
      time: it.time,
      approximate: true, // RSS gives no coordinates — state-level placement only
      items: [{ text: it.title, url: safeLink(it.link) }],
      kind: 'reported-rss',
    });
    if (points.length >= 60) break;
  }
  return { points, total: points.length };
}
