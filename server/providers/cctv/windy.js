/**
 * Windy Webcams (global) — the largest public webcam repository, as a FANGS
 * camera source. This is the "observation network" layer's global tier: tens of
 * thousands of public webcams (cities, harbours, airports, traffic, beaches),
 * shown as nearby contextual sensors, never as evidence that an attacker or
 * victim is visible.
 *
 * Keyless-first, honest degradation: Windy requires a free API key, so without
 * WINDY_API_KEY this source simply contributes nothing — the globe is unaffected.
 * Image URLs returned by Windy are token-secured and EXPIRE (~10 min on the free
 * tier), so the frame url rides along from each fetch and the catalog's periodic
 * re-fetch refreshes it; a stale token yields HTTP 401 on the image, handled by
 * the client's normal frame fallback. Attribution ("Powered by Windy.com") is
 * carried on every record, as Windy's terms require.
 *
 * Response shape per the Windy Webcams API v3 (verified against the official
 * migration guide, 2026-12-05):
 *   GET /webcams/api/v3/webcams?include=images,location,categories,urls&limit=50&offset=N
 *   header X-WINDY-API-KEY: <key>
 *   → { total, webcams: [{ webcamId, status, title, categories:[{id,name}],
 *        images:{ current:{ icon, thumbnail, preview, ... } },
 *        location:{ city, region, country, country_code, latitude, longitude },
 *        urls:{ detail } }] }
 */

import { CCTV_SOURCE_FETCH_TIMEOUT_MS } from './constants.js';
import { fallbackHeadingFromId } from './normalize.js';

export const WINDY_WEBCAMS_URL = 'https://api.windy.com/webcams/api/v3/webcams';
const PAGE = 50; // Windy v3 caps `limit` at 50 per request
const DEFAULT_MAX = 150;

/**
 * Pure: one Windy v3 webcam record → a FANGS camera source, or null if unusable
 * (inactive, no coordinates, or no image URL). Defensive about field presence.
 */
export function windyWebcamToSource(w) {
  if (!w || typeof w !== 'object') return null;
  if (w.status && w.status !== 'active') return null;
  const loc = w.location || {};
  // Number(null) is 0, which would wrongly pass as valid coordinates — guard it.
  const lat = loc.latitude == null ? NaN : Number(loc.latitude);
  const lon = loc.longitude == null ? NaN : Number(loc.longitude);
  if (!Number.isFinite(lat) || !Number.isFinite(lon)) return null;
  if (Math.abs(lat) > 90 || Math.abs(lon) > 180) return null;
  const current = (w.images && w.images.current) || {};
  // Free tier returns only small sizes; take the largest available.
  const imageUrl = current.preview || current.thumbnail || current.icon || '';
  if (!imageUrl) return null;

  const id = `windy-${w.webcamId}`;
  const title = String(w.title || '').trim();
  const category = Array.isArray(w.categories) && w.categories[0]
    ? String(w.categories[0].name || '').trim()
    : '';
  const city = String(loc.city || loc.region || loc.country || '').trim();

  const source = {
    id,
    name: (title || `Windy webcam ${w.webcamId}`).slice(0, 160),
    city: city || 'Worldwide',
    cityId: 'windy-global',
    provider: 'Windy Webcams',
    lat,
    lon,
    // Windy gives no bearing, so the pose uses a wide scenic prior refined by the
    // client's ground snap — many webcams are panoramic views, not street poles.
    headingDeg: fallbackHeadingFromId(id),
    headingConfidence: 'low',
    pitchDeg: -12,
    fovDeg: 50,
    rangeM: 300,
    mountHeightM: 12,
    feedType: 'image',
    url: imageUrl,
    snapshotUrl: imageUrl,
    sourceKind: 'windy-webcams',
    license: 'Webcams powered by Windy.com (api.windy.com/webcams), per Windy API terms',
    credit: 'Powered by Windy.com',
  };
  if (category) source.category = category;
  if (loc.country_code) source.country = String(loc.country_code).toUpperCase();
  if (w.urls && w.urls.detail) source.detailUrl = String(w.urls.detail);
  return source;
}

/**
 * Fetch global Windy webcams, paginating to `max`. Key-gated and best-effort:
 * returns [] without a key, and returns whatever it has on any error.
 * @returns {Promise<Array<object>>} normalized camera source objects
 */
export async function loadWindyWebcams({
  fetchImpl = (...a) => fetch(...a),
  apiKey = process.env.WINDY_API_KEY,
  max = Number(process.env.CCTV_WINDY_MAX_SOURCES) || DEFAULT_MAX,
  base = WINDY_WEBCAMS_URL,
} = {}) {
  const key = String(apiKey || '').trim();
  if (!key) return []; // keyless-first — Windy is simply absent without a key
  const cap = Math.max(1, Math.min(500, Math.floor(Number(max) || DEFAULT_MAX)));
  const out = [];
  try {
    for (let offset = 0; offset < cap; offset += PAGE) {
      const limit = Math.min(PAGE, cap - offset);
      const url = `${base}?include=images,location,categories,urls&lang=en&limit=${limit}&offset=${offset}`;
      // eslint-disable-next-line no-await-in-loop
      const resp = await fetchImpl(url, {
        headers: { 'X-WINDY-API-KEY': key, Accept: 'application/json' },
        signal: AbortSignal.timeout(CCTV_SOURCE_FETCH_TIMEOUT_MS),
      });
      if (!resp.ok) { console.warn('[CCTV] Windy webcams fetch failed:', resp.status); break; }
      // eslint-disable-next-line no-await-in-loop
      const data = await resp.json();
      const list = Array.isArray(data && data.webcams) ? data.webcams : [];
      if (!list.length) break;
      for (const w of list) { const s = windyWebcamToSource(w); if (s) out.push(s); }
      if (out.length >= cap || list.length < limit) break; // hit the cap or the end
    }
    const capped = out.slice(0, cap);
    console.log(`[CCTV] Loaded Windy webcam sources: ${capped.length}`);
    return capped;
  } catch (error) {
    console.warn('[CCTV] Windy webcams error:', error && error.message ? error.message : error);
    return out.slice(0, cap); // best-effort: keep whatever pages succeeded
  }
}
