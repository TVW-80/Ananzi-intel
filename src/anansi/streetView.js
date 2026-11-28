/**
 * Street-level imagery for an attack origin, honest about coverage.
 *
 * An IP geolocates to an AREA, not an address, so "street view of the attacker"
 * really means "look at the neighbourhood / datacenter this traces to". Coverage
 * is the catch: the free crowd-sourced providers (Mapillary/KartaView/Panoramax)
 * are sparse-to-empty at most attack origins, and Google's is near-global but
 * needs a key. So we try, in order, whatever will actually show something:
 *
 *   1. the free street-level layer, if the user has a provider lit and it has a
 *      photo near the point (openNearest returns false otherwise — a safe no-op);
 *   2. Google Street View, if GOOGLE_MAPS_API_KEY is set AND a pano exists there
 *      (the metadata endpoint is free and says so before we embed an image);
 *   3. the aerial fallback — fly the globe down to the area (always works).
 *
 * A direct "Open in Google Street View" link is offered regardless (keyless).
 */

// ── bridge: the street-level app layer registers its opener here, so the attack
// map can try it without a hard dependency on that stateful subsystem. ──────────
let _opener = null;
/** @param {(point: {lat:number, lon:number}) => Promise<boolean>} fn */
export function registerStreetViewOpener(fn) { _opener = typeof fn === 'function' ? fn : null; }
export function clearStreetViewOpener() { _opener = null; }
/** True when a lit free provider had a photo near the point and opened it. */
export async function tryFreeStreetView(point) {
  if (!_opener) return false;
  try { return Boolean(await _opener(point)); } catch { return false; }
}

const near = (n) => Number(n).toFixed(6);
/** Interactive Google Street View at a point — keyless, opens in Google Maps. */
export function googlePanoUrl(lat, lon) {
  return `https://www.google.com/maps/@?api=1&map_action=pano&viewpoint=${near(lat)},${near(lon)}`;
}
/** Free metadata probe: tells us if a pano exists before we request a (billed) image. */
export function googleMetaUrl(lat, lon, key) {
  return `https://maps.googleapis.com/maps/api/streetview/metadata?location=${near(lat)},${near(lon)}&key=${encodeURIComponent(key)}`;
}
/** A static Street View photo at a point. */
export function googleStaticUrl(lat, lon, key, { size = '640x400', fov = 90 } = {}) {
  return `https://maps.googleapis.com/maps/api/streetview?size=${size}&location=${near(lat)},${near(lon)}&fov=${fov}&key=${encodeURIComponent(key)}`;
}

const mapsKey = () => (typeof globalThis !== 'undefined' && globalThis.window?.__GOOGLE_MAPS_API_KEY__) || null;

/** A minimal in-app panel showing the Google static photo + an interactive link. */
function showGooglePanel(doc, lat, lon, key, place) {
  doc.getElementById('anansi-streetview')?.remove();
  const panel = doc.createElement('div');
  panel.id = 'anansi-streetview';
  panel.className = 'anansi-streetview';
  panel.setAttribute('role', 'dialog');
  panel.setAttribute('aria-label', 'Street-level view');
  const head = doc.createElement('div');
  head.className = 'anansi-streetview-head';
  const title = doc.createElement('span');
  title.textContent = `Street view · ${place || `${near(lat)}, ${near(lon)}`}`;
  const close = doc.createElement('button');
  close.type = 'button';
  close.className = 'threat-popover-close';
  close.setAttribute('aria-label', 'Close street view');
  close.textContent = '×';
  close.addEventListener('click', () => panel.remove());
  head.append(title, close);
  const img = doc.createElement('img');
  img.className = 'anansi-streetview-img';
  img.alt = 'Google Street View of the area this address geolocates to';
  img.loading = 'lazy';
  img.src = googleStaticUrl(lat, lon, key);
  const foot = doc.createElement('div');
  foot.className = 'anansi-streetview-foot';
  const link = doc.createElement('a');
  link.href = googlePanoUrl(lat, lon);
  link.target = '_blank';
  link.rel = 'noopener noreferrer';
  link.textContent = 'Open interactive Street View ↗';
  const note = doc.createElement('span');
  note.className = 'anansi-streetview-note';
  note.textContent = 'The ISP/datacenter area — not the attacker’s address.';
  foot.append(link, note);
  panel.append(head, img, foot);
  doc.body.append(panel);
  return panel;
}

/**
 * Run the fallback chain for one origin. Returns which source answered:
 * 'free' | 'google' | 'aerial'. Pure-ish: all effects are injected.
 */
export async function openStreetView(point, { flyToArea, doc = (typeof document !== 'undefined' ? document : null), fetchImpl, key } = {}) {
  const { lat, lon, accuracyKm, place } = point || {};
  if (!Number.isFinite(lat) || !Number.isFinite(lon)) return 'none';
  const fetcher = fetchImpl || (typeof fetch !== 'undefined' ? fetch : null);
  const k = key || mapsKey();

  // 1) free crowd-sourced providers (only if one is lit and has coverage)
  if (await tryFreeStreetView({ lat, lon })) return 'free';

  // 2) Google, but only when a pano actually exists there (free metadata check)
  if (k && fetcher && doc) {
    try {
      const meta = await fetcher(googleMetaUrl(lat, lon, k)).then((r) => r.json());
      if (meta && meta.status === 'OK') { showGooglePanel(doc, lat, lon, k, place); return 'google'; }
    } catch { /* fall through to aerial */ }
  }

  // 3) aerial fallback — always available
  flyToArea?.(lat, lon, accuracyKm);
  return 'aerial';
}
