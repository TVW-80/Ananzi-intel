/**
 * V.E.N.O.M globe icons: drawn SVG, not font glyphs, so they read as targeting
 * hardware rather than map pins. Each is a `data:` URI for a Cesium billboard
 * (Cesium text labels are not allowed on the globe; see src/noCesiumLabels.test.mjs).
 *
 *   reticle    malware C2 server: crimson crosshair with bracket corners
 *   framework  red-team framework C2 (Cobalt Strike, Sliver…): diamond reticle, acid core
 *   strike     attacker origin firing CVEs: two fangs over a burst
 *   drop       a CVE that just gained a public weapon: an acid venom drop
 *
 * Pure and memoized; no Cesium import, so it runs under node --test.
 */
export const VENOM_COLORS = Object.freeze({
  void: '#070506',
  crimson: '#ff1f45',
  blood: '#a3001f',
  acid: '#b6ff2e',
  amber: '#ffaa1f',
  bone: '#ece3d8',
});

const CACHE = new Map();
const OUTLINE = '#070506';

const SHAPES = {
  reticle: (c) =>
    `<circle cx="32" cy="32" r="13" fill="${c}" fill-opacity="0.14" stroke="${c}" stroke-width="2.5"/>` +
    `<circle cx="32" cy="32" r="3.2" fill="${c}"/>` +
    `<path d="M32 6v12M32 46v12M6 32h12M46 32h12" stroke="${c}" stroke-width="2.5" stroke-linecap="square"/>` +
    `<path d="M10 18V10h8M46 10h8v8M54 46v8h-8M18 54h-8v-8" fill="none" stroke="${c}" stroke-width="2" stroke-opacity="0.75"/>`,
  framework: (c, k) =>
    `<path d="M32 6L58 32L32 58L6 32Z" fill="${c}" fill-opacity="0.12" stroke="${c}" stroke-width="2.5"/>` +
    `<path d="M32 18L46 32L32 46L18 32Z" fill="none" stroke="${c}" stroke-width="1.5" stroke-opacity="0.7"/>` +
    `<circle cx="32" cy="32" r="5" fill="${k}"/>` +
    `<path d="M32 0v10M32 54v10M0 32h10M54 32h10" stroke="${c}" stroke-width="2"/>`,
  strike: (c, k) =>
    `<path d="M32 4L37 22L54 12L44 28L62 32L44 36L54 52L37 42L32 60L27 42L10 52L20 36L2 32L20 28L10 12L27 22Z" ` +
    `fill="${c}" fill-opacity="0.22" stroke="${c}" stroke-width="1.5" stroke-linejoin="round"/>` +
    `<path d="M21 20Q24 38 28 46Q30 36 30 22Z M43 20Q40 38 36 46Q34 36 34 22Z" fill="${k}" stroke="${OUTLINE}" stroke-width="1.5"/>`,
  drop: (c) =>
    `<path d="M32 4C32 4 14 28 14 40a18 18 0 0 0 36 0C50 28 32 4 32 4Z" fill="${c}" fill-opacity="0.85" ` +
    `stroke="${OUTLINE}" stroke-width="2.5"/>` +
    `<path d="M24 40a8 8 0 0 0 8 8" fill="none" stroke="${OUTLINE}" stroke-width="2" stroke-opacity="0.55"/>` +
    `<circle cx="26" cy="34" r="3" fill="#ffffff" fill-opacity="0.65"/>`,
};

export const ICON_KINDS = Object.freeze(Object.keys(SHAPES));

/**
 * @param {'reticle'|'framework'|'strike'|'drop'} kind
 * @param {string} [color]   main colour (defaults per kind)
 * @param {string} [accent]  second colour, for the framework core and the fangs
 * @returns {string} data:image/svg+xml URI
 */
export function venomIcon(kind, color, accent) {
  const shape = SHAPES[kind];
  if (!shape) throw new Error(`unknown VENOM icon: ${kind}`);
  const c = color || DEFAULT_COLOR[kind];
  const k = accent || DEFAULT_ACCENT[kind];
  const key = `${kind}|${c}|${k}`;
  const hit = CACHE.get(key);
  if (hit) return hit;
  const safe = (v) => String(v).replace(/[^#a-zA-Z0-9(),.%\s-]/g, '');
  const svg =
    `<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" viewBox="0 0 64 64">` +
    shape(safe(c), safe(k)) +
    `</svg>`;
  const uri = `data:image/svg+xml,${encodeURIComponent(svg)}`;
  CACHE.set(key, uri);
  return uri;
}

const DEFAULT_COLOR = {
  reticle: VENOM_COLORS.crimson,
  framework: VENOM_COLORS.crimson,
  strike: VENOM_COLORS.amber,
  drop: VENOM_COLORS.acid,
};
const DEFAULT_ACCENT = {
  reticle: VENOM_COLORS.crimson,
  framework: VENOM_COLORS.acid,
  strike: VENOM_COLORS.bone,
  drop: VENOM_COLORS.acid,
};

/** Cesium billboard options for a VENOM icon (Cesium passed in to stay testable). */
export function venomBillboard(
  Cesium,
  kind,
  { size = 30, color, accent } = {},
) {
  return {
    image: venomIcon(kind, color, accent),
    width: Math.round(size),
    height: Math.round(size),
    verticalOrigin: Cesium.VerticalOrigin.CENTER,
    horizontalOrigin: Cesium.HorizontalOrigin.CENTER,
    scaleByDistance: new Cesium.NearFarScalar(1.5e6, 1.15, 4.0e7, 0.65),
    // depth-tested like FANGS markers: the globe hides the far side
  };
}
