/**
 * Ananzi Attack Map. Data: /api/attackmap (server/providers/anansi/attack-map.js).
 *
 *   glowing crosshair icon         a place attacks come from (country, or a city we
 *                                  could pin to the attacker's address), coloured by the
 *                                  attack type it sends most — drawn where the attacker
 *                                  is, with NO arc, because these feeds carry no victim
 *   biohazard glyph                malware control servers (ThreatFox / C2 / SSLBL)
 *   envelope glyph                 phishing sites (OpenPhish)
 *   amber dotted arcs / rings      internet route hijacks / leaks (Cloudflare BGP)
 *   The whole world shows at once — there is no 757 filter here.
 *   pink dashed arcs               Cloudflare Radar DDoS origin → target pairs
 *   purple dots                    malware command servers (ThreatFox)
 *   HUD                            estimated counter, attack types, a rotating
 *                                  view (sources / ports / DDoS industries /
 *                                  DDoS targets / exposed worldwide), alert ticker,
 *                                  and BRIEF: every alert in plain English AND
 *                                  technical terms, a legend, and source status
 *
 * Every arc and dot is clickable; popup lines carry the same two voices.
 * The counter is an estimate at DShield's daily average rate and says so.
 *
 * Personal research tooling: English-only by design (see scripts/i18n.mjs).
 */
import * as Cesium from 'cesium';
import { registerPickOwner, unregisterPickOwner } from '../data/pickRegistry.js';
import { governorRequestRender, holdContinuousRender, releaseContinuousRender } from '../renderGovernor.js';
import { POINT_LIFT_M, attachThreatClick, detachThreatClick, forgetThreatPoint, registerThreatPoint } from './threatLayers.js';
import { COLORS, renderLegend } from './legend.js';
import { createSitrep } from './sitrep.js';
import { createCoverageBoard } from './coverageBoard.js';
import { glyphBillboard } from './markerIcons.js';
import { buildReplay } from '../data/replayModel.js';
import { createCopilot, groundingContext } from './copilot.js';
import { createCoverageLab, matrixStats, EVIDENCE_UI } from './coverageLab.js';
import { createTrendsBoard } from './trendsBoard.js';
import { createArsenalConsole } from '../venom/arsenalConsole.js';
import { sourceHealth, healthBand } from './sourceHealth.js';
import { cyberStability, stabilityBand } from './cyberStability.js';
import { openStreetView, googlePanoUrl } from './streetView.js';

// Distinct glyph per category (monochrome symbols; coloured by the SVG badge).
const GLYPH = Object.freeze({ source: '⌖', malware: '☣', phishing: '✉', leak: '↻', hijack: '⇄', certwatch: '≈', victim: '◎' });

export const ATTACK_MAP_LAYER = Object.freeze({
  id: 'cyber-attack-map',
  name: 'Attack Map',
  icon: '⌁',
  color: '#ff2b2b',
  source: 'DShield · AbuseIPDB · blocklist.de · Cloudflare Radar · abuse.ch · OTX · GreyNoise · Spamhaus · Tor · CISA KEV · FortiGuard',
  updateInterval: 10 * 60_000,
});

const EARTH_RADIUS_M = 6_371_000;
const ARC_SEGMENTS = 64;
const RENDER_HOLD = 'anansi-attack-map';
const ID_PREFIX = 'attackmap:';
const LABEL_LIMIT = 8;
const DDOS_COLOR = COLORS.ddos; // kept in lockstep with the legend palette
const MALWARE_COLOR = COLORS.malware;

const toRad = (d) => (d * Math.PI) / 180;
const toDeg = (r) => (r * 180) / Math.PI;

/**
 * Great-circle arc from src to dst, lifted into a parabola-like bow.
 * @returns {{lat: number, lon: number, height: number}[]}
 */
export function arcPoints(src, dst, segments = ARC_SEGMENTS) {
  const unit = ({ lat, lon }) => {
    const la = toRad(lat);
    const lo = toRad(lon);
    return [Math.cos(la) * Math.cos(lo), Math.cos(la) * Math.sin(lo), Math.sin(la)];
  };
  const a = unit(src);
  const b = unit(dst);
  const dot = Math.min(1, Math.max(-1, a[0] * b[0] + a[1] * b[1] + a[2] * b[2]));
  const omega = Math.acos(dot);
  const distance = omega * EARTH_RADIUS_M;
  const peak = Math.min(1_600_000, Math.max(120_000, distance * 0.16));
  const out = [];
  for (let i = 0; i <= segments; i++) {
    const t = i / segments;
    let p;
    if (omega < 1e-9) p = a;
    else {
      const s = Math.sin(omega);
      const wa = Math.sin((1 - t) * omega) / s;
      const wb = Math.sin(t * omega) / s;
      p = [wa * a[0] + wb * b[0], wa * a[1] + wb * b[1], wa * a[2] + wb * b[2]];
    }
    const lat = toDeg(Math.atan2(p[2], Math.hypot(p[0], p[1])));
    const lon = toDeg(Math.atan2(p[1], p[0]));
    out.push({ lat, lon, height: Math.sin(Math.PI * t) * peak });
  }
  return out;
}

/**
 * Dedupe the victim ends of directed attacker→victim arcs into one marker per
 * place, sized by how many attacks land there. Pure. `home` (optional) is the
 * vantage point to skip (it's already the red pulse).
 * @param {{from?: {name?: string}, to: {code?: string, name?: string, lat: number, lon: number}, kind: string}[]} directed
 * @returns {{key, name, lat, lon, count, kinds: string[], origins: string[], scale: number}[]}
 */
export function buildVictimMarkers(directed = [], home = null) {
  const byPlace = new Map();
  for (const d of directed) {
    const to = d?.to;
    if (!to || !Number.isFinite(to.lat) || !Number.isFinite(to.lon)) continue;
    if (home && Math.abs(to.lat - home.lat) < 0.6 && Math.abs(to.lon - home.lon) < 0.6) continue;
    const key = to.code || `${to.lat.toFixed(1)},${to.lon.toFixed(1)}`;
    let g = byPlace.get(key);
    if (!g) { g = { key, name: to.name || to.code || 'Unknown', lat: to.lat, lon: to.lon, count: 0, k: new Set(), o: new Set() }; byPlace.set(key, g); }
    g.count += 1;
    if (d.kind) g.k.add(d.kind);
    if (d.from?.name) g.o.add(d.from.name);
  }
  const maxC = Math.max(1, ...[...byPlace.values()].map((v) => v.count));
  return [...byPlace.values()].map((g) => ({
    key: g.key, name: g.name, lat: g.lat, lon: g.lon, count: g.count,
    kinds: [...g.k], origins: [...g.o],
    scale: 0.85 + Math.min(0.9, (g.count / maxC) * 0.9),
  }));
}

/** Gold (weak) → red (strong). */
export function arcColor(weight) {
  const w = Math.max(0, Math.min(1, Number(weight) || 0));
  const lerp = (x, y) => Math.round(x + (y - x) * w);
  return `rgb(${lerp(244, 255)}, ${lerp(207, 43)}, ${lerp(94, 43)})`;
}

/** Counter start: today's estimated total so far at the given rate. */
export function counterStart(perMinute, now = Date.now()) {
  const d = new Date(now);
  const minutes = d.getUTCHours() * 60 + d.getUTCMinutes() + d.getUTCSeconds() / 60;
  return Math.max(0, Math.round(perMinute * minutes));
}

const fmt = (n) => Math.round(n).toLocaleString('en-US');

function el(tag, cls, text) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text !== undefined) node.textContent = text;
  return node;
}

// Threat-score → status color (higher = redder). The number is always shown as
// text beside it, so color is a secondary cue, never the only one.
function scoreColor(score) {
  const s = Number(score) || 0;
  if (s >= 70) return '#ff2b2b'; // red — persistent, multi-source, verified
  if (s >= 40) return '#e8a81a'; // amber — corroborated but not yet entrenched
  return '#8a8f98'; // gray — thin / one-off
}

// One-series sparkline of daily unique attacker IPs, drawn as inline SVG so it
// themes with the HUD. Single series (theme gold), so no legend is needed — the
// caption names it. Peak and latest values are labeled directly on the line.
const SVG_NS = 'http://www.w3.org/2000/svg';
function sparkline(perDay, label) {
  const W = 240; const H = 46; const pad = 5;
  const vals = perDay.map((d) => Math.max(0, Number(d.uniqueIps) || 0));
  const n = vals.length;
  const max = Math.max(1, ...vals);
  const xAt = (i) => pad + (n <= 1 ? (W - 2 * pad) / 2 : (i * (W - 2 * pad)) / (n - 1));
  const yAt = (v) => H - pad - (v / max) * (H - 2 * pad);
  const line = vals.map((v, i) => `${i ? 'L' : 'M'}${xAt(i).toFixed(1)} ${yAt(v).toFixed(1)}`).join(' ');
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('viewBox', `0 0 ${W} ${H}`);
  svg.setAttribute('class', 'attack-map-spark');
  svg.setAttribute('preserveAspectRatio', 'none');
  svg.setAttribute('role', 'img');
  svg.setAttribute('aria-label', `${label}: ${vals.join(', ')}`);
  // filled area under the line for shape at a glance
  const area = document.createElementNS(SVG_NS, 'path');
  area.setAttribute('class', 'attack-map-spark-area');
  area.setAttribute('d', `${line} L${xAt(n - 1).toFixed(1)} ${H - pad} L${xAt(0).toFixed(1)} ${H - pad} Z`);
  const path = document.createElementNS(SVG_NS, 'path');
  path.setAttribute('class', 'attack-map-spark-line');
  path.setAttribute('d', line);
  svg.append(area, path);
  // latest-point marker
  const dot = document.createElementNS(SVG_NS, 'circle');
  dot.setAttribute('class', 'attack-map-spark-dot');
  dot.setAttribute('cx', xAt(n - 1).toFixed(1));
  dot.setAttribute('cy', yAt(vals[n - 1]).toFixed(1));
  dot.setAttribute('r', '2.6');
  svg.append(dot);
  const fig = el('figure', 'attack-map-spark-fig');
  const peak = Math.max(...vals);
  const cap = el('figcaption', 'attack-map-spark-cap', `${label} · peak ${fmt(peak)}, latest ${fmt(vals[n - 1])}`);
  fig.append(svg, cap);
  return fig;
}

// EXPOSURE GAPS — the fusion F.A.N.G.S can do because it owns both halves: the
// honeypot feeds tag live attackers with ATT&CK techniques, and the detection
// harness knows its own evidence tier per technique. Rank each live technique
// worst-first, so the techniques attackers are using that your rules miss float
// to the top. `rank`: lower = worse (a bigger gap). A value shown as text always
// accompanies the color, so color is never the only cue.
export const EXPOSURE_VERDICT = Object.freeze({
  '-': { label: 'no coverage', color: '#ff2b2b', rank: 0 },
  M: { label: 'MISSED', color: '#ff2b2b', rank: 0 },
  E: { label: 'explained only', color: '#ff7a1f', rank: 1 },
  C: { label: 'lab-verified', color: '#e8a81a', rank: 2 },
  T: { label: 'detected', color: '#46cc3a', rank: 3 },
});
/**
 * Join live attacker techniques with the harness's per-technique evidence tier.
 * `byTechnique` is [{key:'T1190', count}] (from body.trends); `index` is the
 * matrixStats techniques Map. Pure. @returns rows sorted gaps-first, then volume.
 */
export function liveExposureGaps(byTechnique = [], index = new Map()) {
  const rows = [];
  for (const t of byTechnique) {
    if (!t || !t.key) continue;
    const rec = index.get(t.key);
    const ev = rec && EXPOSURE_VERDICT[rec.ev] ? rec.ev : '-';
    rows.push({ id: t.key, name: rec?.name || '', count: Number(t.count) || 0, ev });
  }
  rows.sort((a, b) => EXPOSURE_VERDICT[a.ev].rank - EXPOSURE_VERDICT[b.ev].rank || b.count - a.count);
  return rows;
}

// ── HUD (counter, sources, ports, FortiGuard ticker) ─────────────────────────
// Docked top-center as a slim strip by default; drag the header to move it, "–" folds it to
// the counter. Position and fold state are remembered in this browser.
const HUD_STORAGE_KEY = 'anansi.attackMapHud';

function readHudPrefs() {
  try {
    return JSON.parse(localStorage.getItem(HUD_STORAGE_KEY) || '{}') || {};
  } catch {
    return {};
  }
}

function writeHudPrefs(patch) {
  try {
    localStorage.setItem(HUD_STORAGE_KEY, JSON.stringify({ ...readHudPrefs(), ...patch }));
  } catch {
    // storage unavailable: the panel still works, it just won't remember
  }
}

/** Keep a dragged position on screen (the window may have shrunk since). */
export function clampHudPosition({ x, y }, { width, height }, viewport) {
  const pad = 8;
  return {
    x: Math.round(Math.min(Math.max(pad, x), Math.max(pad, viewport.width - width - pad))),
    y: Math.round(Math.min(Math.max(pad, y), Math.max(pad, viewport.height - height - pad))),
  };
}

function placeHud(hud) {
  const prefs = readHudPrefs();
  hud.classList.toggle('folded', Boolean(prefs.folded));
  const fold = hud.querySelector('.attack-map-fold');
  if (fold) fold.textContent = prefs.folded ? '+' : '–';
  if (!Number.isFinite(prefs.x) || !Number.isFinite(prefs.y)) {
    hud.style.left = hud.style.top = hud.style.transform = '';
    return;
  }
  const rect = hud.getBoundingClientRect();
  const at = clampHudPosition(prefs, rect, { width: window.innerWidth, height: window.innerHeight });
  hud.style.left = `${at.x}px`;
  hud.style.top = `${at.y}px`;
  hud.style.right = hud.style.bottom = 'auto';
  hud.style.transform = 'none';
}

function wireHudChrome(hud, head, fold) {
  fold.addEventListener('click', (event) => {
    event.stopPropagation();
    const folded = !hud.classList.contains('folded');
    hud.classList.toggle('folded', folded);
    fold.textContent = folded ? '+' : '–';
    fold.title = folded ? 'Expand' : 'Minimize';
    writeHudPrefs({ folded });
  });
  let drag = null;
  head.addEventListener('pointerdown', (event) => {
    if (event.button !== 0 || event.target === fold) return;
    const rect = hud.getBoundingClientRect();
    drag = { dx: event.clientX - rect.left, dy: event.clientY - rect.top, rect };
    head.setPointerCapture?.(event.pointerId);
    hud.classList.add('dragging');
  });
  head.addEventListener('pointermove', (event) => {
    if (!drag) return;
    const at = clampHudPosition(
      { x: event.clientX - drag.dx, y: event.clientY - drag.dy },
      drag.rect,
      { width: window.innerWidth, height: window.innerHeight },
    );
    hud.style.left = `${at.x}px`;
    hud.style.top = `${at.y}px`;
    hud.style.right = hud.style.bottom = 'auto';
  hud.style.transform = 'none';
  });
  const end = () => {
    if (!drag) return;
    drag = null;
    hud.classList.remove('dragging');
    writeHudPrefs({ x: parseFloat(hud.style.left), y: parseFloat(hud.style.top) });
  };
  head.addEventListener('pointerup', end);
  head.addEventListener('pointercancel', end);
  head.addEventListener('dblclick', () => {
    // Double-click the header to send it back to its dock.
    writeHudPrefs({ x: null, y: null });
    hud.style.left = hud.style.top = hud.style.right = hud.style.bottom = hud.style.transform = '';
  });
}

/** Pure: which colour an arc gets. Attack type wins; otherwise strength. */
export function sourceColor(source, attackTypes = []) {
  const t = source?.dominantService && attackTypes.find((a) => a.service === source.dominantService);
  return t?.color || arcColor(source?.weight);
}

/** Two-voice tooltip text: plain first, then the jargon. */
export function twoVoice(plain, technical) {
  return [plain, technical ? `TECH: ${technical}` : ''].filter(Boolean).join('\n');
}

const ROTATING_VIEWS = Object.freeze([
  { id: 'sources', title: 'TOP SOURCES' },
  { id: 'ports', title: 'TARGETED PORTS' },
  { id: 'industries', title: 'DDOS · HIT INDUSTRIES' },
  { id: 'targets', title: 'DDOS · TARGET COUNTRIES' },
  { id: 'exposure', title: 'EXPOSED WORLDWIDE' },
]);

function createHud({ onReplay = null } = {}) {
  const hud = el('aside', 'attack-map-hud');
  hud.id = 'attack-map-hud';
  hud.setAttribute('aria-label', 'Attack map');
  const head = el('div', 'attack-map-hud-head');
  const sitrepBtn = el('button', 'attack-map-brief-btn', 'SITREP');
  sitrepBtn.type = 'button';
  sitrepBtn.title = 'Open the rolling simplified dashboard: attacks and AI-security intel, explained simply';
  sitrepBtn.setAttribute('aria-expanded', 'false');
  const reconBtn = el('button', 'attack-map-brief-btn', 'RECON');
  reconBtn.type = 'button';
  reconBtn.title = 'Open RECON: correlated incidents, kill chains, a scrubbable timeline that replays on the globe, a link graph and case-file export';
  reconBtn.setAttribute('aria-expanded', 'false');
  const covBtn = el('button', 'attack-map-brief-btn', 'COVERAGE');
  covBtn.type = 'button';
  covBtn.title = 'Open COVERAGE: F.A.N.G.S’s measured ATT&CK detection coverage, at a glance';
  covBtn.setAttribute('aria-expanded', 'false');
  const brief = el('button', 'attack-map-brief-btn', 'BRIEF');
  brief.type = 'button';
  brief.title = 'Open the briefing: every alert simplified and in technical terms, a map legend and source status';
  brief.setAttribute('aria-expanded', 'false');
  const boardBtn = el('button', 'attack-map-brief-btn', 'BOARD');
  boardBtn.type = 'button';
  boardBtn.title = 'Open the TRENDS BOARD: a full-screen SOC view of attacker history — repeat offenders, worst networks, origins and live exposure gaps';
  boardBtn.setAttribute('aria-expanded', 'false');
  const venomBtn = el('button', 'attack-map-brief-btn venom-btn', 'VENOM');
  venomBtn.type = 'button';
  venomBtn.title = 'Open V.E.N.O.M ARSENAL: which CVEs attackers are firing at the honeypots, how armed they are, C2 dossiers, OT/ICS and the ATT&CK matrix (passive intel)';
  venomBtn.setAttribute('aria-expanded', 'false');
  const askBtn = el('button', 'attack-map-brief-btn', 'ASK');
  askBtn.type = 'button';
  askBtn.title = 'Ask the grounded analyst copilot about the current picture (optional — needs a model key or a local Ollama)';
  askBtn.setAttribute('aria-expanded', 'false');
  const fold = el('button', 'attack-map-fold', '–');
  fold.type = 'button';
  fold.title = 'Minimize';
  fold.setAttribute('aria-label', 'Minimize attack map panel');
  head.append(el('span', 'attack-map-live', '● LIVE'), el('span', 'attack-map-title', 'F.A.N.G.S'), sitrepBtn, reconBtn, covBtn, brief, boardBtn, venomBtn, askBtn, fold);
  head.title = 'Drag to move · double-click to re-dock';
  const counter = el('div', 'attack-map-counter', '—');
  const basis = el('div', 'attack-map-basis', 'waiting for DShield…');
  const status = el('div', 'attack-map-status');
  const typesTitle = el('div', 'attack-map-sub', 'ATTACK TYPES · 48H');
  const types = el('ol', 'attack-map-list');
  const rotTitle = el('button', 'attack-map-sub attack-map-rotate', 'TOP SOURCES');
  rotTitle.type = 'button';
  rotTitle.title = 'Click for the next view';
  const rot = el('ol', 'attack-map-list');
  const main = el('div', 'attack-map-main');
  const counterCol = el('div', 'attack-map-col attack-map-col-counter');
  counterCol.append(counter, basis, status);
  const typesCol = el('div', 'attack-map-col attack-map-detail');
  typesCol.append(typesTitle, types);
  const rotCol = el('div', 'attack-map-col attack-map-detail');
  rotCol.append(rotTitle, rot);
  main.append(counterCol, typesCol, rotCol);

  const ticker = el('div', 'attack-map-ticker');
  ticker.setAttribute('aria-label', 'Threat alerts');
  const tag = el('span', 'attack-map-ticker-tag', 'INTEL');
  const track = el('div', 'attack-map-ticker-track');
  const lane = el('div', 'attack-map-ticker-lane');
  track.append(lane);
  ticker.append(tag, track);

  // ATT&CK COVERAGE LAB — the visual drill-down, opened from SITREP's coverage card.
  const lab = createCoverageLab(document, { onExplain: (focus) => explainFocus(focus) });
  document.body.append(lab.element);

  // TRENDS BOARD — the full-screen SOC view of attacker history, fed by body.trends.
  const board = createTrendsBoard(document, {
    onClose: () => { boardBtn.setAttribute('aria-expanded', 'false'); boardBtn.classList.remove('active'); },
  });
  document.body.append(board.element);
  for (const type of ['pointerdown', 'dblclick']) boardBtn.addEventListener(type, (e) => e.stopPropagation());
  boardBtn.addEventListener('click', (event) => {
    event.stopPropagation();
    const next = !board.isOpen();
    if (next) board.open(); else board.close();
    boardBtn.setAttribute('aria-expanded', String(next));
    boardBtn.classList.toggle('active', next);
  });
  // V.E.N.O.M ARSENAL: the operator console (its own look, its own API).
  const arsenal = createArsenalConsole(document, {
    onClose: () => { venomBtn.setAttribute('aria-expanded', 'false'); venomBtn.classList.remove('active'); },
  });
  document.body.append(arsenal.element);
  for (const type of ['pointerdown', 'dblclick']) venomBtn.addEventListener(type, (e) => e.stopPropagation());
  venomBtn.addEventListener('click', (event) => {
    event.stopPropagation();
    if (arsenal.isOpen()) { arsenal.close(); return; }
    arsenal.open();
    venomBtn.setAttribute('aria-expanded', 'true');
    venomBtn.classList.add('active');
  });
  const sitrep = createSitrep(document, { onReplay, onExplain: (focus) => explainFocus(focus) });
  document.body.append(sitrep.element);
  for (const type of ['pointerdown', 'dblclick']) sitrepBtn.addEventListener(type, (e) => e.stopPropagation());
  sitrepBtn.addEventListener('click', (event) => {
    event.stopPropagation();
    const next = !sitrep.isOpen();
    sitrep.setOpen(next);
    sitrepBtn.setAttribute('aria-expanded', String(next));
    sitrepBtn.classList.toggle('active', next);
  });

  // COVERAGE — measured ATT&CK detection coverage, now its own panel (was a
  // collapsible SITREP card). Standalone render: clean, always-open, no dropdown.
  const coverage = createCoverageBoard(document, undefined, {
    standalone: true,
    onExplain: (focus) => explainFocus(focus),
    onOpenLab: () => lab.open(),
  });
  const coveragePanel = el('aside', 'coverage-panel');
  coveragePanel.hidden = true;
  coveragePanel.setAttribute('role', 'dialog');
  coveragePanel.setAttribute('aria-label', 'ATT&CK detection coverage');
  const coverageHead = el('div', 'recon-panel-head');
  const coverageClose = el('button', 'recon-panel-close', '×');
  coverageClose.type = 'button';
  coverageClose.setAttribute('aria-label', 'Close COVERAGE');
  coverageHead.append(el('span', null, 'COVERAGE · ATT&CK detection'), coverageClose);
  const coverageBody = el('div', 'recon-panel-body');
  coverageBody.append(coverage.element);
  coveragePanel.append(coverageHead, coverageBody);
  document.body.append(coveragePanel);
  const setCoverage = (next) => {
    coveragePanel.hidden = !next;
    covBtn.setAttribute('aria-expanded', String(next));
    covBtn.classList.toggle('active', next);
  };
  for (const type of ['pointerdown', 'dblclick']) covBtn.addEventListener(type, (e) => e.stopPropagation());
  covBtn.addEventListener('click', (event) => { event.stopPropagation(); setCoverage(coveragePanel.hidden); });
  coverageClose.addEventListener('click', () => setCoverage(false));

  // RECON — its own panel (its content is tall), fed by the SITREP pipeline.
  const reconPanel = el('aside', 'recon-panel');
  reconPanel.hidden = true;
  reconPanel.setAttribute('role', 'dialog');
  reconPanel.setAttribute('aria-label', 'Event reconstruction');
  const reconHead = el('div', 'recon-panel-head');
  const reconClose = el('button', 'recon-panel-close', '×');
  reconClose.type = 'button';
  reconClose.setAttribute('aria-label', 'Close RECON');
  reconHead.append(el('span', null, 'RECON · event reconstruction'), reconClose);
  const reconBody = el('div', 'recon-panel-body');
  reconBody.append(sitrep.reconElement);
  reconPanel.append(reconHead, reconBody);
  document.body.append(reconPanel);
  const setRecon = (next) => {
    reconPanel.hidden = !next;
    reconBtn.setAttribute('aria-expanded', String(next));
    reconBtn.classList.toggle('active', next);
  };
  for (const type of ['pointerdown', 'dblclick']) reconBtn.addEventListener(type, (e) => e.stopPropagation());
  reconBtn.addEventListener('click', (event) => { event.stopPropagation(); setRecon(reconPanel.hidden); });
  reconClose.addEventListener('click', () => setRecon(false));

  // ASK — the grounded analyst copilot, in its own panel (fed the live snapshot).
  const copilot = createCopilot(document, { getContext: () => groundingContext(last, { incidents: sitrep.getReconIncidents?.() || [] }) });
  const copilotPanel = el('aside', 'copilot-panel');
  copilotPanel.hidden = true;
  copilotPanel.setAttribute('role', 'dialog');
  copilotPanel.setAttribute('aria-label', 'Analyst copilot');
  const copilotHead = el('div', 'recon-panel-head');
  const copilotClose = el('button', 'recon-panel-close', '×');
  copilotClose.type = 'button';
  copilotClose.setAttribute('aria-label', 'Close ASK');
  copilotHead.append(el('span', null, 'ASK · analyst copilot'), copilotClose);
  const copilotBody = el('div', 'recon-panel-body');
  copilotBody.append(copilot.element);
  copilotPanel.append(copilotHead, copilotBody);
  document.body.append(copilotPanel);
  const setAsk = (next) => {
    copilotPanel.hidden = !next;
    askBtn.setAttribute('aria-expanded', String(next));
    askBtn.classList.toggle('active', next);
    if (next) copilot.open();
  };
  for (const type of ['pointerdown', 'dblclick']) askBtn.addEventListener(type, (e) => e.stopPropagation());
  askBtn.addEventListener('click', (event) => { event.stopPropagation(); setAsk(copilotPanel.hidden); });
  copilotClose.addEventListener('click', () => setAsk(false));
  // "explain ▸" anywhere → open ASK and ask the grounded copilot to break the
  // selected thing down in plain English. One entry point, prompt varies by kind
  // (RECON incident, ATT&CK coverage gaps, or a single alert); the focus is
  // merged into the grounding context so the model homes in on it.
  function explainFocus(focus) {
    const f = focus || {};
    setAsk(true);
    if (f.kind === 'technique') {
      copilot.ask(`In simplified terms, what is ${f.title || 'this ATT&CK technique'}, what does F.A.N.G.S's measured evidence say about detecting it, and what would close the gap? Use only the data.`, { technique: f });
    } else if (f.kind === 'coverage') {
      copilot.ask('In simplified terms, explain these ATT&CK detection gaps and tell me what to fix first — only what the eval data supports.', { coverage: f });
    } else if (f.kind === 'alert') {
      copilot.ask(`In simplified terms, explain this alert and what I should do about it, using only what the data supports: "${f.title || 'this alert'}".`, { alert: f });
    } else {
      copilot.ask(`Explain this incident and what I should do next, using only what the data supports: "${f.title || 'this incident'}".`, { incident: f });
    }
  }

  const panel = el('div', 'attack-map-brief');
  panel.hidden = true;
  const replayBadge = el('div', 'attack-map-replay');
  replayBadge.hidden = true;
  hud.append(head, main, ticker, panel, replayBadge);
  wireHudChrome(hud, head, fold);
  for (const type of ['pointerdown', 'dblclick']) brief.addEventListener(type, (e) => e.stopPropagation());
  brief.addEventListener('click', (event) => {
    event.stopPropagation();
    panel.hidden = !panel.hidden;
    brief.setAttribute('aria-expanded', String(!panel.hidden));
    brief.classList.toggle('active', !panel.hidden);
  });

  let rate = 0;
  let value = 0;
  let timer = null;
  let rotateTimer = null;
  let view = 0;
  let last = {};

  const li = (label, valueText, { color, tip } = {}) => {
    const item = el('li');
    item.append(el('span', null, label), el('b', null, valueText));
    if (color) item.style.setProperty('--bar', color);
    if (tip) item.title = tip;
    return item;
  };

  function renderRotating() {
    // Skip views with no data.
    for (let i = 0; i < ROTATING_VIEWS.length; i++) {
      const v = ROTATING_VIEWS[(view + i) % ROTATING_VIEWS.length];
      const rows = rotatingRows(v.id);
      if (rows.length) {
        view = (view + i) % ROTATING_VIEWS.length;
        rotTitle.textContent = `${v.title} ▸`;
        rot.replaceChildren(...rows.slice(0, 4));
        return;
      }
    }
    rotTitle.textContent = 'TOP SOURCES';
    rot.replaceChildren();
  }

  function rotatingRows(id) {
    const b = last;
    if (id === 'sources') {
      return (b.sources || []).map((s) =>
        li(s.name, s.reports ? fmt(s.reports) : s.abuse ? `${fmt(s.abuse)} rep.` : `${s.blocklist} seen`, {
          color: sourceColor(s, b.attackTypes),
          tip: `${s.name}: ${s.reports ? `${fmt(s.reports)} DShield reports` : ''}${s.abuse ? ` · ${fmt(s.abuse)} AbuseIPDB` : ''}${s.blocklist ? ` · ${s.blocklist} blocklist.de samples` : ''}`,
        }),
      );
    }
    if (id === 'ports') return (b.ports || []).map((p) => li(`${p.port}${p.service ? ` · ${p.service}` : ''}`, fmt(p.records), { tip: twoVoice(p.plain, p.technical) }));
    if (id === 'industries') return (b.ddos?.industries || []).map((i) => li(i.name, `${i.value.toFixed(1)}%`, { color: '#e0457b', tip: twoVoice(i.plain, i.technical) }));
    if (id === 'targets') return (b.ddos?.targets || []).map((t) => li(t.name, `${t.value.toFixed(1)}%`, { color: '#e0457b', tip: twoVoice(`${t.name} was on the receiving end of ${t.value.toFixed(1)}% of blocked web attacks.`, `Cloudflare Radar L7 top target locations (zone billing country), 24h.`) }));
    if (id === 'exposure') return (b.exposure || []).map((e) => li(e.label, fmt(e.total), { color: '#d4af37', tip: twoVoice(e.plain, e.technical) }));
    return [];
  }
  rotTitle.addEventListener('click', () => {
    view = (view + 1) % ROTATING_VIEWS.length;
    renderRotating();
  });

  function renderBrief(b) {
    const section = (title, nodes) => {
      const sec = el('section', 'attack-map-brief-section');
      sec.append(el('h4', null, title), ...nodes);
      return sec;
    };
    const explain = (heading, plain, technical, { color, link, source, details = [], onExplain = null } = {}) => {
      const card = el('article', 'attack-map-brief-card');
      if (color) card.style.setProperty('--bar', color);
      const h = el('div', 'attack-map-brief-title');
      if (source) h.append(el('em', null, `${source} ▸ `));
      if (link) {
        const a = el('a', null, heading);
        a.href = link;
        a.target = '_blank';
        a.rel = 'noopener noreferrer';
        h.append(a);
      } else h.append(document.createTextNode(heading));
      card.append(h);
      if (plain) card.append(el('p', 'attack-map-plain', plain));
      if (technical) card.append(el('p', 'attack-map-tech', technical));
      // Extra two-voice lines: EPSS odds, MITRE ATT&CK techniques.
      for (const d of details) {
        const sub = el('div', 'attack-map-brief-detail');
        const label = d.link ? el('a', null, d.label) : el('span', null, d.label);
        if (d.link) {
          label.href = d.link;
          label.target = '_blank';
          label.rel = 'noopener noreferrer';
        }
        sub.append(label);
        if (d.plain) sub.append(el('p', 'attack-map-plain', d.plain));
        if (d.technical) sub.append(el('p', 'attack-map-tech', d.technical));
        card.append(sub);
      }
      if (onExplain) {
        const btn = el('button', 'attack-map-explain', 'explain ▸');
        btn.type = 'button';
        btn.title = 'Ask the grounded copilot to explain this simply';
        btn.addEventListener('click', () => { try { onExplain(); } catch { /* copilot not ready */ } });
        card.append(btn);
      }
      return card;
    };
    const typeCards = (b.attackTypes || []).map((t) => explain(`${t.label} — ${fmt(t.count)} attackers (48h)`, t.plain, t.technical, { color: t.color }));
    const legend = [renderLegend(document, { only: ['attack-map'] }), ...typeCards];
    const alerts = (b.alerts || []).map((a) => explain(a.title, a.plain, a.technical, {
      link: a.link, source: a.source, details: a.details || [],
      onExplain: () => explainFocus({ kind: 'alert', title: a.title, source: a.source, plain: a.plain || null, technical: a.technical || null }),
    }));
    // SOURCE HEALTH rollup — how much of the picture is live, and where a free
    // key would buy more coverage. Honest: summarises reported feed status only.
    const health = sourceHealth(b.feeds);
    const hb = healthBand(health.score);
    const healthSummary = el('div', 'attack-map-feed-health');
    const healthScore = el('b', null, `${health.score}% ${hb.label}`);
    healthScore.style.color = hb.color;
    const healthHead = el('div', 'attack-map-feed-health-score');
    healthHead.append(el('span', null, 'SOURCE HEALTH'), healthScore);
    healthSummary.append(healthHead);
    const healthParts = [`${health.live}/${health.total} live`];
    if (health.buckets.degraded) healthParts.push(`${health.buckets.degraded} degraded`);
    const offish = health.buckets.keyLimited + health.buckets.off;
    if (offish) healthParts.push(`${offish} off`);
    if (health.keyWins.length) healthParts.push(`${health.keyWins.length} improve with a free key`);
    healthSummary.append(el('div', 'attack-map-feed-health-sub', healthParts.join(' · ')));

    const feeds = (b.feeds || []).map((f) => {
      const row = el('div', `attack-map-feed attack-map-feed-${f.status}`);
      const note = f.status === 'key-required'
        ? `needs ${f.keyEnv} — add it in POWER UP`
        : f.status === 'ok'
          ? 'live'
          : f.status === 'stale'
            ? `showing last good data${f.error ? ` · ${f.error}` : ''}`
            : f.status === 'off'
              ? `off${f.keyEnv ? ` (${f.keyEnv})` : ''}`
              : f.error || f.status;
      row.append(el('span', null, f.label), el('b', null, note));
      return row;
    });
    const exposure = (b.exposure || []).map((e) => {
      const card = explain(`${e.label} — ${fmt(e.total)} exposed worldwide`, e.plain, e.technical, { color: '#d4af37' });
      if (e.top?.length) card.append(el('p', 'attack-map-tech', `TOP: ${e.top.map((t) => `${t.country} ${fmt(t.count)}`).join(' · ')}`));
      return card;
    });
    // CYBER STABILITY — a single headline read of how stressed the picture is,
    // fused transparently from routing incidents, attack rate, malware, phishing
    // and attack breadth. A composite index (shown as its parts), not a measurement.
    const stab = cyberStability(b);
    const sband = stabilityBand(stab.score);
    const stabEl = el('div', 'attack-map-stability');
    const stabScore = el('b', null, String(stab.score));
    stabScore.style.color = sband.color;
    const stabHead = el('div', 'attack-map-stability-score');
    stabHead.append(el('span', null, 'CYBER STABILITY'), stabScore, Object.assign(el('span', 'attack-map-stability-band'), { textContent: sband.label, style: `color:${sband.color}` }));
    stabEl.append(stabHead);
    if (stab.factors.length) {
      const fl = el('div', 'attack-map-stability-factors');
      for (const f of stab.factors.slice(0, 5)) fl.append(el('div', 'attack-map-stability-factor', `−${f.penalty}  ${f.label} · ${f.detail}`));
      stabEl.append(fl);
    } else {
      stabEl.append(el('div', 'attack-map-stability-factors', 'no active stressors in view'));
    }

    const sections = [
      section('CYBER STABILITY', [stabEl]),
      section('ALERTS — SIMPLIFIED + TECHNICAL', alerts.length ? alerts : [el('p', 'attack-map-plain', 'No alerts yet — add keys in POWER UP or wait for the next refresh.')]),
    ];
    if (exposure.length) sections.push(section('EXPOSED TO THE INTERNET (Shodan counts, free)', exposure));
    // TRENDS — the persistent attacker history (repeat offenders, worst networks,
    // daily volume). Reads body.trends; absent/empty until history accrues, in
    // which case the whole section is skipped (honest degradation).
    const t = b.trends;
    if (t && (t.perDay?.length || t.worstNetworks?.length || t.repeatOffenders?.length)) {
      const nodes = [el('p', 'attack-map-tech', `${fmt(t.tracked || 0)} attacker IPs tracked over ${t.windowDays || 30}d · ${fmt(t.repeatCount || 0)} are repeat offenders`)];
      if (t.perDay?.length >= 2) nodes.push(sparkline(t.perDay, 'Unique attacker IPs / day'));
      if (t.worstNetworks?.length) {
        const ul = el('ul', 'attack-map-leaderboard');
        for (const nw of t.worstNetworks) {
          ul.append(li(nw.asname || nw.asn, `${fmt(nw.ipCount)} IP${nw.ipCount === 1 ? '' : 's'}`, {
            color: scoreColor(nw.maxScore),
            tip: `${nw.asn} — ${fmt(nw.ipCount)} distinct attacker IPs in the window · worst IP ${nw.maxScore}/100, avg ${nw.avgScore}/100. A network hosting many offenders is a likelier bad actor than one hosting a single loud IP.`,
          }));
        }
        nodes.push(el('h5', 'attack-map-sub', 'WORST NETWORKS — most attacker IPs hosted'), ul);
      }
      if (t.repeatOffenders?.length) {
        const ul = el('ul', 'attack-map-leaderboard');
        for (const o of t.repeatOffenders) {
          const tech = o.techniques?.length ? ` · ${o.techniques.slice(0, 4).join(', ')}` : '';
          ul.append(li(o.ip, `${o.score}/100`, {
            color: scoreColor(o.score),
            tip: `seen ${o.days} day${o.days === 1 ? '' : 's'} across ${o.spanDays}d${o.persistent ? ' (persistent)' : ''}${o.country ? ` · ${o.country}` : ''} · corroborated by ${(o.sources || []).join(', ') || '—'}${tech}`,
          }));
        }
        nodes.push(el('h5', 'attack-map-sub', 'TOP REPEAT OFFENDERS — sortable threat score'), ul);
      }
      sections.push(section('TRENDS — WHO KEEPS COMING BACK', nodes));
    }
    // EXPOSURE GAPS — fuse the live attacker techniques (body.trends.byTechnique)
    // with the detection harness's own evidence tier per technique. The one view
    // nobody else can easily copy, because the project owns both halves.
    const liveTech = b.trends?.byTechnique || [];
    if (liveTech.length) {
      const rows = liveExposureGaps(liveTech, matrixStats().techniques);
      const gaps = rows.filter((r) => EXPOSURE_VERDICT[r.ev].rank <= 1).length;
      const nodes = [el('p', 'attack-map-tech', `${rows.length} ATT&CK technique${rows.length === 1 ? '' : 's'} under live honeypot attack · ${gaps} your detectors would miss`)];
      const ul = el('ul', 'attack-map-leaderboard');
      for (const r of rows) {
        const v = EXPOSURE_VERDICT[r.ev];
        ul.append(li(`${r.id}${r.name ? ` ${r.name}` : ''}`, v.label, {
          color: v.color,
          tip: `${fmt(r.count)} live honeypot attacker${r.count === 1 ? '' : 's'} using ${r.id}${r.name ? ` (${r.name})` : ''} · your detection harness: ${EVIDENCE_UI[r.ev].label}`,
        }));
      }
      nodes.push(ul);
      sections.push(section('EXPOSURE GAPS — live attacks vs your detectors', nodes));
    }
    sections.push(
      section('WHAT YOU’RE LOOKING AT (full key: LEGEND, bottom-right)', legend),
      section('SOURCES', [healthSummary, ...feeds]),
    );
    panel.replaceChildren(...sections);
  }

  return {
    mount() {
      document.body.append(hud);
      placeHud(hud);
      timer ??= setInterval(() => {
        if (!rate) return;
        // Poisson-ish jitter around the average so it feels live without lying about the mean.
        value += (rate / 240) * (0.4 + Math.random() * 1.2);
        counter.textContent = fmt(value);
      }, 250);
      rotateTimer ??= setInterval(() => {
        view = (view + 1) % ROTATING_VIEWS.length;
        renderRotating();
      }, 8000);
    },
    unmount() {
      clearInterval(timer);
      clearInterval(rotateTimer);
      timer = rotateTimer = null;
      sitrep.dispose();
      reconPanel.remove();
      copilotPanel.remove();
      lab.close();
      lab.element.remove();
      board.close();
      board.element.remove();
      hud.remove();
    },
    /** Open the one-pane rolling dashboard (attacks + AI-security + cyber news). */
    openSitrep() {
      sitrep.setOpen(true);
      sitrepBtn.setAttribute('aria-expanded', 'true');
      sitrepBtn.classList.add('active');
    },
    /** Show/hide the on-map REPLAY badge (null hides it). */
    setReplayBadge(text) {
      if (text) {
        replayBadge.textContent = text;
        replayBadge.hidden = false;
      } else {
        replayBadge.hidden = true;
      }
    },
    update(body) {
      last = body || {};
      sitrep.setAttack(body);
      rate = Number(body?.rate?.perMinute) || 0;
      value = Math.max(value, counterStart(rate));
      counter.textContent = rate ? fmt(value) : '—';
      basis.title = body?.rate?.basis || '';
      basis.textContent = rate ? `≈${fmt(rate)}/min · estimate since 00:00 UTC` : 'no DShield data yet';
      const typeRows = (body.attackTypes || []).slice(0, 4).map((t) => li(t.label, fmt(t.count), { color: t.color, tip: twoVoice(t.plain, t.technical) }));
      typesTitle.textContent = typeRows.length ? 'ATTACK TYPES · 48H' : 'ATTACK TYPES';
      types.replaceChildren(...(typeRows.length ? typeRows : [li('blocklist.de not reachable yet', '')]));
      renderRotating();
      const when = body.updatedAt ? new Date(body.updatedAt).toLocaleTimeString() : '';
      const live = (body.feeds || []).filter((f) => f.status === 'ok').length;
      status.textContent = body.status === 'stale'
        ? `STALE · showing last good data · ${body.errors?.[0] || ''}`
        : `${live}/${(body.feeds || []).length} sources live${when ? ` · ${when}` : ''}`;
      status.dataset.state = body.status || '';

      const items = body.alerts || [];
      const nodes = items.length
        ? items.map((a) => {
            const node = a.link ? el('a', 'attack-map-ticker-item') : el('span', 'attack-map-ticker-item');
            if (a.link) {
              node.href = a.link;
              node.target = '_blank';
              node.rel = 'noopener noreferrer';
            }
            node.title = twoVoice(a.plain, a.technical);
            // Plain English in the ticker itself: headline, then what it means.
            node.append(el('em', null, `${a.source.toUpperCase()} ▸ `), document.createTextNode(a.plain ? `${a.title} — ${a.plain}` : a.title));
            return node;
          })
        : [el('span', 'attack-map-ticker-item', 'No alerts reachable right now — arcs still update. Open BRIEF to see which sources are live.')];
      // Two copies make the CSS marquee seamless.
      lane.replaceChildren(...nodes, ...nodes.map((n) => n.cloneNode(true)));
      // Medium, steady crawl: a fixed seconds-per-item keeps the speed constant
      // whatever the alert count; ~20s/item reads comfortably without rushing.
      lane.style.setProperty('--ticker-seconds', `${Math.max(100, items.length * 20)}s`);
      renderBrief(body);
      board.update(body);
    },
  };
}

// ── layer ────────────────────────────────────────────────────────────────────
export function createAttackMapLayer({ overlayHost, fetchImpl = (...a) => globalThis.fetch(...a) } = {}) {
  const def = ATTACK_MAP_LAYER;
  let _viewer = null;
  let _ds = null;
  let _enabled = false;
  let _request = null;
  let _count = 0;
  let _lastUpdate = null;
  let _lastError = null;
  let _hud = null;
  let _replay = null; // last RECON replay payload { live, playheadMs, events }
  const overlayId = `anansi-${def.id}`;
  const ownedIds = new Set();
  const REPLAY_PREFIX = `${ID_PREFIX}replay:`;

  function clearOwned() {
    for (const id of ownedIds) forgetThreatPoint(id);
    ownedIds.clear();
  }

  /** Reconstruction replay: driven by the RECON timeline scrubber in the HUD.
   *  Live → restore the aggregate arcs. Rewound → hide the (un-timed) aggregate
   *  arcs and pulse country-level signals reported as-of the playhead. */
  function applyReplay(payload) {
    _replay = payload || null;
    if (!_ds) return;
    // Clear previous replay pulses.
    for (const e of [..._ds.entities.values]) if (String(e.id).startsWith(REPLAY_PREFIX)) _ds.entities.remove(e);
    const live = !payload || payload.live;
    // Aggregate arcs/markers are a "now" snapshot with no per-arc time, so they
    // hide during a rewound replay and come back when live.
    for (const e of _ds.entities.values) {
      const id = String(e.id);
      if (id.includes('arc:') || id.includes('src:') || id.includes('head:')) e.show = live;
    }
    if (live) {
      _hud?.setReplayBadge(null);
      return;
    }
    const { pulses, offMap, playheadMs } = buildReplay(payload.events || [], { playheadMs: payload.playheadMs });
    const maxCount = Math.max(1, ...pulses.map((p) => p.count));
    for (const p of pulses) {
      const color = Cesium.Color.fromCssColorString(p.color);
      _ds.entities.add({
        id: `${REPLAY_PREFIX}${p.country}`,
        position: Cesium.Cartesian3.fromDegrees(p.lon, p.lat, POINT_LIFT_M.world),
        point: {
          pixelSize: 8 + Math.round((p.count / maxCount) * 16),
          color: color.withAlpha(0.75),
          outlineColor: color,
          outlineWidth: 2,
        },
      });
    }
    const when = new Date(playheadMs).toISOString().slice(0, 16).replace('T', ' ');
    _hud?.setReplayBadge(`⏴ REPLAY · as of ${when}Z · ${pulses.length} countr${pulses.length === 1 ? 'y' : 'ies'}${offMap ? ` · +${offMap} off-map` : ''}`);
    governorRequestRender(`anansi:${def.id}`);
  }

  function addTarget(target) {
    const position = Cesium.Cartesian3.fromDegrees(target.lon, target.lat, POINT_LIFT_M.local);
    _ds.entities.add({
      id: `${ID_PREFIX}target`,
      position,
      point: {
        pixelSize: new Cesium.CallbackProperty(() => 12 + 8 * Math.abs(Math.sin(performance.now() / 420)), false),
        color: Cesium.Color.fromCssColorString('#ff2b2b').withAlpha(0.35),
        outlineColor: Cesium.Color.fromCssColorString('#ff2b2b'),
        outlineWidth: 2,
      },
    });
  }

  /** Lifted arc positions so the depth-tested line meets its (lifted) end markers. */
  function liftedArc(from, to, fromLift, toLift) {
    const pts = arcPoints(from, to);
    const last = pts.length - 1;
    return pts.map((p, i) => Cesium.Cartesian3.fromDegrees(p.lon, p.lat, p.height + fromLift + ((toLift - fromLift) * i) / last));
  }

  function addHeads(key, positions, color, w, index) {
    // Missiles: 1–3 heads per arc, faster for heavier sources.
    const heads = w > 0.75 ? 3 : w > 0.4 ? 2 : 1;
    const period = 5200 - w * 2400;
    for (let h = 0; h < heads; h++) {
      const offset = (index * 0.137 + h / heads) % 1;
      const scratch = new Cesium.Cartesian3();
      _ds.entities.add({
        id: `${ID_PREFIX}head:${key}:${h}`,
        position: new Cesium.CallbackPositionProperty((time, result) => headAt(positions, period, offset, result || scratch), false),
        point: { pixelSize: 4 + w * 4, color: Cesium.Color.WHITE.withAlpha(0.95), outlineColor: color, outlineWidth: 3 },
      });
    }
  }

  /** Register an entity for the shared Cyber popover (works for arcs and dots alike). */
  function clickable(entityId, point) {
    ownedIds.add(entityId);
    registerThreatPoint(entityId, def, point);
  }

  /**
   * Reported attack origin: a glowing crosshair icon placed where the attacker
   * is. No arc and no missiles — these feeds (DShield, AbuseIPDB, blocklist.de
   * and the per-IP geolocated attacker lists) name the attacker, not the victim,
   * so we draw only what the data supports rather than funneling into a vantage
   * point. The genuine attacker→victim arcs are the DDoS pairs and BGP hijacks.
   */
  function addSourceMarker(source, attackTypes) {
    const key = source.key || source.country;
    const css = sourceColor(source, attackTypes);
    const color = Cesium.Color.fromCssColorString(css);
    const w = source.weight || 0;
    const srcPos = Cesium.Cartesian3.fromDegrees(source.lon, source.lat, POINT_LIFT_M.world);
    // Soft glow halo behind the icon so the origin reads as "live" without an arc.
    const glowId = `${ID_PREFIX}src:glow:${key}`;
    _ds.entities.add({
      id: glowId,
      position: srcPos,
      point: {
        pixelSize: 12 + w * 20,
        color: color.withAlpha(0.14),
        outlineColor: color.withAlpha(0.5),
        outlineWidth: 1.5,
      },
    });
    // The attacker's own icon (the legend's ⌖ crosshair), sized by volume.
    const markerId = `${ID_PREFIX}src:${key}`;
    _ds.entities.add({
      id: markerId,
      position: srcPos,
      billboard: glyphBillboard(Cesium, GLYPH.source, css, { scale: 0.9 + w * 0.8 }),
    });
    // The halo is wider than the glyph, so a click on the ring picks the glow,
    // not the icon — register both ids to the same popup so either opens it.
    const point = sourcePopup(source, attackTypes);
    clickable(markerId, point);
    clickable(glowId, point);
    return { id: key, position: srcPos, title: `${def.icon} ${source.name}`, accent: css, priority: Math.round(w * 1000) };
  }

  // Investigate one origin: fly the globe camera down to it (the globe's own
  // aerial imagery shows the datacenter / neighbourhood) and ring it with a circle
  // sized to the real geolocation uncertainty — an area, never a precise pin.
  const AREA_CIRCLE_ID = `${ID_PREFIX}area-circle`;
  function flyToArea(lat, lon, accuracyKm) {
    if (!_viewer || !Number.isFinite(lat) || !Number.isFinite(lon)) return;
    const r = Math.max(2000, (Number(accuracyKm) || 25) * 1000); // metres; ~25km when unknown
    const existing = _ds.entities.getById(AREA_CIRCLE_ID);
    if (existing) _ds.entities.remove(existing);
    _ds.entities.add({
      id: AREA_CIRCLE_ID,
      position: Cesium.Cartesian3.fromDegrees(lon, lat),
      ellipse: {
        semiMajorAxis: r,
        semiMinorAxis: r,
        material: Cesium.Color.WHITE.withAlpha(0.1),
        outline: true,
        outlineColor: Cesium.Color.WHITE.withAlpha(0.65),
        outlineWidth: 2,
      },
    });
    _viewer.camera.flyTo({ destination: Cesium.Cartesian3.fromDegrees(lon, lat, r * 6 + 4000), duration: 1.2 });
  }

  /** Popup for a reported attack origin (country-level or geolocated city). */
  function sourcePopup(source, attackTypes) {
    const dominant = attackTypes.find((t) => t.service === source.dominantService);
    const flagLines = [];
    if (source.flags?.tor) flagLines.push({ text: `${source.flags.tor} via Tor`, plain: 'Some of these came through Tor, an anonymity network — the real attacker could be anywhere.', tech: 'Source IPs match the Tor Project bulk exit list.' });
    if (source.flags?.drop) flagLines.push({ text: `${source.flags.drop} from criminal netblocks`, plain: 'Some addresses belong to blocks of the internet run by criminals or stolen from their owners.', tech: 'Source IPs fall inside Spamhaus DROP netblocks.' });
    const canZoom = source.scatter && Number.isFinite(source.lat) && Number.isFinite(source.lon);
    return {
      title: source.name,
      place: 'reported attack origin',
      count: 0,
      time: null,
      approximate: true,
      ...(canZoom ? { area: {
        lat: source.lat, lon: source.lon, accuracyKm: source.accuracy,
        // One action: show a street-level photo where coverage exists (free
        // providers, then Google), otherwise fly the globe down to the area.
        onZoom: () => openStreetView(
          { lat: source.lat, lon: source.lon, accuracyKm: source.accuracy, place: source.name },
          { flyToArea: () => flyToArea(source.lat, source.lon, source.accuracy) },
        ),
      } } : {}),
      items: [
        ...(canZoom && source.accuracy ? [{ text: `Area accuracy: ±${Math.round(source.accuracy)} km`, plain: 'How fuzzy this location is — the real address is somewhere in a circle this big, so treat it as an area, not a pinpoint.', tech: `MaxMind GeoLite2 accuracy_radius: ${Math.round(source.accuracy)} km.` }] : []),
        ...(canZoom ? [{ text: 'Open in Google Street View ↗', plain: 'See the street-level area this address geolocates to (the ISP/datacenter neighbourhood, not an address). Opens Google Maps.', link: googlePanoUrl(source.lat, source.lon) }] : []),
        ...(dominant ? [{ text: `Mostly: ${dominant.label}`, plain: dominant.plain, tech: dominant.technical }] : []),
        ...(source.reports ? [{ text: `DShield: ${fmt(source.reports)} reports from its top IPs, ${fmt(source.targets)} targets`, plain: 'How often SANS’s worldwide decoy sensors saw these addresses attacking.', tech: 'Sum of DShield topips “reports” (blocked packets) and unique targets.' }] : []),
        ...(source.abuse ? [{ text: `AbuseIPDB: ${fmt(source.abuse)} reported attacker IPs`, plain: 'Addresses other server owners reported for attacks.', tech: 'AbuseIPDB blacklist, confidence 100, grouped by country.' }] : []),
        ...flagLines,
        ...source.ips.flatMap((ip) => ip.lines || [{ text: ip.ip }]),
        { text: 'Shown where the attacker is. These feeds don’t name a victim, so no arc is drawn.' },
      ],
    };
  }

  /** WORLD focus: a pulsing hotspot per attacking country (no vantage arcs). */
  /** BGP hijack: amber dotted arc hijacker → victim (same-country hijacks become a ring). */
  function addHijack(h, index) {
    const color = Cesium.Color.fromCssColorString(COLORS.hijack);
    const id = `${ID_PREFIX}bgp:${h.id}`;
    const items = [{ text: `${h.ongoing ? 'Ongoing' : 'Ended'} · confidence ${h.confidence}/10`, plain: h.plain, tech: h.technical }];
    // RIPEstat RPKI second opinion (keyless): the authoritative check on whether
    // the hijacker's AS is even allowed to announce the prefix.
    if (h.rpki) items.push({ text: `◆ ${h.rpki.label}`, plain: h.rpki.plain, tech: h.rpki.technical });
    const point = { title: h.title, place: `${h.from.name} → ${h.to.name}`, count: 0, time: h.time, approximate: true, items };
    if (h.domestic) {
      _ds.entities.add({ id, position: Cesium.Cartesian3.fromDegrees(h.from.lon + 1.6, h.from.lat, POINT_LIFT_M.world), point: { pixelSize: 12, color: color.withAlpha(0.05), outlineColor: color, outlineWidth: 2 } });
      clickable(id, point);
      return;
    }
    const positions = liftedArc(h.from, h.to, POINT_LIFT_M.world, POINT_LIFT_M.world);
    _ds.entities.add({
      id,
      polyline: { positions, width: 2.5, arcType: Cesium.ArcType.NONE, material: new Cesium.PolylineDashMaterialProperty({ color: color.withAlpha(0.9), dashLength: 6, dashPattern: 0b1100110011001100 }) },
    });
    addHeads(`bgp:${h.id}`, positions, color, 0.3, index + 13);
    clickable(id, point);
  }

  /** BGP route leak: amber ring at the leaking network's country. */
  function addLeak(l) {
    const id = `${ID_PREFIX}leak:${l.id}`;
    const color = Cesium.Color.fromCssColorString(COLORS.hijack);
    _ds.entities.add({ id, position: Cesium.Cartesian3.fromDegrees(l.lon - 1.6, l.lat, POINT_LIFT_M.world), point: { pixelSize: 13, color: color.withAlpha(0.05), outlineColor: color, outlineWidth: 2.5 } });
    clickable(id, { title: l.title, place: l.name, count: 0, time: l.time, approximate: true, items: [{ text: 'Internet route leak', plain: l.plain, tech: l.technical }] });
  }

  /** Phishing pages hosted in a country: green dot, brands in the popup. */
  function addPhish(p) {
    const id = `${ID_PREFIX}phish:${p.country}`;
    _ds.entities.add({
      id,
      position: Cesium.Cartesian3.fromDegrees(p.lon + 1.6, Math.min(85, p.lat + 1.2), POINT_LIFT_M.world),
      billboard: glyphBillboard(Cesium, GLYPH.phishing, COLORS.phishing, { scale: 1 + Math.min(0.8, p.count * 0.15) }),
    });
    clickable(id, {
      title: `${p.count} phishing site${p.count === 1 ? '' : 's'}`,
      place: p.name,
      count: 0,
      time: null,
      approximate: true,
      items: [
        { text: 'What this is', plain: p.plain, tech: p.technical },
        ...p.brands.map((b) => ({ text: `Pretends to be ${b.name} × ${b.count}` })),
        ...p.hosts.map((h) => ({ text: h })),
      ],
    });
  }

  /** CT lookalike sites hosted in a country: amber “≈” glyph, suspected impersonation. */
  function addCertWatch(p) {
    const id = `${ID_PREFIX}certwatch:${p.country}`;
    _ds.entities.add({
      id,
      position: Cesium.Cartesian3.fromDegrees(p.lon + 1.6, Math.max(-85, p.lat - 1.2), POINT_LIFT_M.world),
      billboard: glyphBillboard(Cesium, GLYPH.certwatch, COLORS.certwatch, { scale: 1 + Math.min(0.8, p.count * 0.15) }),
    });
    clickable(id, {
      title: `${p.count} suspected impersonation site${p.count === 1 ? '' : 's'}`,
      place: p.name,
      count: 0,
      time: null,
      approximate: true,
      items: [
        { text: 'What this is', plain: p.plain, tech: p.technical },
        ...p.brands.map((b) => ({ text: `Impersonates ${b.name} × ${b.count}` })),
        ...p.hosts.map((h) => ({ text: h })),
      ],
    });
  }

  /** Cloudflare DDoS pair: dashed pink arc country → country. */
  function addPair(pair, index, maxValue) {
    if (pair.domestic) return;
    const positions = liftedArc(pair.from, pair.to, POINT_LIFT_M.world, POINT_LIFT_M.world);
    const w = Math.max(0.15, Math.min(1, pair.value / Math.max(0.01, maxValue)));
    const color = Cesium.Color.fromCssColorString(DDOS_COLOR);
    const id = `${ID_PREFIX}ddos:${pair.layer}:${pair.from.code}-${pair.to.code}`;
    _ds.entities.add({
      id,
      polyline: {
        positions,
        width: 1.5 + w * 3,
        arcType: Cesium.ArcType.NONE,
        material: new Cesium.PolylineDashMaterialProperty({ color: color.withAlpha(0.45 + w * 0.4), dashLength: 18 }),
      },
    });
    addHeads(`ddos:${pair.layer}:${pair.from.code}-${pair.to.code}`, positions, color, w * 0.6, index + 7);
    clickable(id, {
      title: `${pair.from.name} → ${pair.to.name}`,
      place: pair.label,
      count: 0,
      time: null,
      approximate: true,
      items: [{ text: `${pair.value.toFixed(2)}% of blocked ${pair.layer === 'L3' ? 'network' : 'web'} attack traffic`, plain: pair.plain, tech: pair.technical }],
    });
  }

  /**
   * Victim markers: the OTHER end of the only arcs that name a victim — DDoS
   * origin→target pairs and BGP hijacker→victim events. The attacker end is the
   * arc's colour and its moving heads; this marks the receiving end with a red ◎
   * so "both ends" of a confirmed attack are visible, deduped per victim country
   * and sized by how many attacks land there. (The attacker-only crosshairs have
   * no victim, so none is drawn for them — that stays honest.)
   */
  function addVictimMarkers(directed, home) {
    for (const g of buildVictimMarkers(directed, home)) {
      const id = `${ID_PREFIX}victim:${g.key}`;
      _ds.entities.add({
        id,
        position: Cesium.Cartesian3.fromDegrees(g.lon, g.lat, POINT_LIFT_M.world),
        billboard: glyphBillboard(Cesium, GLYPH.victim, COLORS.target, { scale: g.scale }),
      });
      clickable(id, {
        title: `Target: ${g.name}`,
        place: 'confirmed victim (receiving end)',
        count: 0,
        time: null,
        approximate: true,
        items: [{
          text: `Hit by ${g.count} confirmed attack${g.count > 1 ? 's' : ''} · ${g.kinds.join(', ')}`,
          plain: 'A place on the receiving end — these feeds actually name the victim (DDoS floods and BGP route hijacks), unlike the attacker-only crosshairs that name no target.',
          tech: `Victim endpoint of ${g.count} Cloudflare Radar DDoS/BGP event(s). Origins: ${g.origins.slice(0, 6).join(', ') || '—'}.`,
        }],
      });
    }
  }

  /** ThreatFox C2 servers grouped per country: purple dot, malware families in the popup. */
  function addMalware(m) {
    const id = `${ID_PREFIX}c2:${m.country}`;
    _ds.entities.add({
      id,
      // Nudged south of the country centre so it doesn't sit on the source marker.
      position: Cesium.Cartesian3.fromDegrees(m.lon, Math.max(-85, m.lat - 1.4), POINT_LIFT_M.world),
      billboard: glyphBillboard(Cesium, GLYPH.malware, MALWARE_COLOR, { scale: 1 + Math.min(0.8, m.count * 0.15) }),
    });
    clickable(id, {
      title: `${m.count} malware control server${m.count === 1 ? '' : 's'}`,
      place: m.name,
      count: 0,
      time: null,
      approximate: true,
      items: [
        { text: 'What this is', plain: 'Computers that send orders to machines infected with malware. Shutting these down cuts the criminals off.', tech: 'ThreatFox botnet_cc indicators (ip:port), last 24h, AS country.' },
        ...m.families.map((f) => ({ text: `${f.name} × ${f.count}`, plain: f.plain, tech: f.technical })),
        ...m.examples.map((e) => ({ text: `${e.ioc}${e.confidence ? ` · confidence ${e.confidence}%` : ''}` })),
      ],
    });
  }

  return {
    id: def.id,
    name: def.name,
    icon: def.icon,
    source: def.source,
    updateInterval: def.updateInterval,
    requiresKeyId: null,

    init(viewer) {
      _viewer = viewer;
      _ds = new Cesium.CustomDataSource(def.id);
      _ds.show = false;
      viewer.dataSources.add(_ds);
      overlayHost?.setVisible(overlayId, false);
    },

    enable(viewer) {
      _enabled = true;
      if (_ds) _ds.show = true;
      overlayHost?.setVisible(overlayId, true);
      registerPickOwner(def.id, (id) => ownedIds.has(String(id)) || String(id).startsWith(ID_PREFIX));
      attachThreatClick(viewer || _viewer);
      _hud = createHud({ onReplay: applyReplay });
      _hud.mount();
      // One pane of glass: opening FANGS opens the unified cyber dashboard.
      _hud.openSitrep();
      holdContinuousRender(RENDER_HOLD);
    },

    disable() {
      _request?.abort();
      _request = null;
      _enabled = false;
      if (_ds) _ds.show = false;
      overlayHost?.clearSource(overlayId);
      overlayHost?.setVisible(overlayId, false);
      unregisterPickOwner(def.id);
      clearOwned();
      detachThreatClick();
      _hud?.unmount();
      _hud = null;
      _replay = null;
      releaseContinuousRender(RENDER_HOLD);
    },

    async update() {
      if (!_enabled || !_ds) return false;
      _request?.abort();
      const request = new AbortController();
      _request = request;
      try {
        const res = await fetchImpl('/api/attackmap', { signal: request.signal, cache: 'no-store' });
        if (!res.ok) throw new Error(`attack map: HTTP ${res.status}`);
        const body = await res.json();
        if (request.signal.aborted || !_enabled) return false;
        clearOwned();
        _ds.entities.removeAll();
        // One fused view: attack origins shown where they actually are (their own
        // glowing crosshair icon, no arc), plus the genuine attacker→victim arcs —
        // DDoS pairs and BGP hijacks/leaks — and malware servers and phishing hosts.
        const target = body.target || { lat: 36.8508, lon: -76.2859, name: 'Hampton Roads' };
        const attackTypes = body.attackTypes || [];
        addTarget(target);
        const sources = body.sources || [];
        const pairs = body.pairs || [];
        const hijacks = body.hijacks || [];
        const leaks = body.leaks || [];
        const malware = body.malware || [];
        const phishing = body.phishing || [];
        const certWatch = body.certWatch || [];
        const labels = sources.map((src) => addSourceMarker(src, attackTypes));
        const maxPair = Math.max(0, ...pairs.filter((p) => !p.domestic).map((p) => p.value));
        pairs.forEach((p, i) => addPair(p, i, maxPair));
        hijacks.forEach((h, i) => addHijack(h, i));
        leaks.forEach(addLeak);
        // Mark the victim end of every arc that names one, so both ends of a
        // confirmed attacker→victim event are visible (not just the origin).
        addVictimMarkers([
          ...pairs.filter((p) => !p.domestic).map((p) => ({ from: p.from, to: p.to, kind: 'DDoS' })),
          ...hijacks.filter((h) => !h.domestic).map((h) => ({ from: h.from, to: h.to, kind: 'BGP hijack' })),
        ], target);
        malware.forEach(addMalware);
        phishing.forEach(addPhish);
        certWatch.forEach(addCertWatch);
        overlayHost?.setEntries(
          overlayId,
          labels
            .sort((a, b) => b.priority - a.priority)
            .slice(0, LABEL_LIMIT)
            .map((l) => ({
              ...l,
              variant: 'label',
              collisionGroup: 'ambient-label',
              paintLane: 'ambient-label',
              interactive: false,
              edgeFade: 'keyhole',
              horizonCull: true,
              terrainOcclusion: false,
              gapPx: 12,
              verticalOnly: true,
              placement: 'above',
            })),
          { cohortLimit: LABEL_LIMIT, collisionCapacity: LABEL_LIMIT, moving: false },
        );
        _hud?.update(body);
        // A redraw wiped the entities; if a replay is rewound, re-apply it.
        if (_replay && !_replay.live) applyReplay(_replay);
        _count = sources.length + pairs.filter((p) => !p.domestic).length + malware.length + phishing.length + certWatch.length + hijacks.length;
        _lastUpdate = Date.now();
        _lastError = body.status === 'ok' ? null : body.errors?.[0] || null;
        governorRequestRender(`anansi:${def.id}`);
        return true;
      } catch (e) {
        if (request.signal.aborted || !_enabled) return false;
        _lastError = e?.message || 'Attack map unavailable';
        return false;
      } finally {
        if (_request === request) _request = null;
      }
    },

    destroy(viewer = _viewer) {
      if (_enabled) this.disable();
      overlayHost?.clearSource(overlayId);
      if (_ds && viewer) viewer.dataSources.remove(_ds, true);
      _ds = null;
      _viewer = null;
    },

    getStats() {
      return { count: _count, lastUpdate: _lastUpdate, error: _lastError };
    },
  };
}

/** Position of a missile head `offset` of the way through its loop. */
function headAt(positions, period, offset, result) {
  const n = positions.length - 1;
  const phase = ((performance.now() / period) + offset) % 1;
  const f = phase * n;
  const i = Math.min(n - 1, Math.floor(f));
  return Cesium.Cartesian3.lerp(positions[i], positions[i + 1], f - i, result);
}
