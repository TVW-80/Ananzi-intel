/**
 * Ananzi FANGS — ATT&CK DETECTION COVERAGE board (the SITREP summary card).
 *
 * A compact read of F.A.N.G.S's own measured MITRE ATT&CK coverage: KPI tiles
 * (detection on real attack traces, alert precision, techniques caught), a
 * thumbnail of the ATT&CK matrix, the three coverage surfaces, the command-
 * corpus scorecard and ATT&CK drift. "open lab ▸" (or the thumbnail) opens the
 * full ATT&CK COVERAGE LAB (coverageLab.js) — the visuals live there, so the
 * SITREP stays uncluttered.
 *
 * Honest by construction: every number comes from coverageData.generated.js,
 * which tools/attack-eval/snapshot.mjs builds from the judges' result files.
 * Only labels, colours and notes are written here. English-only (src/anansi/**).
 */
import { COVERAGE_DATA } from './coverageData.generated.js';
import { miniMatrix, matrixStats } from './coverageLab.js';
import { sigmaCoverage } from './sigmaCoverage.js';

const D = COVERAGE_DATA;

/** UI-only text per coverage surface; the numbers are merged in from the generated data. */
const SURFACE_UI = Object.freeze({
  active: { label: 'Active attribution', color: '#ff2b2b', note: 'derived from raw live signals (ddos→T1498, c2→T1071…)' },
  explains: { label: 'Explains (feed id)', color: '#d4af37', note: 'rendered when a feed supplies the technique id' },
  detection: { label: 'Sigma detection', color: '#3fa7ff', note: 'Sigma rules verified against the Atomic Red Team command corpus' },
});

/** The measured snapshot (generated numbers + UI labels). Regenerate, never retype. */
export const COVERAGE_SNAPSHOT = Object.freeze({
  attack: D.attack,
  enterprise: D.enterprise,
  surfaces: ['active', 'explains', 'detection'].map((id) => Object.freeze({ id, ...SURFACE_UI[id], ...D.surfaces[id] })),
  scorecard: D.scorecard,
  telemetry: D.telemetry,
  drift: D.drift,
  source: D.source,
});

const pct1 = (x) => `${(100 * x).toFixed(1)}%`;

/** Compact, bounded coverage-gap payload for grounding the copilot's "explain". */
export function coverageGap(snapshot = COVERAGE_SNAPSHOT) {
  const sc = snapshot.scorecard;
  const tm = snapshot.telemetry || {};
  const tiers = (tm.operatingPoints || []).map((o) => `≥${o.level}: recall ${pct1(o.recall)} / precision ${pct1(o.alertPrecision)}`);
  return {
    kind: 'coverage',
    title: 'ATT&CK detection coverage',
    attack: snapshot.attack,
    detectionF1: sc.f1,
    bar: sc.bar,
    alertPrecision: sc.alertPrecision,
    recall: sc.recall,
    breadth: `${sc.breadthDetected}/${sc.breadthCovered}`,
    realTelemetryRecall: tm.captureRecall ?? null,
    realTelemetryPrecision: tm.alertPrecision ?? null,
    techniquesDetected: tm.techDetected ?? null,
    techniquesLabeled: tm.techLabeled ?? null,
    undetectedTechniques: tm.undetected || [],
    alertTiers: tiers,
    drift: (snapshot.drift || []).map((d) => `${d.from}→${d.to}`),
  };
}

function el(doc, tag, cls, text) {
  const n = doc.createElement(tag);
  if (cls) n.className = cls;
  if (text != null) n.textContent = text;
  return n;
}

/** The ATT&CK coverage board: { element, update() }. update is a no-op (static, generated snapshot). */
export function createCoverageBoard(doc = document, snapshot = COVERAGE_SNAPSHOT, { onExplain = null, onOpenLab = null, standalone = false } = {}) {
  // `standalone`: rendered as its own COVERAGE feature panel — no collapse/dropdown
  // chrome, always expanded. Otherwise the compact collapsible card.
  const wrap = el(doc, 'section', standalone ? 'atk-cov atk-cov-standalone' : 'atk-cov collapsed');
  wrap.setAttribute('aria-label', 'ATT&CK detection coverage');
  const tm = snapshot.telemetry || {};
  let head = null;
  let toggle = null;
  let title = null;
  if (!standalone) {
    head = el(doc, 'div', 'atk-cov-head');
    const headL = el(doc, 'div', 'atk-cov-headL');
    toggle = el(doc, 'button', 'atk-cov-toggle', '▾');
    toggle.type = 'button';
    title = el(doc, 'span', 'atk-cov-title', '◆ ATT&CK COVERAGE · measured');
    const tally = el(doc, 'span', 'atk-cov-tally', tm.captureRecall != null ? `${pct1(tm.captureRecall)} on real traces` : '');
    headL.append(toggle, title);
    head.append(headL, tally);
  }

  const body = el(doc, 'div', 'atk-cov-body');
  const sc = snapshot.scorecard;

  // ── Headline verdict: one number, plain words ────────────────────────────
  const detFrac = tm.captureRecall != null ? tm.captureRecall : sc.recall;
  const detPct = Math.round((detFrac || 0) * 100);
  const band = detPct >= 70
    ? { l: 'STRONG', c: '#3fd07a' }
    : detPct >= 40 ? { l: 'FAIR', c: '#f4cf5e' } : { l: 'WEAK', c: '#ff7a1f' };
  const verdict = el(doc, 'div', 'atk-cov-verdict');
  const vnum = el(doc, 'b', 'atk-cov-verdict-num', `${detPct}%`);
  vnum.style.color = band.c;
  const vband = el(doc, 'span', 'atk-cov-verdict-band', band.l);
  vband.style.color = band.c;
  verdict.append(el(doc, 'span', 'atk-cov-verdict-label', 'ATTACKS WE CATCH'), vnum, vband);
  body.append(verdict);
  body.append(el(doc, 'div', 'atk-cov-lead',
    `Of the real attacks our sensors actually logged, we detected about ${detPct}%. The rest slipped through unseen.`));

  // ── Plain-language stat rows (brief style: a number + what it means) ──────
  const statRow = (label, value, why, color) => {
    const row = el(doc, 'div', 'atk-cov-stat');
    const top = el(doc, 'div', 'atk-cov-stat-top');
    const v = el(doc, 'b', 'atk-cov-stat-val', value);
    if (color) v.style.color = color;
    top.append(el(doc, 'span', 'atk-cov-stat-label', label), v);
    row.append(top, el(doc, 'div', 'atk-cov-stat-why', why));
    return row;
  };
  const prec = tm.alertPrecision != null ? tm.alertPrecision : sc.alertPrecision;
  const precPct = Math.round((prec || 0) * 100);
  body.append(statRow('Alert accuracy', `${precPct}%`,
    'When we raise an alert, how often it’s a real detection. Low means a noisy, false-alarm-heavy feed.',
    precPct >= 50 ? '#3fd07a' : '#ff7a1f'));
  if (tm.techDetected != null) {
    body.append(statRow('Techniques we can catch', `${tm.techDetected} of ${tm.techLabeled}`,
      'Distinct ATT&CK attack techniques we actually detect on real traces.'));
  }
  const sig = sigmaCoverage(matrixStats().techniques);
  if (sig.potential) {
    body.append(statRow('Ready-made coverage unused', `${sig.untapped.length}`,
      'Techniques that already have public Sigma rules we haven’t switched on — the cheapest wins. Top three:', '#7fc2ff'));
    const untapped = el(doc, 'div', 'atk-cov-untapped');
    for (const u of sig.untapped.slice(0, 3)) {
      const r = el(doc, 'div', 'atk-cov-untapped-row');
      r.append(el(doc, 'b', null, u.id), doc.createTextNode(` ${u.name}`), el(doc, 'span', 'atk-cov-untapped-n', `${u.rules} rules`));
      r.title = `${u.rules} public Sigma rules exist for ${u.id} ${u.name}; we don’t detect it on real traces yet.`;
      untapped.append(r);
    }
    body.append(untapped);
  }

  // ── Matrix thumbnail → the full lab (visuals + raw scores live there) ─────
  const thumb = el(doc, 'button', 'atk-cov-thumb');
  thumb.type = 'button';
  thumb.title = `Detection F1 ${pct1(sc.f1)} vs ${pct1(sc.bar)} target · ${sc.events.toLocaleString('en-US')} events / ${sc.rules.toLocaleString('en-US')} rules${tm.sensors != null ? ` · ${tm.sensors} log sources` : ''} — full detail in the lab`;
  thumb.setAttribute('aria-label', `Open the ATT&CK coverage lab — ${D.matrix.length} tactics, evidence per technique`);
  thumb.append(miniMatrix(doc, D), el(doc, 'span', 'atk-cov-thumb-cta', 'See the full ATT&CK matrix ▸'));
  if (onOpenLab) thumb.addEventListener('click', () => { try { onOpenLab(); } catch { /* lab not ready */ } });
  else thumb.disabled = true;
  body.append(thumb);

  if (onExplain) {
    const btn = el(doc, 'button', 'atk-cov-explain', 'explain the gaps ▸');
    btn.type = 'button';
    btn.title = 'Ask the grounded copilot to explain these detection gaps and what to fix first';
    btn.addEventListener('click', () => { try { onExplain(coverageGap(snapshot)); } catch { /* copilot not ready */ } });
    body.append(btn);
  }

  if (snapshot.drift.length) {
    const drift = el(doc, 'div', 'atk-cov-drift');
    drift.append(el(doc, 'span', 'atk-cov-drift-h', `⚠ ${snapshot.drift.length} technique${snapshot.drift.length === 1 ? '' : 's'} renamed in newer ATT&CK`));
    for (const d of snapshot.drift) drift.append(el(doc, 'span', 'atk-cov-drift-item', `${d.from} → ${d.to} (${d.name})`));
    body.append(drift);
  }
  body.append(el(doc, 'div', 'atk-cov-src', `measured on real honeypot traces · scored against ${snapshot.source}`));
  if (head) wrap.append(head, body); else wrap.append(body);

  // Collapse chrome only for the compact card; the standalone panel is always open.
  if (!standalone) {
    const STORE_KEY = 'ananzi.fangs.attackCoverage.collapsed';
    let collapsed = true;
    try { const v = globalThis.localStorage?.getItem(STORE_KEY); if (v != null) collapsed = v === '1'; } catch { /* private mode */ }
    const apply = () => {
      wrap.classList.toggle('collapsed', collapsed);
      toggle.textContent = collapsed ? '▸' : '▾';
      toggle.setAttribute('aria-expanded', String(!collapsed));
      toggle.title = collapsed ? 'Expand coverage' : 'Collapse coverage';
    };
    const set = (n) => { collapsed = n; try { globalThis.localStorage?.setItem(STORE_KEY, n ? '1' : '0'); } catch { /* ignore */ } apply(); };
    toggle.addEventListener('click', () => set(!collapsed));
    title.style.cursor = 'pointer';
    title.addEventListener('click', () => set(!collapsed));
    apply();
  }

  return { element: wrap, update() { /* static generated snapshot — nothing to refresh */ } };
}
