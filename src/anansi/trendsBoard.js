/**
 * Ananzi FANGS — TRENDS BOARD.
 *
 * A full-screen "SOC big-board" view, toggled from the HUD, fed by the live
 * attacker-history trends (body.trends from computeTrends) plus the live
 * exposure-gap fusion (attacker techniques vs the detection harness). It is the
 * roomy counterpart to the cramped TRENDS section in the BRIEF: the same data,
 * with space to breathe — KPIs, a daily-volume line, worst-networks / origins /
 * exposure leaderboards, and a sortable repeat-offender table.
 *
 * Self-contained by design (no import from attackMap.js, to avoid a cycle): it
 * pulls the per-technique coverage index straight from coverageLab and does its
 * own small fusion. Hand-built SVG + DOM charts — no charting dependency, in
 * keeping with the rest of the app and its bundle budget. Styled to its own
 * scoped cyberpunk-SOC palette so it reads as a console without restyling the
 * whole app. Degrades honestly: with no history yet, it shows an accruing state.
 */
import { matrixStats, EVIDENCE_UI } from './coverageLab.js';
import { adversaryPressure, pressureBand } from './adversaryPressure.js';
import { liveGroupOverlap, groupOverlapLabel } from './trendsActors.js';
import { forecastVolume, forecastLabel } from '../data/exposureForecast.js';
import { RECON_DISCLAIMER } from '../data/incidentCorrelation.js';

const SVG_NS = 'http://www.w3.org/2000/svg';
const fmt = (n) => Math.round(Number(n) || 0).toLocaleString('en-US');

function el(doc, tag, cls, text) {
  const n = doc.createElement(tag);
  if (cls) n.className = cls;
  if (text != null) n.textContent = text;
  return n;
}
function svg(doc, tag, attrs = {}) {
  const n = doc.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, String(v));
  return n;
}

// Live technique → detection verdict. Lower rank = worse coverage (a bigger gap),
// so gaps sort to the top. The verdict text always rides alongside the color.
export const BOARD_VERDICT = Object.freeze({
  '-': { label: 'NO COVER', color: '#ff2d55', rank: 0 },
  M: { label: 'MISSED', color: '#ff2d55', rank: 0 },
  E: { label: 'EXPLAINED', color: '#ff7a1f', rank: 1 },
  C: { label: 'LAB-ONLY', color: '#ffb300', rank: 2 },
  T: { label: 'DETECTED', color: '#19e6ff', rank: 3 },
});

/**
 * Join live attacker techniques (body.trends.byTechnique: [{key,count}]) with the
 * harness's per-technique evidence tier. Pure. Gaps first, then by live volume.
 * @returns {{id,name,count,ev}[]}
 */
export function boardExposure(byTechnique = [], index = matrixStats().techniques) {
  const rows = [];
  for (const t of byTechnique || []) {
    if (!t || !t.key) continue;
    const rec = index.get(t.key);
    const ev = rec && BOARD_VERDICT[rec.ev] ? rec.ev : '-';
    rows.push({ id: t.key, name: rec?.name || '', count: Number(t.count) || 0, ev });
  }
  rows.sort((a, b) => BOARD_VERDICT[a.ev].rank - BOARD_VERDICT[b.ev].rank || b.count - a.count);
  return rows;
}

/** Headline numbers for the KPI row. Pure, so it is unit-testable. */
export function boardKpis(trends = {}, exposureRows = []) {
  const perDay = Array.isArray(trends.perDay) ? trends.perDay : [];
  const newInfra = perDay.reduce((a, d) => a + (Number(d.newIps) || 0), 0);
  const gaps = exposureRows.filter((r) => BOARD_VERDICT[r.ev].rank <= 1).length;
  return {
    tracked: Number(trends.tracked) || 0,
    repeat: Number(trends.repeatCount) || 0,
    newInfra,
    gaps,
    techniques: exposureRows.length,
    windowDays: Number(trends.windowDays) || 30,
  };
}

const scoreColor = (s) => (s >= 70 ? '#ff2d55' : s >= 40 ? '#ffb300' : '#7f93a1');

/** One horizontal-bar row: label · value · proportional bar in `color`. */
function barRow(doc, { label, value, max, color, tip }) {
  const row = el(doc, 'div', 'tb-bar');
  if (tip) row.title = tip;
  const name = el(doc, 'span', 'tb-bar-name', label);
  const track = el(doc, 'div', 'tb-bar-track');
  const fill = el(doc, 'div', 'tb-bar-fill');
  fill.style.width = `${Math.max(2, (100 * value) / (max || 1)).toFixed(1)}%`;
  fill.style.background = color;
  fill.style.boxShadow = `0 0 8px ${color}66`;
  track.append(fill);
  const val = el(doc, 'span', 'tb-bar-val', typeof value === 'number' ? fmt(value) : value);
  val.style.color = color;
  row.append(name, track, val);
  return row;
}

/** Two-series daily-volume line as inline SVG (unique = yellow, new = cyan). */
function volumeSvg(doc, perDay) {
  const W = 640; const H = 180; const padL = 34; const padR = 8; const padT = 10; const padB = 20;
  const n = perDay.length;
  const uniq = perDay.map((d) => Number(d.uniqueIps) || 0);
  const news = perDay.map((d) => Number(d.newIps) || 0);
  const max = Math.max(1, ...uniq, ...news);
  const x = (i) => padL + (n <= 1 ? 0 : (i * (W - padL - padR)) / (n - 1));
  const y = (v) => H - padB - (v / max) * (H - padT - padB);
  const s = svg(doc, 'svg', { viewBox: `0 0 ${W} ${H}`, class: 'tb-line', preserveAspectRatio: 'none', role: 'img', 'aria-label': `Daily volume, peak ${fmt(max)} unique hostiles` });
  // y gridlines + labels (0, mid, max)
  for (const gv of [0, Math.round(max / 2), max]) {
    s.append(svg(doc, 'line', { x1: padL, x2: W - padR, y1: y(gv), y2: y(gv), class: 'tb-grid' }));
    const t = svg(doc, 'text', { x: padL - 5, y: y(gv) + 3, class: 'tb-axis', 'text-anchor': 'end' });
    t.textContent = fmt(gv);
    s.append(t);
  }
  const path = (vals) => vals.map((v, i) => `${i ? 'L' : 'M'}${x(i).toFixed(1)} ${y(v).toFixed(1)}`).join(' ');
  const area = `${path(uniq)} L${x(n - 1).toFixed(1)} ${y(0)} L${x(0).toFixed(1)} ${y(0)} Z`;
  s.append(svg(doc, 'path', { d: area, class: 'tb-area' }));
  s.append(svg(doc, 'path', { d: path(news), class: 'tb-line-new' }));
  s.append(svg(doc, 'path', { d: path(uniq), class: 'tb-line-uniq' }));
  if (n) s.append(svg(doc, 'circle', { cx: x(n - 1), cy: y(uniq[n - 1]), r: 3, class: 'tb-dot' }));
  return s;
}

const COUNTRY_NAME = { RU: 'Russia', CN: 'China', US: 'United States', NL: 'Netherlands', DE: 'Germany', VN: 'Vietnam', IN: 'India', BR: 'Brazil', GB: 'United Kingdom', KZ: 'Kazakhstan', TH: 'Thailand', FR: 'France', UA: 'Ukraine', IR: 'Iran', KR: 'South Korea' };

export function createTrendsBoard(doc = document, { onClose = null } = {}) {
  const element = el(doc, 'aside', 'trends-board');
  element.id = 'trends-board';
  element.hidden = true;
  element.setAttribute('role', 'dialog');
  element.setAttribute('aria-label', 'Trends board');
  element.setAttribute('aria-modal', 'false');

  const head = el(doc, 'div', 'tb-head');
  const title = el(doc, 'div', 'tb-title');
  title.append(document.createTextNode('F.A.N.G.S '), el(doc, 'b', null, '// TRENDS BOARD'));
  const live = el(doc, 'span', 'tb-live');
  live.append(el(doc, 'i'), document.createTextNode('LIVE'));
  const windowTag = el(doc, 'span', 'tb-window', '');
  const close = el(doc, 'button', 'tb-close', '×');
  close.type = 'button';
  close.setAttribute('aria-label', 'Close trends board');
  head.append(title, live, windowTag, close);

  const body = el(doc, 'div', 'tb-body');
  element.append(head, body);

  let last = null;

  function empty() {
    body.replaceChildren(el(doc, 'div', 'tb-empty',
      'No attacker history yet. The board fills as refreshes accrue — repeat offenders, worst networks and exposure gaps appear once the same IPs and techniques are seen across days.'));
  }

  function render(trends) {
    if (!trends || !((trends.perDay || []).length || (trends.worstNetworks || []).length || (trends.repeatOffenders || []).length)) {
      windowTag.textContent = '';
      empty();
      return;
    }
    const exposure = boardExposure(trends.byTechnique || []);
    const k = boardKpis(trends, exposure);
    windowTag.textContent = `WINDOW · ${k.windowDays}D`;

    // KPI row
    const kpis = el(doc, 'div', 'tb-kpis');
    const kpi = (cls, label, value, foot) => {
      const c = el(doc, 'div', `tb-panel tb-kpi ${cls}`);
      c.append(el(doc, 'div', 'tb-kpi-lab', label), el(doc, 'div', 'tb-kpi-val', value), el(doc, 'div', 'tb-kpi-foot', foot));
      return c;
    };
    const gapsVal = el(doc, 'span');
    gapsVal.append(document.createTextNode(String(k.gaps)), Object.assign(el(doc, 'u'), { textContent: `/${k.techniques || 0}` }));
    kpis.append(
      kpi('y', 'HOSTILES TRACKED', fmt(k.tracked), `over the ${k.windowDays}-day window`),
      kpi('r', 'REPEAT OFFENDERS', fmt(k.repeat), 'seen across ≥2 days'),
      kpi('c', 'NEW INFRASTRUCTURE', fmt(k.newInfra), 'first-seen this window'),
    );
    const gapCard = kpi('a', 'EXPOSURE GAPS', '', 'live techniques your detectors miss');
    gapCard.querySelector('.tb-kpi-val').append(gapsVal);
    kpis.append(gapCard);

    // Panels
    const panel = (titleText, sub, node, wide) => {
      const p = el(doc, 'div', `tb-panel${wide ? ' tb-wide' : ''}`);
      const h = el(doc, 'h3');
      h.append(document.createTextNode(titleText));
      if (sub) h.append(el(doc, 'em', null, ` // ${sub}`));
      p.append(h, node);
      return p;
    };
    const bars = (rows) => { const w = el(doc, 'div', 'tb-bars'); rows.forEach((r) => w.append(r)); return w; };

    // daily volume
    const vol = el(doc, 'div', 'tb-volwrap');
    vol.append(volumeSvg(doc, trends.perDay || []));
    const leg = el(doc, 'div', 'tb-legend');
    leg.innerHTML = '<span class="tb-leg-uniq">● unique hostiles</span><span class="tb-leg-new">● new infrastructure</span>';
    vol.append(leg);
    // FORECAST — a projection of next-day volume from the recent trend, rendered
    // distinctly from the measured lines above. Never an observation; only shown
    // when there is enough history, with its confidence stated.
    const fc = forecastVolume(trends.perDay || []);
    if (fc) {
      const f = el(doc, 'div', 'tb-forecast');
      const dir = fc.direction === 'rising' ? '▲' : fc.direction === 'falling' ? '▼' : '■';
      f.append(
        el(doc, 'span', 'tb-forecast-tag', 'FORECAST'),
        el(doc, 'span', 'tb-forecast-txt', `next day ~${fmt(fc.projected)} (${fmt(fc.band[0])}–${fmt(fc.band[1])}) ${dir} ${fc.deltaPct >= 0 ? '+' : ''}${fc.deltaPct}% · ${fc.confidence}% confidence`),
      );
      f.title = forecastLabel(fc);
      vol.append(f);
    }

    // worst networks
    const nets = (trends.worstNetworks || []).slice(0, 8);
    const netMax = Math.max(1, ...nets.map((x) => x.ipCount));
    const netBars = bars(nets.map((x) => barRow(doc, {
      label: x.asname || x.asn, value: x.ipCount, max: netMax, color: scoreColor(x.maxScore),
      tip: `${x.asn} — ${fmt(x.ipCount)} attacker IPs · worst ${x.maxScore}/100`,
    })));

    // origins
    const geo = (trends.byCountry || []).slice(0, 8);
    const geoMax = Math.max(1, ...geo.map((x) => x.count));
    const geoBars = bars(geo.map((x) => barRow(doc, {
      label: `${x.key} · ${COUNTRY_NAME[x.key] || ''}`.trim(), value: x.count, max: geoMax, color: '#19e6ff',
    })));

    // adversary pressure — live attacker volume × your detection exposure, banded.
    // The actionable upgrade of exposure gaps: a technique only runs hot when many
    // attackers are using it AND you'd likely miss it.
    const pressure = adversaryPressure(trends.byTechnique || [], matrixStats().techniques).slice(0, 8);
    const presBars = bars(pressure.map((x) => barRow(doc, {
      label: `${x.id}${x.name ? ` ${x.name}` : ''}`, value: x.score, max: 100, color: pressureBand(x.score).color,
      tip: `${fmt(x.attackers)} live attacker${x.attackers === 1 ? '' : 's'} · ${EVIDENCE_UI[x.tier]?.label || 'no coverage'} · pressure ${x.score}/100`,
    })));
    // the value cell reads "N · BAND" (live attackers · pressure band), not the raw score
    presBars.querySelectorAll('.tb-bar').forEach((row, i) => {
      const r = pressure[i];
      const v = row.querySelector('.tb-bar-val');
      if (v && r) v.textContent = `${fmt(r.attackers)} · ${pressureBand(r.score).label}`;
    });
    // D3FEND recommended countermeasures for the hottest exposed techniques —
    // "you're seeing this; here's how to defend." Server-enriched (body.trends.
    // defenses); renders nothing when d3fend was unreachable (honest degradation).
    const defenses = (trends.defenses && typeof trends.defenses === 'object') ? trends.defenses : {};
    const presWrap = el(doc, 'div');
    presWrap.append(presBars);
    const defendRows = pressure.filter((x) => Array.isArray(defenses[x.id]) && defenses[x.id].length).slice(0, 3);
    if (defendRows.length) {
      const d = el(doc, 'div', 'tb-defend');
      d.append(el(doc, 'span', 'tb-defend-h', 'DEFEND // MITRE D3FEND countermeasures'));
      for (const r of defendRows) {
        const top = defenses[r.id][0];
        const row = el(doc, 'div', 'tb-defend-row');
        row.append(el(doc, 'b', null, r.id), document.createTextNode(' → '),
          el(doc, 'span', 'tb-defend-cm', `${top.id} ${top.name}`));
        row.title = defenses[r.id].map((c) => `${c.id} ${c.name} (${c.tactic || 'D3FEND'})`).join(' · ');
        d.append(row);
      }
      presWrap.append(d);
    }

    const grid = el(doc, 'div', 'tb-grid-panels');
    grid.append(
      panel('DAILY VOLUME', 'unique vs new hostiles', vol, true),
      panel('WORST NETWORKS', 'attacker IPs hosted', netBars),
      panel('ORIGINS', 'by country', geoBars),
      panel('ADVERSARY PRESSURE', 'live volume × your coverage', presWrap),
    );

    // group overlap — known ATT&CK groups whose techniques overlap the live mix.
    // A LEAD, never attribution: the conservative matcher (actorsForTechniques)
    // reused unchanged, each row labelled "N of M techniques", RECON_DISCLAIMER
    // shown beneath. Only rendered when the live set is distinct enough to match.
    const overlap = liveGroupOverlap(trends.byTechnique || []);
    const ovMax = Math.max(1, ...overlap.map((x) => x.liveVolume));
    const ovBars = bars(overlap.map((x) => barRow(doc, {
      label: `${x.name}${x.country ? ` · ${x.country}` : ''}`,
      value: x.liveVolume, max: ovMax, color: '#b07cff',
      tip: `${groupOverlapLabel(x)}${x.sponsor ? ` · ${x.sponsor}` : ''} · matched ${(x.matched || []).join(', ')}`,
    })));
    // value cell reads the overlap fraction (how many live TTPs this group shares), not raw volume
    ovBars.querySelectorAll('.tb-bar').forEach((row, i) => {
      const r = overlap[i];
      const v = row.querySelector('.tb-bar-val');
      if (v && r) v.textContent = `${r.overlap}/${r.of} TTPs`;
    });
    const ovWrap = el(doc, 'div');
    ovWrap.append(ovBars, el(doc, 'p', 'recon-disclaimer', RECON_DISCLAIMER));

    // offenders table
    const offenders = (trends.repeatOffenders || []).slice(0, 12);
    const table = buildOffenderTable(doc, offenders);

    const sections = [kpis, grid];
    if (overlap.length) sections.push(panel('GROUP OVERLAP', 'live techniques ↔ known actors · a lead, not attribution', ovWrap));
    sections.push(panel('TOP REPEAT OFFENDERS', 'sortable · click a column', table));
    body.replaceChildren(...sections);
  }

  function buildOffenderTable(doc2, rows) {
    const cols = [['ip', 'SOURCE IP'], ['country', 'GEO'], ['days', 'DAYS'], ['spanDays', 'SPAN'], ['score', 'SCORE'], ['sources', 'CORROBORATION']];
    let sortF = 'score'; let dir = 'desc';
    const t = el(doc2, 'table', 'tb-table');
    const draw = () => {
      const sorted = [...rows].sort((a, b) => {
        const x = a[sortF]; const y = b[sortF];
        const c = x < y ? -1 : x > y ? 1 : 0;
        return dir === 'asc' ? c : -c;
      });
      const thead = el(doc2, 'thead');
      const htr = el(doc2, 'tr');
      for (const [f, labtxt] of cols) {
        const th = el(doc2, 'th', null, labtxt + (sortF === f ? (dir === 'asc' ? ' ▲' : ' ▼') : ''));
        th.addEventListener('click', () => { if (f === sortF) dir = dir === 'asc' ? 'desc' : 'asc'; else { sortF = f; dir = 'desc'; } draw(); });
        htr.append(th);
      }
      thead.append(htr);
      const tbody = el(doc2, 'tbody');
      for (const r of sorted) {
        const tr = el(doc2, 'tr');
        const ipCell = el(doc2, 'td', 'tb-ip');
        ipCell.append(document.createTextNode(`${r.ip} `));
        if (r.persistent) ipCell.append(el(doc2, 'span', 'tb-pill', 'PERSIST'));
        const sc = el(doc2, 'td', 'tb-score');
        sc.textContent = String(r.score ?? '');
        sc.style.color = scoreColor(r.score);
        const sources = Array.isArray(r.sources) ? r.sources.join(', ') : (r.sources || '');
        tr.append(ipCell, el(doc2, 'td', null, r.country || ''), el(doc2, 'td', null, String(r.days ?? '')),
          el(doc2, 'td', null, `${r.spanDays ?? 0}d`), sc, el(doc2, 'td', 'tb-dim', sources));
        tbody.append(tr);
      }
      t.replaceChildren(thead, tbody);
    };
    draw();
    return t;
  }

  const hide = () => { if (element.hidden) return; element.hidden = true; try { onClose?.(); } catch { /* caller cleanup is best-effort */ } };
  close.addEventListener('click', hide);
  doc.addEventListener('keydown', (e) => { if (e.key === 'Escape') hide(); });

  return {
    element,
    isOpen: () => !element.hidden,
    open() { element.hidden = false; render(last); },
    close() { hide(); },
    update(bodyIn) { last = bodyIn?.trends || null; if (!element.hidden) render(last); },
  };
}
