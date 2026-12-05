/**
 * Ananzi FANGS — RECON board (event reconstruction).
 *
 * Ties the pure recon models into one collapsible FANGS surface:
 *   • a plain-English narrative of the correlated incidents,
 *   • a timeline strip you can scrub to replay the board "as of" a time,
 *   • incident cards with a reconstructed Cyber Kill Chain + confidence,
 *   • rising-campaign trends,
 *   • a link-analysis graph of shared infrastructure.
 *
 * Honest by construction: everything carries the correlation disclaimer, and
 * the timeline is "as reported", never "as happened". Rendering only; all logic
 * is in src/data/incidentCorrelation|reconTimeline|reconGraph|reconNarrative|
 * reconCampaign.js.
 */
import { correlateIncidents, collectReconEvents, toEvent, RECON_DISCLAIMER } from '../data/incidentCorrelation.js';
import { buildTimeline, visibleAsOf, axisLabel } from '../data/reconTimeline.js';
import {
  buildKnowledgeGraph, layoutKnowledgeGraph, neighbors, blindSpotPaths,
  KG_KINDS, KG_COLOR, KG_LABEL, EVIDENCE_STATE,
} from '../data/knowledgeGraph.js';
import { matrixStats } from './coverageLab.js';
import { clusterCampaigns, campaignLabel } from '../data/campaignClustering.js';
import { evidenceTrail, evidenceLabel } from '../data/provenance.js';
import { toStixBundle } from '../data/stixExport.js';

// Coverage Lab tiers that mean "you would MISS this technique" → blind spot.
const BLIND_TIERS = new Set(['M', 'E', '-']);
import { narrate, caseFile } from '../data/reconNarrative.js';
import { techniqueTrends, topRising } from '../data/reconCampaign.js';
import { techniqueUrl } from '../data/attackTtp.js';

const SVG = 'http://www.w3.org/2000/svg';
const CONF_COLOR = { High: '#ff2b2b', Medium: '#ff8a1f', Low: '#d4af37' };

function el(doc, tag, cls, text) {
  const n = doc.createElement(tag);
  if (cls) n.className = cls;
  if (text != null) n.textContent = text;
  return n;
}
function svg(doc, tag, attrs = {}) {
  const n = doc.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, String(v));
  return n;
}

/** A compact, bounded incident for grounding the copilot / case export. */
function compactIncident(inc) {
  return {
    title: inc.title,
    confidence: inc.confidence,
    killChainCoverage: inc.killChainCoverage,
    techniques: (inc.techniques || []).slice(0, 8).map((t) => t.id),
    sources: (inc.sources || []).length,
    infrastructure: (inc.infrastructure || []).slice(0, 6).map((x) => (typeof x === 'string' ? x : x?.value || x?.ip || x?.id || '')).filter(Boolean),
    // actor LEADS (known for these techniques) — never attribution
    candidateActors: (inc.candidateActors || []).map((a) => ({ name: a.name, country: a.country, overlap: a.overlap, of: a.of })),
  };
}

export function createReconBoard(doc = document, { now = () => Date.now(), onReplay = null, standalone = false, onExplain = null } = {}) {
  const wrap = el(doc, 'section', standalone ? 'recon recon-standalone' : 'recon collapsed');
  wrap.setAttribute('aria-label', 'Event reconstruction');
  const head = el(doc, 'div', 'recon-head');
  const headL = el(doc, 'div', 'recon-headL');
  const toggle = el(doc, 'button', 'recon-toggle', '▾');
  toggle.type = 'button';
  const title = el(doc, 'span', 'recon-title', '◆ RECON · event reconstruction');
  const tally = el(doc, 'span', 'recon-tally', '');
  headL.append(toggle, title);
  head.append(headL, tally);

  const body = el(doc, 'div', 'recon-body');
  const narrative = el(doc, 'p', 'recon-narrative', '');
  const disclaimer = el(doc, 'p', 'recon-disclaimer', RECON_DISCLAIMER);
  // Timeline + scrubber.
  const tlWrap = el(doc, 'div', 'recon-timeline');
  const tlSvgBox = el(doc, 'div', 'recon-tl-bars');
  const scrub = el(doc, 'input', 'recon-scrub');
  scrub.type = 'range';
  scrub.min = '0';
  scrub.max = '100';
  scrub.value = '100';
  const asOf = el(doc, 'div', 'recon-asof', 'Live');
  tlWrap.append(tlSvgBox, scrub, asOf);
  const campaign = el(doc, 'div', 'recon-campaign');
  const campaignsBox = el(doc, 'div', 'recon-campaigns');
  const list = el(doc, 'div', 'recon-list');
  const graphBox = el(doc, 'div', 'recon-graph');
  const empty = el(doc, 'div', 'recon-empty', 'No correlated incidents yet.');
  body.append(narrative, disclaimer, tlWrap, campaign, campaignsBox, graphBox, list, empty);
  wrap.append(head, body);

  // Standalone (its own panel) is always open; the inline board collapses and
  // remembers its state (it is a heavy surface).
  const STORE_KEY = 'ananzi.fangs.recon.collapsed';
  let collapsed = standalone ? false : true;
  if (standalone) {
    head.hidden = true; // the panel supplies its own header
  } else {
    try { const v = globalThis.localStorage?.getItem(STORE_KEY); if (v != null) collapsed = v === '1'; } catch { /* private mode */ }
    const applyCollapsed = () => {
      wrap.classList.toggle('collapsed', collapsed);
      toggle.setAttribute('aria-expanded', String(!collapsed));
      toggle.title = collapsed ? 'Expand reconstruction' : 'Collapse reconstruction';
    };
    const setCollapsed = (n) => { collapsed = n; try { globalThis.localStorage?.setItem(STORE_KEY, n ? '1' : '0'); } catch { /* ignore */ } applyCollapsed(); if (!n) renderDerived(); };
    toggle.addEventListener('click', () => setCollapsed(!collapsed));
    title.style.cursor = 'pointer';
    title.addEventListener('click', () => setCollapsed(!collapsed));
    applyCollapsed();
  }

  let allEvents = [];
  let graphFocus = null; // id of the node the analyst clicked to focus, or null
  let lastGraphEvents = []; // the event set the graph was last built from (for in-place re-render)
  let span = { start: 0, end: 0 };
  let lastIncidents = [];

  function killChainBar(inc) {
    const bar = el(doc, 'span', 'recon-kc');
    const seen = new Set((inc.killChain || []).map((p) => p.index));
    for (let i = 1; i <= 7; i++) {
      const seg = el(doc, 'span', `recon-kc-seg${seen.has(i) ? ' on' : ''}`);
      seg.title = `${i}. ${['Reconnaissance', 'Weaponization', 'Delivery', 'Exploitation', 'Installation', 'Command & Control', 'Actions on Objectives'][i - 1]}`;
      bar.append(seg);
    }
    return bar;
  }

  function incidentCard(inc) {
    const card = el(doc, 'article', 'recon-card');
    card.style.setProperty('--conf', CONF_COLOR[inc.confidence] || '#d4af37');
    const top = el(doc, 'div', 'recon-card-top');
    const pill = el(doc, 'span', 'recon-conf', inc.confidence);
    top.append(pill, el(doc, 'span', 'recon-card-title', inc.title));
    card.append(top);
    const meta = el(doc, 'div', 'recon-card-meta');
    meta.append(killChainBar(inc), el(doc, 'span', 'recon-kc-cov', `${inc.killChainCoverage}/7`));
    card.append(meta);
    if ((inc.techniques || []).length) {
      const tl = el(doc, 'div', 'recon-techs');
      for (const t of inc.techniques.slice(0, 6)) {
        const a = el(doc, 'a', 'recon-tech', t.id);
        a.href = techniqueUrl(t.id);
        a.target = '_blank';
        a.rel = 'noopener noreferrer';
        a.title = `${t.name} · ${t.tacticName}`;
        tl.append(a);
      }
      card.append(tl);
    }
    // Actor LEADS: known adversaries associated with these techniques. A
    // hypothesis (RECON_DISCLAIMER covers the whole board), never attribution.
    if ((inc.candidateActors || []).length) {
      const row = el(doc, 'div', 'recon-actors');
      row.append(el(doc, 'span', 'recon-actors-h', 'known for these TTPs:'));
      for (const a of inc.candidateActors.slice(0, 3)) {
        const chip = el(doc, 'a', 'recon-actor', `${a.name}${a.country ? ` · ${a.country}` : ''}`);
        chip.href = `https://attack.mitre.org/groups/${a.id}/`;
        chip.target = '_blank';
        chip.rel = 'noopener noreferrer';
        chip.title = `${a.name}${a.aliases?.length ? ` (aka ${a.aliases.slice(0, 2).join(', ')})` : ''}${a.sponsor ? ` · suspected sponsor: ${a.sponsor}` : ''} — matches ${a.overlap} of ${a.of} of this incident's techniques. A lead, not attribution.`;
        row.append(chip);
      }
      card.append(row);
    }
    const foot = el(doc, 'div', 'recon-card-foot');
    foot.append(el(doc, 'span', 'recon-card-sub', `${(inc.sources || []).length} source${(inc.sources || []).length === 1 ? '' : 's'} · ${(inc.infrastructure || []).length} infra`));
    const copy = el(doc, 'button', 'recon-copy', 'copy case file');
    copy.type = 'button';
    copy.addEventListener('click', async () => {
      const md = caseFile(inc);
      try { await globalThis.navigator?.clipboard?.writeText(md); copy.textContent = 'copied ✓'; }
      catch { copy.textContent = 'copy failed'; }
      setTimeout(() => { copy.textContent = 'copy case file'; }, 1800);
    });
    foot.append(copy);
    if (onExplain) {
      const explain = el(doc, 'button', 'recon-copy recon-explain', 'explain ▸');
      explain.type = 'button';
      explain.title = 'Ask the grounded copilot to explain this incident and what to do next';
      explain.addEventListener('click', () => { try { onExplain(compactIncident(inc)); } catch { /* copilot not ready */ } });
      foot.append(explain);
    }
    card.append(foot);
    return card;
  }

  function renderTimeline() {
    const tl = buildTimeline(allEvents, { now: now() });
    span = { start: tl.start, end: tl.end };
    // Scientific line chart (dark-adapted): framed field, gridlines, a smooth
    // incident-rate line with markers, and a y-max label. Full width so its
    // x-axis stays aligned with the scrubber below.
    const W = 320;
    const H = 58;
    const padT = 7;
    const padB = 8;
    const s = svg(doc, 'svg', { viewBox: `0 0 ${W} ${H}`, class: 'recon-tl-svg', role: 'img', 'aria-label': `Incident rate over time, peak ${tl.max}` });
    const n = tl.bins.length;
    const max = tl.max || 1;
    const x = (i) => (n <= 1 ? W / 2 : (i * W) / (n - 1));
    const y = (v) => H - padB - (v / max) * (H - padT - padB);
    // horizontal gridlines at 0, mid, max, with small count labels
    for (const gv of [0, Math.round(max / 2), max]) {
      s.append(svg(doc, 'line', { x1: 0, x2: W, y1: y(gv).toFixed(1), y2: y(gv).toFixed(1), class: 'recon-tl-grid' }));
      const t = svg(doc, 'text', { x: 2, y: (y(gv) - 1.5).toFixed(1), class: 'recon-tl-axis' });
      t.textContent = String(gv);
      s.append(t);
    }
    const pts = tl.bins.map((b, i) => `${x(i).toFixed(1)} ${y(b.count).toFixed(1)}`);
    if (pts.length) {
      // soft area under the line, then the line, then markers — publication style
      const area = `M${pts.map((p, i) => `${i ? 'L' : ''}${p}`).join(' ')} L${x(n - 1).toFixed(1)} ${y(0)} L${x(0).toFixed(1)} ${y(0)} Z`;
      s.append(svg(doc, 'path', { d: area, class: 'recon-tl-area' }));
      s.append(svg(doc, 'polyline', { points: pts.join(' '), class: 'recon-tl-line' }));
      if (n <= 48) {
        tl.bins.forEach((b, i) => s.append(svg(doc, 'circle', { cx: x(i).toFixed(1), cy: y(b.count).toFixed(1), r: 1.7, class: 'recon-tl-dot' })));
      }
    }
    tlSvgBox.replaceChildren(s);
  }

  function renderCampaign(events) {
    const rising = topRising(techniqueTrends(events, { now: now() }), { limit: 4 });
    if (!rising.length) { campaign.replaceChildren(); campaign.hidden = true; return; }
    campaign.hidden = false;
    campaign.replaceChildren(el(doc, 'span', 'recon-campaign-h', 'RISING'));
    for (const r of rising) {
      const a = el(doc, 'a', 'recon-campaign-item', `▲ ${r.technique.id} ${r.technique.name} +${r.delta}`);
      a.href = techniqueUrl(r.technique.id);
      a.target = '_blank';
      a.rel = 'noopener noreferrer';
      campaign.append(a);
    }
  }

  // Campaigns: cluster the hosts by shared infrastructure (ASN / malware) so the
  // primary object is the operation, not the indicator. A lead, not proof —
  // co-located hosting shares an ASN too, so this is labelled as such.
  function renderCampaigns(events) {
    const campaigns = clusterCampaigns(events).slice(0, 5);
    if (!campaigns.length) { campaignsBox.replaceChildren(); campaignsBox.hidden = true; return; }
    campaignsBox.hidden = false;
    const nodes = [el(doc, 'span', 'recon-campaigns-h', 'CAMPAIGNS · clustered by shared infrastructure (a lead, not proof)')];
    for (const c of campaigns) {
      const row = el(doc, 'div', 'recon-campaign-row');
      row.append(el(doc, 'b', null, c.id), document.createTextNode(` ${campaignLabel(c).replace(`${c.id} · `, '')}`));
      const sub = [
        c.malware.length ? c.malware.slice(0, 2).join(', ') : null,
        c.countries.length ? `${c.countries.length} countr${c.countries.length === 1 ? 'y' : 'ies'}` : null,
      ].filter(Boolean).join(' · ');
      if (sub) row.append(el(doc, 'span', 'recon-campaign-row-sub', ` — ${sub}`));
      row.title = `IPs: ${c.ips.slice(0, 8).join(', ')}${c.ips.length > 8 ? ` +${c.ips.length - 8} more` : ''}\nASNs: ${c.asns.join(', ') || '—'}\ntechniques: ${c.techniques.join(', ') || '—'}`;
      nodes.push(row);
    }
    campaignsBox.replaceChildren(...nodes);
  }

  // Re-render the graph in place (e.g. after a focus change) without recomputing events.
  function rerenderGraph() { if (lastGraphEvents.length) renderGraph(lastGraphEvents); }
  function setGraphFocus(id) { graphFocus = (graphFocus === id) ? null : id; rerenderGraph(); }

  // Export the current knowledge graph as a STIX 2.1 bundle — the standard CTI
  // exchange format — so the picture can be handed to any threat-intel platform.
  function downloadStix() {
    try {
      const g = buildKnowledgeGraph({ events: lastGraphEvents, coverage: matrixStats().techniques });
      const bundle = toStixBundle(g);
      const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = doc.createElement('a');
      a.href = url;
      a.download = `fangs-stix-${new Date().toISOString().slice(0, 10)}.json`;
      doc.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch { /* export is best-effort; a blocked download must not break the board */ }
  }

  function renderGraph(events) {
    const W = 360;
    const H = 240;
    lastGraphEvents = events;
    const g = layoutKnowledgeGraph(buildKnowledgeGraph({ events, coverage: matrixStats().techniques }), { width: W, height: H });
    if (g.nodes.length <= 1) { graphBox.replaceChildren(); graphBox.hidden = true; graphFocus = null; return; }
    graphBox.hidden = false;

    // Focus: the clicked node + its direct neighbours stay lit; everything else dims.
    const focused = graphFocus && g.nodes.some((n) => n.id === graphFocus) ? graphFocus : null;
    const lit = focused ? new Set([focused, ...neighbors(g, focused).map((x) => x.id)]) : null;
    const isLit = (id) => !lit || lit.has(id);

    const caption = el(doc, 'p', 'recon-graph-caption', focused
      ? 'Focused: this node and its direct links are highlighted, the rest dimmed. Click it again or the background to clear. SOLID = observed, DASHED = assessed lead, RED RING = a technique your detection would miss.'
      : 'How this incident connects: you sit at the centre, with the threat actors, techniques, malware, vulnerabilities and infrastructure tied to it radiating out. A bigger dot was seen more often. A SOLID line was directly observed; a DASHED line is an assessed lead (e.g. an actor that shares a technique) — a hypothesis, not proof. A RED RING marks a technique your detection would miss. Click any node to focus it and see what it reaches.');

    const s = svg(doc, 'svg', { viewBox: `0 0 ${W} ${H}`, class: 'recon-graph-svg' });
    s.addEventListener('click', () => { if (focused) setGraphFocus(focused); }); // background clears focus
    for (const e of g.edges) {
      const assessed = e.state !== EVIDENCE_STATE.OBSERVED; // assessed/forecast render dashed + fainter
      const line = svg(doc, 'line', {
        x1: e.a.x, y1: e.a.y, x2: e.b.x, y2: e.b.y,
        stroke: assessed ? 'rgba(176,124,255,0.5)' : 'rgba(212,175,55,0.32)',
        'stroke-width': assessed ? 0.7 : 0.6,
        opacity: isLit(e.from) && isLit(e.to) ? 1 : 0.1,
        ...(assessed ? { 'stroke-dasharray': '3 2' } : {}),
      });
      const et = svg(doc, 'title');
      et.textContent = `${e.rel || 'link'} · ${e.state}${e.source ? ` · ${e.source}` : ''}${e.reason ? ` — ${e.reason}` : ''}`;
      line.append(et);
      s.append(line);
    }

    const showLabels = g.nodes.length <= 22; // beyond this, labels turn into a hairball — legend + hover carry it
    const shorten = (txt, n = 16) => (txt.length > n ? `${txt.slice(0, n - 1)}…` : txt);
    for (const n of g.nodes) {
      const r = n.kind === 'victim' ? 6 : 3 + Math.min(4, n.weight);
      const assessed = n.state !== EVIDENCE_STATE.OBSERVED; // assessed nodes (e.g. actors) render fainter + dashed
      const nodeLit = isLit(n.id);
      const dim = nodeLit ? 1 : 0.15;
      // Blind spot: a technique in this incident your detection would MISS.
      const blind = n.kind === 'technique' && BLIND_TIERS.has(n.meta?.tier || '-');
      if (blind) {
        s.append(svg(doc, 'circle', {
          cx: n.x, cy: n.y, r: r + 3, fill: 'none', stroke: '#ff2b2b', 'stroke-width': 1.2, 'stroke-opacity': 0.9 * dim, class: 'recon-graph-blind',
        }));
      }
      if (n.id === focused) { // bright ring on the focused node
        s.append(svg(doc, 'circle', { cx: n.x, cy: n.y, r: r + 5, fill: 'none', stroke: '#fff', 'stroke-width': 1.3, 'stroke-opacity': 0.85 }));
      }
      const c = svg(doc, 'circle', {
        cx: n.x, cy: n.y, r, fill: n.color, 'fill-opacity': (assessed ? 0.5 : 1) * dim, opacity: dim,
        stroke: assessed ? n.color : '#0a0908', 'stroke-width': 1, class: 'recon-graph-node', ...(assessed ? { 'stroke-dasharray': '2 1.5' } : {}),
      });
      const t = svg(doc, 'title');
      t.textContent = `${KG_LABEL[n.kind] || n.kind}: ${n.label} · ${n.state}${blind ? ` · BLIND SPOT — detection tier ${n.meta?.tier || '-'} (you would miss this)` : ''} · click to focus`;
      c.append(t);
      c.addEventListener('click', (ev) => { ev.stopPropagation(); setGraphFocus(n.id); });
      s.append(c);
      if (showLabels || (focused && nodeLit)) {
        const right = n.x >= W / 2;
        const label = svg(doc, 'text', {
          x: n.x + (right ? r + 3 : -(r + 3)), y: n.y + 2.5,
          'text-anchor': right ? 'start' : 'end', class: 'recon-graph-label', opacity: dim,
        });
        label.textContent = n.kind === 'victim' ? 'You' : shorten(String(n.label));
        s.append(label);
      }
    }

    // Legend: the kinds this incident has, plus the provenance key (solid vs dashed).
    const present = KG_KINDS.filter((ty) => g.nodes.some((n) => n.kind === ty));
    const legend = el(doc, 'div', 'recon-graph-legend');
    for (const ty of present) {
      const item = el(doc, 'span', 'recon-graph-legend-item');
      const dot = el(doc, 'span', 'recon-graph-legend-dot');
      dot.style.background = KG_COLOR[ty];
      item.append(dot, el(doc, 'span', null, KG_LABEL[ty]));
      legend.append(item);
    }
    const key = el(doc, 'span', 'recon-graph-legend-item recon-graph-legend-prov');
    key.append(el(doc, 'span', 'recon-graph-prov-solid'), el(doc, 'span', null, 'observed'),
      el(doc, 'span', 'recon-graph-prov-dashed'), el(doc, 'span', null, 'assessed (lead)'));
    legend.append(key);
    if (g.nodes.some((n) => n.kind === 'technique' && BLIND_TIERS.has(n.meta?.tier || '-'))) {
      const blindKey = el(doc, 'span', 'recon-graph-legend-item');
      blindKey.append(el(doc, 'span', 'recon-graph-legend-blind'), el(doc, 'span', null, 'detection blind spot'));
      legend.append(blindKey);
    }

    const exportRow = el(doc, 'div', 'recon-graph-export');
    const stixBtn = el(doc, 'button', 'recon-graph-stix', '⇩ export STIX 2.1 bundle');
    stixBtn.type = 'button';
    stixBtn.title = 'Download this knowledge graph as a STIX 2.1 bundle (TLP:CLEAR) for any threat-intel platform';
    stixBtn.addEventListener('click', downloadStix);
    exportRow.append(stixBtn);

    const children = [caption, s, legend, exportRow];
    // When a node is focused, surface the blind spots reachable from it — the
    // signature "what connected to this would I miss?" query, inline.
    if (focused) {
      const fnode = g.nodes.find((n) => n.id === focused);
      const rows = blindSpotPaths(g, focused).filter((rw) => rw.blind).slice(0, 4);
      const info = el(doc, 'div', 'recon-graph-focus');
      info.append(el(doc, 'span', 'recon-graph-focus-h', `FROM ${KG_LABEL[fnode.kind] || fnode.kind} ${fnode.label}`));
      // Evidence trail: where this entity's links come from and how sure we are.
      info.append(el(doc, 'span', 'recon-graph-focus-ev', `evidence — ${evidenceLabel(evidenceTrail(g, focused))}`));
      if (rows.length) {
        info.append(el(doc, 'span', 'recon-graph-focus-sub', 'reaches techniques your detection would miss:'));
        for (const rw of rows) {
          const line = el(doc, 'div', 'recon-graph-focus-row');
          line.append(el(doc, 'b', null, rw.technique.label),
            document.createTextNode(` ${rw.technique.meta?.name || ''} · ${rw.infra.length} infra`));
          info.append(line);
        }
      } else {
        info.append(el(doc, 'span', 'recon-graph-focus-sub', 'no uncovered techniques reachable from here.'));
      }
      children.push(info);
    }
    graphBox.replaceChildren(...children);
  }

  // Recompute everything from the (possibly rewound) event set.
  function renderDerived() {
    if (collapsed) return;
    const live = scrub.value >= 100;
    const playMs = live ? now() : Math.round(span.start + ((Number(scrub.value) / 100) * (span.end - span.start)));
    const events = live ? allEvents : visibleAsOf(allEvents, playMs);
    asOf.textContent = live ? 'Live' : `as of ${axisLabel(playMs)}`;
    asOf.classList.toggle('rewound', !live);
    const incidents = correlateIncidents(events, { now: now() });
    lastIncidents = incidents;
    // Drive the globe: replay country-level signal pulses as-of the playhead.
    try { onReplay?.({ live, playheadMs: playMs, events: allEvents }); } catch { /* map not ready */ }
    tally.textContent = incidents.length ? `${incidents.length} incident${incidents.length === 1 ? '' : 's'}` : '';
    narrative.textContent = narrate(incidents, { now: now() });
    renderCampaign(events);
    renderCampaigns(events);
    renderGraph(events);
    empty.hidden = incidents.length > 0;
    list.replaceChildren(...incidents.map(incidentCard));
  }

  scrub.addEventListener('input', renderDerived);

  function update(snapshots) {
    // Normalize once; every model (timeline, graph, campaign, correlation)
    // then works on the same canonical events (toEvent is idempotent).
    allEvents = collectReconEvents(snapshots || {}).map((e) => toEvent(e, { now: now() }));
    renderTimeline();
    renderDerived();
  }

  return { element: wrap, update, getIncidents: () => lastIncidents.map(compactIncident) };
}
