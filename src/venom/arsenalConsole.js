/**
 * V.E.N.O.M ARSENAL: the operator console.
 *
 * A full-screen view with its own look. It is not a FANGS board: it is built to
 * read like an offensive operator's target board (which CVEs are being fired,
 * how armed they are, how fast they move) while staying a passive, defensive
 * intel view. Nothing here contacts a target. Exploit code is never shown, only
 * metadata and links to where the public record lives.
 *
 * Tabs: TARGETS (ranked list + detail drawer), C2 (Diamond Model dossiers),
 * OT/ICS, MATRIX (ATT&CK heat map + Pyramid of Pain). Hand-built DOM, no
 * framework, like the rest of the app.
 */
import {
  t,
  tn,
  translateKnown,
  formatNumber,
  formatDate,
} from '../i18n/index.js';
import {
  ARSENAL_URL,
  STATE_UI,
  FILTERS,
  rowView,
  filterRows,
  sortRows,
  consoleKpis,
  healthLine,
  killChainLanes,
  safeHref,
  pct,
  LEVEL_LABEL,
} from './arsenalModel.js';

const REFRESH_MS = 5 * 60_000;

function el(doc, tag, cls, text) {
  const n = doc.createElement(tag);
  if (cls) n.className = cls;
  if (text != null) n.textContent = text;
  return n;
}
function link(doc, href, text, cls = 'vn-link') {
  const safe = safeHref(href);
  if (!safe) return el(doc, 'span', cls, text);
  const a = el(doc, 'a', cls, text);
  a.href = safe;
  a.target = '_blank';
  a.rel = 'noopener noreferrer';
  return a;
}
function chip(doc, text, tone, title) {
  const c = el(doc, 'span', `vn-chip vn-t-${tone}`, text);
  if (title) c.title = title;
  return c;
}
function section(doc, title, ...children) {
  const s = el(doc, 'section', 'vn-sec');
  s.append(el(doc, 'h3', 'vn-sec-h', title), ...children.filter(Boolean));
  return s;
}
const num = (n) => formatNumber(Number(n) || 0);
/** 'YYYY-MM-DD' (or a full ISO time) → a localized day; anything else → '—'. */
export function day(d) {
  const m = /^(\d{4}-\d{2}-\d{2})/.exec(String(d || ''));
  const at = m ? Date.parse(`${m[1]}T00:00:00Z`) : NaN;
  if (!Number.isFinite(at)) return '—';
  return formatDate(new Date(at), {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    timeZone: 'UTC',
  });
}
const level = (v) =>
  v == null || v === ''
    ? '—'
    : LEVEL_LABEL[v]
      ? t(LEVEL_LABEL[v])
      : translateKnown(String(v));
const LEVEL_TONE = {
  high: 'crit',
  yes: 'crit',
  critical: 'crit',
  medium: 'warn',
  low: 'low',
  no: 'low',
  none: 'low',
};

export function createArsenalConsole(
  doc = document,
  { fetchImpl = (...a) => globalThis.fetch(...a), onClose = null } = {},
) {
  const state = {
    body: null,
    rows: [],
    tab: 'targets',
    query: '',
    filter: 'all',
    sort: 'rank',
    selected: null,
    error: null,
    loading: false,
  };
  let timer = null;

  const element = el(doc, 'aside', 'venom-console');
  element.id = 'venom-console';
  element.hidden = true;
  element.setAttribute('role', 'dialog');
  element.setAttribute('aria-label', t('V.E.N.O.M ARSENAL'));

  // ── header ────────────────────────────────────────────────────────────────
  const head = el(doc, 'header', 'vn-head');
  const brand = el(doc, 'div', 'vn-brand');
  brand.append(
    el(doc, 'span', 'vn-mark', 'V.E.N.O.M'),
    el(doc, 'span', 'vn-sub', t('// ARSENAL')),
  );
  const prompt = el(doc, 'div', 'vn-prompt');
  prompt.setAttribute('aria-hidden', 'true');
  const live = el(doc, 'span', 'vn-live');
  const close = el(doc, 'button', 'vn-close', '✕');
  close.type = 'button';
  close.setAttribute('aria-label', t('Close ARSENAL'));
  head.append(brand, prompt, live, close);

  const kpis = el(doc, 'div', 'vn-kpis');
  const tabs = el(doc, 'nav', 'vn-tabs');
  tabs.setAttribute('role', 'tablist');
  const TABS = [
    ['targets', t('TARGETS')],
    ['c2', t('C2 DOSSIERS')],
    ['ot', t('OT/ICS')],
    ['matrix', t('ATT&CK MATRIX')],
  ];
  const tabBtns = new Map();
  for (const [id, label] of TABS) {
    const b = el(doc, 'button', 'vn-tab', label);
    b.type = 'button';
    b.setAttribute('role', 'tab');
    b.addEventListener('click', () => {
      state.tab = id;
      render();
    });
    tabBtns.set(id, b);
    tabs.append(b);
  }
  const body = el(doc, 'div', 'vn-body');
  const foot = el(doc, 'footer', 'vn-foot');
  element.append(head, kpis, tabs, body, foot);

  // ── data ──────────────────────────────────────────────────────────────────
  async function load() {
    state.loading = true;
    renderLive();
    try {
      const res = await fetchImpl(ARSENAL_URL, {
        headers: { Accept: 'application/json' },
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      state.body = await res.json();
      state.rows = (state.body.entries || []).map(rowView);
      state.error = null;
      if (state.selected && !state.rows.some((r) => r.cve === state.selected))
        state.selected = null;
    } catch (err) {
      state.error = err?.message || String(err);
    } finally {
      state.loading = false;
      render();
    }
  }

  // ── render ────────────────────────────────────────────────────────────────
  function renderLive() {
    const snap = state.body?.snapshot;
    live.replaceChildren();
    let text = t('CONNECTING');
    let tone = 'wait';
    if (state.error && !state.body) {
      text = t('NO SIGNAL');
      tone = 'err';
    } else if (snap) {
      const mins = Math.round((Number(snap.ageSeconds) || 0) / 60);
      text =
        state.loading || snap.refreshing
          ? t('SYNCING')
          : mins < 2
            ? t('LIVE')
            : t('{n} MIN OLD', { n: mins });
      tone = mins > 90 ? 'warn' : 'hit';
    }
    live.className = `vn-live vn-t-${tone}`;
    live.append(el(doc, 'i'), doc.createTextNode(text));
    const scope = state.body?.region?.countries?.join(',') || 'world';
    // i18n-ignore: a terminal command line, shown as code
    prompt.textContent = `operator@venom:~$ arsenal --window ${state.body?.observationWindow?.days || 7}d --scope ${scope}`;
  }

  function renderKpis() {
    const k = consoleKpis(state.body || {});
    const tile = (value, label, tone, title) => {
      const d = el(doc, 'div', `vn-kpi vn-t-${tone}`);
      if (title) d.title = title;
      d.append(el(doc, 'b', null, num(value)), el(doc, 'span', null, label));
      return d;
    };
    kpis.replaceChildren(
      tile(
        k.cves,
        t('CVEs in play'),
        'crit',
        t('Distinct CVEs fired at honeypots in the last {n} days', {
          n: k.windowDays,
        }),
      ),
      tile(
        k.shooters,
        t('Shooters'),
        'crit',
        t('Distinct attacker IPs (known research scanners removed)'),
      ),
      tile(
        k.kev,
        t('In KEV'),
        'warn',
        t('In the CISA Known Exploited Vulnerabilities catalog'),
      ),
      tile(
        k.ransomware,
        t('Ransomware'),
        'warn',
        t('KEV says ransomware crews use it'),
      ),
      tile(
        k.newlyArmed,
        t('Newly armed'),
        'acid',
        t(
          'Gained a public weapon (PoC, Exploit-DB, Nuclei, Metasploit) recently',
        ),
      ),
      tile(
        k.scanners,
        t('Scanners filtered'),
        'low',
        t(
          'Research scanners (MISP warning lists) counted apart, not as attackers',
        ),
      ),
    );
  }

  function renderTargets() {
    const wrap = el(doc, 'div', 'vn-targets');
    const tools = el(doc, 'div', 'vn-tools');
    const search = el(doc, 'input', 'vn-search');
    search.type = 'search';
    search.placeholder = t('grep CVE / vendor / product');
    search.setAttribute('aria-label', t('Filter targets'));
    search.value = state.query;
    search.addEventListener('input', () => {
      state.query = search.value;
      drawList();
    });
    const chips = el(doc, 'div', 'vn-filters');
    for (const f of FILTERS) {
      const b = el(
        doc,
        'button',
        `vn-filter${state.filter === f.id ? ' on' : ''}`,
        t(f.label),
      );
      b.type = 'button';
      b.setAttribute('aria-pressed', String(state.filter === f.id));
      b.addEventListener('click', () => {
        state.filter = f.id;
        render();
      });
      chips.append(b);
    }
    const sort = el(doc, 'select', 'vn-sort');
    sort.setAttribute('aria-label', t('Sort targets'));
    for (const [id, label] of [
      ['rank', t('Sort: most shooters fired')],
      ['priority', t('Sort: severity × likelihood')],
      ['epss', t('Sort: EPSS')],
      ['cve', t('Sort: CVE id')],
    ]) {
      const o = el(doc, 'option', null, label);
      o.value = id;
      o.selected = state.sort === id;
      sort.append(o);
    }
    sort.addEventListener('change', () => {
      state.sort = sort.value;
      drawList();
    });
    tools.append(search, chips, sort);

    const split = el(
      doc,
      'div',
      `vn-split${state.selected ? ' has-drawer' : ''}`,
    );
    const list = el(doc, 'div', 'vn-list');
    list.setAttribute('role', 'listbox');
    list.setAttribute('aria-label', t('Targets'));
    const drawer = el(doc, 'div', 'vn-drawer');
    split.append(list, drawer);
    wrap.append(tools, split);

    function drawList() {
      const rows = sortRows(filterRows(state.rows, state), state.sort);
      list.replaceChildren();
      const hdr = el(doc, 'div', 'vn-row vn-row-h');
      for (const h of [
        '#',
        t('CVE'),
        t('TARGET'),
        t('SHOOTERS'),
        t('ARMORY'),
        t('EPSS'),
        t('PRIORITY'),
        t('TREND'),
        t('CALL'),
      ])
        hdr.append(el(doc, 'span', null, h));
      list.append(hdr);
      if (!rows.length) {
        list.append(
          el(
            doc,
            'div',
            'vn-empty',
            state.rows.length
              ? t('No targets match this filter.')
              : t('No CVEs fired at the honeypots in this window yet.'),
          ),
        );
        return;
      }
      for (const r of rows) {
        const row = el(
          doc,
          'button',
          `vn-row${state.selected === r.cve ? ' sel' : ''}`,
        );
        row.type = 'button';
        row.setAttribute('role', 'option');
        row.setAttribute('aria-selected', String(state.selected === r.cve));
        const cve = el(doc, 'span', 'vn-cve', r.cve);
        if (r.kev) cve.append(chip(doc, 'KEV', 'warn', t('In CISA KEV')));
        if (r.ransomware)
          cve.append(
            chip(doc, t('RANSOM'), 'crit', t('Known ransomware use (KEV)')),
          );
        if (r.ot)
          cve.append(chip(doc, 'OT', 'acid', t('In a CISA ICS advisory')));
        const armory = el(doc, 'span', 'vn-armory');
        for (const w of r.weapons) {
          const s = el(doc, 'i', `vn-w vn-w-${w.state}`, t(w.label));
          s.title = `${t(w.label)}: ${w.state === 'present' ? t('public') : w.state === 'absent' ? t('none found') : t('not checked yet')}`;
          armory.append(s);
        }
        const trend = el(
          doc,
          'span',
          `vn-t-${r.momentumUi.tone}`,
          `${r.momentumUi.glyph}${r.pct != null ? ` ${r.pct > 0 ? '+' : ''}${Math.round(r.pct)}%` : ''}`,
        );
        trend.title = t(r.momentumUi.label);
        row.append(
          el(doc, 'span', 'vn-rank', String(r.rank).padStart(2, '0')),
          cve,
          el(doc, 'span', 'vn-target', r.target || '—'),
          el(doc, 'span', 'vn-num', `${num(r.shooters)} / ${num(r.hits)}`),
          armory,
          el(doc, 'span', 'vn-num', pct(r.epss)),
          chip(doc, t(r.quadrantUi.label), r.quadrantUi.tone),
          trend,
          chip(doc, t(r.actionUi.label), r.actionUi.tone),
        );
        row.addEventListener('click', () => {
          state.selected = state.selected === r.cve ? null : r.cve;
          split.classList.toggle('has-drawer', Boolean(state.selected));
          drawList();
          drawDrawer();
        });
        list.append(row);
      }
    }

    function drawDrawer() {
      drawer.replaceChildren();
      const entry = (state.body?.entries || []).find(
        (e) => e.cve === state.selected,
      );
      if (!entry) return;
      drawer.append(...drawerContent(entry));
      drawer.scrollTop = 0;
    }

    drawList();
    drawDrawer();
    return wrap;
  }

  function drawerContent(e) {
    const r = rowView(e);
    const out = [];
    const top = el(doc, 'div', 'vn-lock');
    const x = el(doc, 'button', 'vn-close vn-close-sm', '✕');
    x.type = 'button';
    x.setAttribute('aria-label', t('Close target'));
    x.addEventListener('click', () => {
      state.selected = null;
      render();
    });
    top.append(
      el(doc, 'div', 'vn-lock-tag', t('TARGET LOCK')),
      el(doc, 'h2', 'vn-lock-cve', e.cve),
      el(doc, 'div', 'vn-lock-name', r.target || e.name || ''),
      x,
    );
    const tags = el(doc, 'div', 'vn-lock-tags');
    tags.append(
      chip(doc, t(r.quadrantUi.label), r.quadrantUi.tone),
      chip(doc, `${t('CALL')}: ${t(r.actionUi.label)}`, r.actionUi.tone),
    );
    if (r.kev) tags.append(chip(doc, 'KEV', 'warn'));
    if (r.ransomware) tags.append(chip(doc, t('RANSOM'), 'crit'));
    if (r.cvss != null)
      tags.append(
        chip(
          doc,
          `CVSS ${r.cvss}`,
          r.cvss >= 9 ? 'crit' : r.cvss >= 7 ? 'warn' : 'low',
        ),
      );
    top.append(tags);
    const refs = el(doc, 'div', 'vn-refs');
    refs.append(
      link(
        doc,
        `https://www.cve.org/CVERecord?id=${encodeURIComponent(e.cve)}`,
        'CVE.org',
      ),
      link(
        doc,
        `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(e.cve)}`,
        'NVD',
      ),
    );
    top.append(refs);
    out.push(top);

    // why it's hot
    const why = el(doc, 'ul', 'vn-why');
    for (const w of e.whyHot || []) {
      const li = el(doc, 'li');
      li.append(
        chip(
          doc,
          level(w.evidenceClass || 'inferred'),
          w.evidenceClass === 'observed'
            ? 'crit'
            : w.evidenceClass === 'confirmed'
              ? 'warn'
              : 'low',
        ),
        el(doc, 'span', null, w.text),
      );
      why.append(li);
    }
    out.push(section(doc, t('WHY IT’S HOT'), why));

    // pressure
    const p = el(doc, 'div', 'vn-grid');
    const cell = (label, value, tone = 'ink') => {
      const c = el(doc, 'div', `vn-cell vn-t-${tone}`);
      c.append(el(doc, 'span', null, label), el(doc, 'b', null, value));
      return c;
    };
    p.append(
      cell(t('Shooters'), num(r.shooters), 'crit'),
      cell(t('Hits'), num(r.hits)),
      cell(t('Countries'), num(r.countries)),
      cell(
        t('Research scanners'),
        num(e.researchScanners?.count ?? e.researchScanners ?? 0),
        'low',
      ),
    );
    const origins = (e.countries || [])
      .slice(0, 6)
      .map((c) => `${c.key} ${num(c.count)}`)
      .join(' · ');
    out.push(
      section(
        doc,
        t('PRESSURE · OUR HONEYPOTS'),
        p,
        origins
          ? el(
              doc,
              'div',
              'vn-note',
              `${t('Origins (IP registration)')}: ${origins}`,
            )
          : null,
      ),
    );

    // weaponization: kill chain lanes
    const lanes = el(doc, 'div', 'vn-lanes');
    for (const lane of killChainLanes(e.timeline || [])) {
      const L = el(doc, 'div', 'vn-lane');
      L.append(el(doc, 'div', 'vn-lane-h', translateKnown(lane.phase)));
      for (const ev of lane.events) {
        const ui = STATE_UI[ev.state] || STATE_UI.unknown;
        const row = el(doc, 'div', `vn-ev vn-s-${ui.tone}`);
        const label = ev.link
          ? link(doc, ev.link, translateKnown(ev.label))
          : el(doc, 'span', null, translateKnown(ev.label));
        row.title = [ev.source, ev.basis].filter(Boolean).join(' — ');
        row.append(
          el(doc, 'i', 'vn-glyph', ui.glyph),
          label,
          el(
            doc,
            'span',
            'vn-ev-date',
            ev.date
              ? day(ev.date)
              : ev.undated
                ? t('date pending')
                : t(ui.label),
          ),
          ev.attack ? el(doc, 'span', 'vn-ev-ttp', ev.attack) : el(doc, 'span'),
        );
        L.append(row);
      }
      lanes.append(L);
    }
    const legend = el(doc, 'div', 'vn-legend');
    for (const [, ui] of Object.entries(STATE_UI))
      legend.append(
        el(doc, 'span', `vn-s-${ui.tone}`, `${ui.glyph} ${t(ui.label)}`),
      );
    out.push(section(doc, t('WEAPONIZATION · KILL CHAIN'), lanes, legend));

    // priority
    const pr = e.priority || {};
    const pg = el(doc, 'div', 'vn-grid');
    const lv = (o) => level(o?.level);
    pg.append(
      cell(
        t('Exploitability'),
        lv(pr.exploitability),
        LEVEL_TONE[pr.exploitability?.level] || 'low',
      ),
      cell(
        t('Active exploitation'),
        lv(pr.activeExploitation),
        LEVEL_TONE[pr.activeExploitation?.level] || 'low',
      ),
      cell(t('Impact'), lv(pr.impact), LEVEL_TONE[pr.impact?.level] || 'low'),
      cell(
        t('Patch'),
        level(pr.patch?.state),
        pr.patch?.state === 'available' ? 'acid' : 'warn',
      ),
    );
    out.push(
      section(
        doc,
        t('PRIORITY · SEVERITY × LIKELIHOOD'),
        pg,
        pr.exploitability?.vector
          ? el(doc, 'code', 'vn-code', pr.exploitability.vector)
          : null,
        el(
          doc,
          'div',
          'vn-note',
          t(
            'Asset value is yours to judge: V.E.N.O.M has no inventory of your systems. CVSS is severity, EPSS is likelihood; neither is risk on its own.',
          ),
        ),
      ),
    );

    // confidence
    const c = e.confidence || {};
    const cg = el(doc, 'div', 'vn-grid');
    for (const [k, label] of [
      ['timeliness', t('Timeliness')],
      ['relevance', t('Relevance')],
      ['accuracy', t('Accuracy')],
    ]) {
      const node = cell(label, lv(c[k]), LEVEL_TONE[c[k]?.level] || 'low');
      node.title = c[k]?.basis || '';
      cg.append(node);
    }
    cg.append(cell(t('Call'), t(r.actionUi.label), r.actionUi.tone));
    out.push(section(doc, t('INTEL CONFIDENCE'), cg));

    // hunt
    if (e.hunt) {
      const h = e.hunt;
      const hunt = el(doc, 'div', 'vn-hunt');
      hunt.append(el(doc, 'p', 'vn-hyp', h.hypothesis));
      if (h.technique?.id)
        hunt.append(
          el(doc, 'div', 'vn-note', `${t('Technique')}: `),
          link(
            doc,
            h.technique.url,
            `${h.technique.id} ${h.technique.name || ''}`,
          ),
        );
      if (h.detectionStrategy)
        hunt.append(
          el(
            doc,
            'div',
            'vn-note',
            `${t('Detection strategy')}: ${h.detectionStrategy}`,
          ),
        );
      const srcs = [
        ...new Set(
          (h.analytics || []).flatMap((a) =>
            (a.logSources || []).map((l) => l.name),
          ),
        ),
      ].slice(0, 8);
      if (srcs.length)
        hunt.append(
          el(doc, 'div', 'vn-note', `${t('Log sources')}: ${srcs.join(' · ')}`),
        );
      if (h.mitigations?.length)
        hunt.append(
          el(
            doc,
            'div',
            'vn-note',
            `${t('Mitigations')}: ${h.mitigations.map((m) => `${m.id} ${m.name}`).join(' · ')}`,
          ),
        );
      if (h.followOn?.length)
        hunt.append(
          el(
            doc,
            'div',
            'vn-note',
            `${t('Seen alongside')}: ${h.followOn.map((f) => `${f.id} ${f.name}`).join(' · ')}`,
          ),
        );
      hunt.append(el(doc, 'div', 'vn-note vn-dim', h.outcomes));
      out.push(section(doc, t('HUNT STARTER · DEFENSIVE'), hunt));
    }

    // OT/ICS
    if (e.ics?.length) {
      const ul = el(doc, 'ul', 'vn-ics');
      for (const a of e.ics.slice(0, 5)) {
        const li = el(doc, 'li');
        li.append(
          link(doc, a.url, a.id),
          el(doc, 'span', null, ` ${a.title || ''}`),
          el(doc, 'div', 'vn-note', (a.sectors || []).join(' · ')),
        );
        ul.append(li);
      }
      out.push(section(doc, t('OT/ICS · CISA ADVISORIES'), ul));
    }

    out.push(
      el(
        doc,
        'div',
        'vn-note vn-dim',
        t(
          'Passive intel only. Exploit code is never shown here: follow the links to the public record.',
        ),
      ),
    );
    return out;
  }

  function renderC2() {
    const d = state.body?.c2Dossiers;
    const wrap = el(doc, 'div', 'vn-c2');
    if (!d) {
      wrap.append(el(doc, 'div', 'vn-empty', t('C2 trackers not loaded yet.')));
      return wrap;
    }
    wrap.append(
      el(
        doc,
        'div',
        'vn-note',
        `${tn(d.servers, '{count} C2 server', '{count} C2 servers', { count: num(d.servers) })} · ${tn(d.families, '{count} family', '{count} families', { count: num(d.families) })} · ${tn(d.overlaps, '{count} also hit our sensors', '{count} also hit our sensors', { count: num(d.overlaps) })}`,
      ),
    );
    const grid = el(doc, 'div', 'vn-dossiers');
    for (const x of d.dossiers || []) {
      const v = x.vertices;
      const card = el(doc, 'article', 'vn-dossier');
      const h = el(doc, 'header', 'vn-dossier-h');
      h.append(
        el(doc, 'b', null, x.family),
        chip(
          doc,
          level(x.confidence),
          x.confidence === 'moderate' ? 'warn' : 'low',
          t('Confidence rises when several trackers list the same server'),
        ),
      );
      if (x.dualUse)
        h.append(
          chip(
            doc,
            t('DUAL-USE'),
            'acid',
            t('Also used for authorised red-team tests'),
          ),
        );
      const dia = el(doc, 'div', 'vn-diamond');
      const vx = (cls, label, value, note) => {
        const n = el(doc, 'div', `vn-vx ${cls}`);
        n.append(el(doc, 'span', null, label), el(doc, 'b', null, value));
        if (note) n.title = note;
        return n;
      };
      const where =
        v.infrastructure.countries
          .map((c) => `${c.cc} ${c.servers}`)
          .join(' ') || '—';
      dia.append(
        vx('vn-vx-adv', t('ADVERSARY'), t('Unattributed'), v.adversary.note),
        vx('vn-vx-cap', t('CAPABILITY'), translateKnown(v.capability.kind)),
        vx(
          'vn-vx-inf',
          t('INFRASTRUCTURE'),
          tn(v.infrastructure.servers, '{count} server', '{count} servers', {
            count: num(v.infrastructure.servers),
          }),
          `${where}${v.infrastructure.countryUnknown ? ` · ${t('{n} country unknown', { n: v.infrastructure.countryUnknown })}` : ''}`,
        ),
        vx(
          'vn-vx-vic',
          t('VICTIM (OUR SENSORS)'),
          v.victim.sensorOverlap
            ? t('{n} overlap', { n: num(v.victim.sensorOverlap) })
            : t('none'),
          t('Only Ananzi’s own honeypot sensors, never a real organisation'),
        ),
        el(doc, 'i', 'vn-diamond-core', '◆'),
      );
      card.append(h, dia, el(doc, 'div', 'vn-note', x.basis));
      grid.append(card);
    }
    if (!d.dossiers?.length)
      grid.append(
        el(
          doc,
          'div',
          'vn-empty',
          t('No C2 servers listed right now, or the trackers are down.'),
        ),
      );
    const feeds = el(doc, 'div', 'vn-note vn-dim');
    feeds.textContent = Object.values(d.feeds || {})
      .map((f) => `${f.label}: ${f.status}`)
      .join(' · ');
    wrap.append(
      grid,
      el(doc, 'div', 'vn-note vn-dim', translateKnown(d.basis)),
      feeds,
    );
    return wrap;
  }

  function renderOt() {
    const o = state.body?.ot;
    const wrap = el(doc, 'div', 'vn-ot');
    if (!o) {
      wrap.append(el(doc, 'div', 'vn-empty', t('OT/ICS data not loaded yet.')));
      return wrap;
    }
    const protos = el(doc, 'div', 'vn-protos');
    const max = Math.max(1, ...(o.protocols || []).map((p) => p.shooters));
    for (const p of o.protocols || []) {
      const row = el(doc, 'div', 'vn-proto');
      const bar = el(doc, 'i', 'vn-bar');
      bar.style.width = `${Math.max(3, (100 * p.shooters) / max)}%`;
      row.title = p.use || '';
      const track = el(doc, 'span', 'vn-track');
      track.append(bar);
      row.append(
        el(doc, 'b', null, p.name),
        el(doc, 'span', 'vn-dim', p.ports.join('/')),
        track,
        el(
          doc,
          'span',
          'vn-num',
          tn(p.shooters, '{count} shooter', '{count} shooters', {
            count: num(p.shooters),
          }),
        ),
      );
      protos.append(row);
    }
    if (!o.protocols?.length)
      protos.append(
        el(
          doc,
          'div',
          'vn-empty',
          t('No industrial-protocol hits at the honeypots this week.'),
        ),
      );
    const sectors = el(doc, 'div', 'vn-protos');
    const smax = Math.max(1, ...(o.sectors90d || []).map(([, n]) => n));
    for (const [name, n] of o.sectors90d || []) {
      const row = el(doc, 'div', 'vn-proto');
      const bar = el(doc, 'i', 'vn-bar vn-bar-amber');
      bar.style.width = `${Math.max(3, (100 * n) / smax)}%`;
      const track = el(doc, 'span', 'vn-track');
      track.append(bar);
      row.append(
        el(doc, 'b', null, translateKnown(name)),
        el(doc, 'span'),
        track,
        el(doc, 'span', 'vn-num', num(n)),
      );
      sectors.append(row);
    }
    wrap.append(
      section(doc, t('INDUSTRIAL PROTOCOLS · HONEYPOT SHOOTERS'), protos),
      section(
        doc,
        t('CRITICAL-INFRASTRUCTURE SECTORS · CISA ADVISORIES, 90 DAYS'),
        sectors,
        el(
          doc,
          'div',
          'vn-note vn-dim',
          `${tn(o.advisories, '{count} advisory indexed', '{count} advisories indexed', { count: num(o.advisories) })}${o.pending ? ` · ${t('{n} still loading', { n: num(o.pending) })}` : ''} · ${tn(o.cvesInUse?.length || 0, '{count} ARSENAL CVE is in an ICS advisory', '{count} ARSENAL CVEs are in an ICS advisory', { count: num(o.cvesInUse?.length || 0) })}`,
        ),
      ),
    );
    return wrap;
  }

  function renderMatrix() {
    const m = state.body?.attackHeatMap;
    const wrap = el(doc, 'div', 'vn-matrix-wrap');
    if (!m) {
      wrap.append(
        el(
          doc,
          'div',
          'vn-empty',
          t('ATT&CK catalog not loaded yet (it refreshes weekly).'),
        ),
      );
    } else {
      const grid = el(doc, 'div', 'vn-matrix');
      for (const col of m.columns) {
        const c = el(doc, 'div', 'vn-mcol');
        c.append(el(doc, 'div', 'vn-mcol-h', translateKnown(col.name)));
        for (const tech of col.techniques) {
          const cellEl = link(
            doc,
            tech.url,
            `${tech.id} ${tech.name}`,
            'vn-mcell',
          );
          cellEl.style.setProperty('--heat', String(tech.heat));
          cellEl.title = tn(
            tech.shooters,
            '{count} shooter',
            '{count} shooters',
            { count: num(tech.shooters) },
          );
          c.append(cellEl);
        }
        grid.append(c);
      }
      wrap.append(
        grid,
        el(
          doc,
          'div',
          'vn-note vn-dim',
          `MITRE ATT&CK® ${m.attackVersion || ''} · ${tn(m.techniques, '{count} technique observed', '{count} techniques observed', { count: num(m.techniques) })}`,
        ),
      );
    }
    const pyr = el(doc, 'div', 'vn-pyramid');
    const levels = [...(state.body?.pyramidOfPain || [])].reverse();
    levels.forEach((lvl, i) => {
      const step = el(doc, 'div', 'vn-step');
      step.style.setProperty(
        '--w',
        `${40 + i * (60 / Math.max(1, levels.length - 1))}%`,
      );
      step.append(
        el(doc, 'b', null, translateKnown(lvl.type)),
        el(doc, 'span', null, translateKnown(lvl.pain)),
      );
      pyr.append(step);
    });
    wrap.append(
      section(doc, t('PYRAMID OF PAIN · WHAT IT COSTS THEM TO CHANGE'), pyr),
    );
    return wrap;
  }

  function renderFoot() {
    foot.replaceChildren();
    const h = healthLine(state.body?.health);
    const line = el(doc, 'div', 'vn-health');
    line.append(
      chip(
        doc,
        `${h.fresh}/${h.total} ${t('feeds fresh')}`,
        h.down.length ? 'warn' : 'acid',
      ),
    );
    for (const f of h.down)
      line.append(chip(doc, `✕ ${f.label}`, 'err', f.error || ''));
    for (const f of h.delayed) line.append(chip(doc, `◌ ${f.label}`, 'warn'));
    if (state.error)
      line.append(
        chip(doc, `${t('Last refresh failed')}: ${state.error}`, 'err'),
      );
    foot.append(line);
    if (state.body?.honesty) {
      const det = el(doc, 'details', 'vn-honesty');
      det.append(
        el(doc, 'summary', null, t('How to read this')),
        el(doc, 'p', null, state.body.honesty),
      );
      if (state.body.credits)
        det.append(
          el(
            doc,
            'p',
            'vn-dim',
            `${t('Sources')}: ${state.body.credits.join(' · ')}`,
          ),
        );
      foot.append(det);
    }
  }

  function render() {
    renderLive();
    renderKpis();
    for (const [id, b] of tabBtns) {
      b.classList.toggle('on', id === state.tab);
      b.setAttribute('aria-selected', String(id === state.tab));
    }
    body.replaceChildren();
    if (!state.body) {
      body.append(
        el(
          doc,
          'div',
          'vn-empty vn-boot',
          state.error
            ? t('No signal from V.E.N.O.M: {error}', { error: state.error })
            : t('Arming…'),
        ),
      );
    } else {
      const view =
        {
          targets: renderTargets,
          c2: renderC2,
          ot: renderOt,
          matrix: renderMatrix,
        }[state.tab] || renderTargets;
      body.append(view());
    }
    renderFoot();
  }

  // ── lifecycle ─────────────────────────────────────────────────────────────
  const onKey = (ev) => {
    if (ev.key !== 'Escape' || element.hidden) return;
    if (state.selected) {
      state.selected = null;
      render();
    } else api.close();
  };
  close.addEventListener('click', () => api.close());

  const api = {
    element,
    isOpen: () => !element.hidden,
    open() {
      element.hidden = false;
      doc.addEventListener('keydown', onKey);
      render();
      load();
      clearInterval(timer);
      timer = setInterval(load, REFRESH_MS);
      close.focus?.();
    },
    close() {
      element.hidden = true;
      doc.removeEventListener('keydown', onKey);
      clearInterval(timer);
      timer = null;
      onClose?.();
    },
    refresh: load,
    /** for tests */
    _state: state,
  };
  return api;
}
