/**
 * V.E.N.O.M HUD: the layer's own on-globe panel. Separate from FANGS.
 *
 *   header      brand, live status, minimize
 *   KPI strip   C2 servers · framework C2 · strike origins · drops (14 days)
 *   ticker      the CVE most fired at the honeypots right now
 *   arsenal     sub-layer switches, each with its own globe icon
 *   OPEN ARSENAL  the full operator console (targets, C2 dossiers, OT, matrix)
 *   footer      what couldn't be placed, and the placement honesty note
 *
 * Plain DOM, no Cesium, so it runs under node --test with a tiny fake document.
 */
import { t, translateKnown } from '../i18n/index.js';
import { venomIcon } from './venomIcons.js';
import {
  DEFAULT_TOGGLES,
  SUBLAYERS,
  armedText,
  hudKpis,
  topStrikeCve,
  unplacedNote,
} from './venomGlobeModel.js';

function el(doc, tag, cls, text) {
  const n = doc.createElement(tag);
  if (cls) n.className = cls;
  if (text != null) n.textContent = text;
  return n;
}

/**
 * @param {Document} doc
 * @param {{onToggle?: (id: string, on: boolean) => void, onOpenArsenal?: () => void}} [hooks]
 */
export function createVenomHud(doc, { onToggle, onOpenArsenal } = {}) {
  const toggles = { ...DEFAULT_TOGGLES };
  const root = el(doc, 'section', 'vn-hud');
  root.setAttribute('aria-label', t('V.E.N.O.M offensive layer'));

  // header
  const head = el(doc, 'div', 'vn-hud-head');
  const brand = el(doc, 'span', 'vn-hud-brand', 'V.E.N.O.M');
  const sub = el(doc, 'span', 'vn-hud-sub', t('Offensive surface'));
  const status = el(doc, 'span', 'vn-hud-status', t('ARMING…'));
  const fold = el(doc, 'button', 'vn-hud-fold', '–');
  fold.type = 'button';
  fold.setAttribute('aria-label', t('Minimize'));
  fold.setAttribute('aria-expanded', 'true');
  head.append(brand, sub, status, fold);

  const body = el(doc, 'div', 'vn-hud-body');
  const kpis = el(doc, 'div', 'vn-hud-kpis');
  const ticker = el(doc, 'div', 'vn-hud-ticker', '');

  // sub-layer switches
  const arsenal = el(doc, 'div', 'vn-hud-arsenal');
  const switches = new Map();
  for (const s of SUBLAYERS) {
    const b = el(doc, 'button', 'vn-hud-switch on');
    b.type = 'button';
    b.title = t(s.hint);
    b.setAttribute('aria-pressed', 'true');
    const img = el(doc, 'img', 'vn-hud-icon');
    img.src = venomIcon(s.icon);
    img.alt = '';
    const count = el(doc, 'span', 'vn-hud-switch-n', '—');
    b.append(img, el(doc, 'span', 'vn-hud-switch-l', t(s.label)), count);
    b.addEventListener('click', (ev) => {
      ev?.stopPropagation?.();
      toggles[s.id] = !toggles[s.id];
      b.classList.toggle('on', toggles[s.id]);
      b.setAttribute('aria-pressed', String(toggles[s.id]));
      onToggle?.(s.id, toggles[s.id]);
    });
    switches.set(s.id, { button: b, count });
    arsenal.append(b);
  }

  const open = el(doc, 'button', 'vn-hud-open', `▶ ${t('OPEN ARSENAL')}`);
  open.type = 'button';
  open.title = t('Targets, C2 dossiers, OT/ICS and the ATT&CK matrix');
  open.addEventListener('click', (ev) => {
    ev?.stopPropagation?.();
    onOpenArsenal?.();
  });

  const foot = el(
    doc,
    'div',
    'vn-hud-foot',
    t('Passive intel only. Nothing here touches a target.'),
  );
  body.append(kpis, ticker, arsenal, open, foot);
  root.append(head, body);

  fold.addEventListener('click', (ev) => {
    ev?.stopPropagation?.();
    const folded = !root.classList.contains('folded');
    root.classList.toggle('folded', folded);
    fold.textContent = folded ? '+' : '–';
    fold.setAttribute('aria-expanded', String(!folded));
  });
  // keep clicks and drags on the HUD from reaching the globe
  for (const type of ['pointerdown', 'dblclick', 'wheel'])
    root.addEventListener(type, (ev) => ev?.stopPropagation?.());

  const api = {
    element: root,
    toggles: () => ({ ...toggles }),
    mount(parent = doc.body) {
      parent?.append?.(root);
    },
    unmount() {
      root.remove?.();
    },
    setStatus(text, tone = 'live') {
      status.textContent = text;
      status.className = `vn-hud-status ${tone}`;
    },
    /** @param {object} globe  body.globe from /api/venom/arsenal */
    update(globe, { stale = false, error = null } = {}) {
      kpis.replaceChildren(
        ...hudKpis(globe).map((k) => {
          const cell = el(doc, 'div', `vn-hud-kpi ${k.tone}`);
          cell.append(
            el(doc, 'b', null, k.value),
            el(doc, 'span', null, t(k.label)),
          );
          return cell;
        }),
      );
      const top = topStrikeCve(globe);
      ticker.textContent = top
        ? `⌖ ${t('Most fired')}: ${top.cve}${top.kev ? ' · KEV' : ''} · ${armedText(top)}`
        : t('No CVE strikes in the honeypot window');
      const c = globe?.counts || {};
      const n = {
        c2: (globe?.c2Nodes || [])
          .filter((x) => x.kind !== 'framework')
          .reduce((a, x) => a + x.servers, 0),
        frameworks: c.frameworks || 0,
        strikes: c.strikeOrigins || 0,
        drops: c.drops || 0,
      };
      for (const [id, s] of switches) s.count.textContent = String(n[id] ?? 0);
      const note = unplacedNote(globe);
      foot.textContent = [
        note,
        globe?.basis
          ? translateKnown(globe.basis)
          : t('Passive intel only. Nothing here touches a target.'),
      ]
        .filter(Boolean)
        .join(' · ');
      if (error) api.setStatus(t('FEED DOWN'), 'err');
      else if (stale) api.setStatus(t('STALE'), 'warn');
      else api.setStatus(`● ${t('LIVE')}`, 'live');
    },
  };
  return api;
}
