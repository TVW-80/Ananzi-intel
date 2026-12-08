import test from 'node:test';
import assert from 'node:assert/strict';
import { ICON_KINDS, venomIcon } from './venomIcons.js';
import {
  SUBLAYERS,
  VENOM_LAYER,
  beaconPeriodMs,
  c2IconSize,
  c2Popup,
  c2Sublayer,
  dropPopup,
  hudKpis,
  strikeIntensity,
  strikePopup,
  topStrikeCve,
  unplacedNote,
} from './venomGlobeModel.js';
import { createVenomHud } from './venomHud.js';

const GLOBE = {
  c2Nodes: [
    {
      id: 'c2:cobalt',
      family: 'Cobalt Strike',
      kind: 'framework',
      lat: 52,
      lon: 4,
      place: 'Amsterdam, NL',
      country: 'NL',
      precision: 'city',
      servers: 12,
      ports: [443, 80],
      sources: ['C2IntelFeeds'],
      confidence: 'low',
      sensorOverlap: 0,
      lastSeen: '2026-12-07',
    },
    {
      id: 'c2:qak',
      family: 'QakBot',
      kind: 'malware',
      lat: 39,
      lon: -98,
      place: 'US',
      country: 'US',
      precision: 'country',
      servers: 3,
      ports: [443],
      sources: ['Feodo Tracker', 'ThreatFox'],
      confidence: 'moderate',
      sensorOverlap: 1,
      lastSeen: null,
    },
  ],
  strikes: [
    {
      id: 'strike:cn',
      country: 'CN',
      name: 'China',
      lat: 35,
      lon: 103,
      shooters: 9,
      hits: 40,
      cveCount: 2,
      armed: 3,
      kev: true,
      cves: [
        {
          cve: 'CVE-2024-3400',
          shooters: 7,
          armed: 3,
          kev: true,
          name: 'PAN-OS',
        },
        { cve: 'CVE-2023-1', shooters: 2, armed: 0, kev: false, name: '' },
      ],
    },
    {
      id: 'strike:ru',
      country: 'RU',
      name: 'Russia',
      lat: 60,
      lon: 90,
      shooters: 4,
      hits: 9,
      cveCount: 1,
      armed: 3,
      kev: true,
      cves: [
        {
          cve: 'CVE-2024-3400',
          shooters: 4,
          armed: 3,
          kev: true,
          name: 'PAN-OS',
        },
      ],
    },
  ],
  drops: [
    {
      id: 'drop:x',
      cve: 'CVE-2026-1',
      weapon: 'nuclei',
      label: 'Nuclei',
      date: '2026-12-05',
      vendor: 'Fortinet',
      product: 'FortiOS',
      country: 'US',
      lat: 39,
      lon: -98,
      precision: 'country',
      link: null,
    },
  ],
  counts: {
    c2Servers: 15,
    c2Nodes: 2,
    frameworks: 12,
    strikeOrigins: 2,
    drops: 1,
  },
  unplaced: { c2: 4, drops: 0 },
  basis: 'Placement is approximate.',
};

test('icons: every kind is an SVG data URI, memoized, unknown kind throws', () => {
  for (const k of ICON_KINDS) {
    const uri = venomIcon(k);
    assert.match(uri, /^data:image\/svg\+xml,/);
    assert.equal(venomIcon(k), uri);
  }
  assert.deepEqual(ICON_KINDS, ['reticle', 'framework', 'strike', 'drop']);
  assert.throws(() => venomIcon('skull'));
  assert.ok(
    !decodeURIComponent(venomIcon('reticle', 'red"><script>')).includes(
      '<script>',
    ),
  );
});

test('layer def is a peer of FANGS with its own id; four sub-layers', () => {
  assert.equal(VENOM_LAYER.id, 'venom-arsenal');
  assert.equal(VENOM_LAYER.intrusionAnalysis, false); // FANGS worksheet would mislabel C2 and drops
  assert.deepEqual(
    SUBLAYERS.map((s) => s.id),
    ['c2', 'frameworks', 'strikes', 'drops'],
  );
});

test('tempo and size helpers are bounded', () => {
  assert.ok(
    beaconPeriodMs({ kind: 'framework', servers: 1 }) <
      beaconPeriodMs({ kind: 'malware', servers: 1 }),
  );
  assert.ok(beaconPeriodMs({ kind: 'framework', servers: 1e9 }) >= 700);
  assert.equal(strikeIntensity({ shooters: 9 }, 9), 1);
  assert.equal(strikeIntensity({ shooters: 0 }, 9), 0);
  assert.ok(c2IconSize({ servers: 1e6 }) <= 40);
  assert.equal(c2Sublayer(GLOBE.c2Nodes[0]), 'frameworks');
  assert.equal(c2Sublayer(GLOBE.c2Nodes[1]), 'c2');
});

test('popups say how precise the position is and never attribute', () => {
  const fw = c2Popup(GLOBE.c2Nodes[0]);
  assert.equal(fw.approximate, false);
  assert.match(JSON.stringify(fw), /Pentesters use it too/);
  assert.match(JSON.stringify(fw), /not attribution/);
  const mal = c2Popup(GLOBE.c2Nodes[1]);
  assert.equal(mal.approximate, true);
  assert.match(JSON.stringify(mal), /also hit our sensors/);
  const st = strikePopup(GLOBE.strikes[0]);
  assert.match(st.title, /China/);
  assert.match(JSON.stringify(st), /no arc to a victim/);
  assert.match(st.items[0].link, /nvd\.nist\.gov/);
  const dr = dropPopup(GLOBE.drops[0]);
  assert.match(JSON.stringify(dr), /vendor’s home country/);
});

test('HUD numbers, ticker CVE and the unplaced note', () => {
  assert.deepEqual(
    hudKpis(GLOBE).map((k) => k.value),
    ['15', '12', '2', '1'],
  );
  const top = topStrikeCve(GLOBE);
  assert.equal(top.cve, 'CVE-2024-3400');
  assert.equal(top.shooters, 11);
  assert.equal(top.origins, 2);
  assert.match(unplacedNote(GLOBE), /4 C2 servers not placed/);
  assert.equal(topStrikeCve({}), null);
});

// tiny DOM, as in arsenalConsole.test.mjs
class N {
  constructor(tag) {
    Object.assign(this, {
      tagName: tag,
      children: [],
      attrs: {},
      listeners: {},
      className: '',
      _t: '',
    });
    const self = this;
    this.classList = {
      toggle(c, on) {
        const s = new Set(self.className.split(/\s+/).filter(Boolean));
        if (on ?? !s.has(c)) s.add(c);
        else s.delete(c);
        self.className = [...s].join(' ');
      },
      contains: (c) => self.className.split(/\s+/).includes(c),
    };
  }
  set textContent(v) {
    this.children = [];
    this._t = String(v);
  }
  get textContent() {
    return this._t + this.children.map((c) => c.textContent).join('');
  }
  append(...n) {
    this.children.push(...n);
  }
  replaceChildren(...n) {
    this.children = [];
    this._t = '';
    this.append(...n);
  }
  remove() {
    this.removed = true;
  }
  setAttribute(k, v) {
    this.attrs[k] = String(v);
  }
  addEventListener(t, f) {
    (this.listeners[t] ||= []).push(f);
  }
  fire(t) {
    for (const f of this.listeners[t] || []) f({ stopPropagation() {} });
  }
  find(c, out = []) {
    for (const x of this.children) {
      if (x.classList?.contains(c)) out.push(x);
      x.find?.(c, out);
    }
    return out;
  }
}
const fakeDoc = () =>
  Object.assign(new N('#doc'), {
    body: new N('body'),
    createElement: (t) => new N(t),
  });

test('HUD: KPIs, sub-layer switches, OPEN ARSENAL, fold, status', () => {
  const doc = fakeDoc();
  const toggled = [];
  let opened = 0;
  const hud = createVenomHud(doc, {
    onToggle: (id, on) => toggled.push([id, on]),
    onOpenArsenal: () => opened++,
  });
  hud.mount();
  assert.equal(doc.body.children[0], hud.element);
  hud.update(GLOBE);
  const text = hud.element.textContent;
  assert.match(text, /V\.E\.N\.O\.M/);
  assert.match(text, /CVE-2024-3400 · KEV · Armed 3\/4/);
  assert.match(text, /4 C2 servers not placed/);
  assert.match(text, /● LIVE/);
  const switches = hud.element.find('vn-hud-switch');
  assert.equal(switches.length, 4);
  assert.match(switches[1].textContent, /Red-team frameworks12/);
  switches[2].fire('click');
  assert.deepEqual(toggled, [['strikes', false]]);
  assert.equal(switches[2].attrs['aria-pressed'], 'false');
  assert.equal(hud.toggles().strikes, false);
  hud.element.find('vn-hud-open')[0].fire('click');
  assert.equal(opened, 1);
  hud.element.find('vn-hud-fold')[0].fire('click');
  assert.ok(hud.element.classList.contains('folded'));
  hud.update(null, { error: 'down' });
  assert.match(hud.element.textContent, /FEED DOWN/);
  assert.match(hud.element.textContent, /No CVE strikes/);
  hud.unmount();
  assert.ok(hud.element.removed);
});
