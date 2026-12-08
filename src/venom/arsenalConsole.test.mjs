import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createArsenalConsole, day } from './arsenalConsole.js';

const BODY = JSON.parse(
  readFileSync(
    new URL('./fixtures/arsenal-body.json', import.meta.url),
    'utf8',
  ),
);

// A tiny DOM, just enough for the console: elements, text, classes, events.
class Node_ {
  constructor(tag) {
    this.tagName = tag;
    this.children = [];
    this.attrs = {};
    this.listeners = {};
    this.className = '';
    this._text = '';
    this.style = { setProperty: (k, v) => (this.style[k] = v) };
    this.hidden = false;
    const self = this;
    this.classList = {
      toggle(c, on) {
        const set = new Set(self.className.split(/\s+/).filter(Boolean));
        if (on ?? !set.has(c)) set.add(c);
        else set.delete(c);
        self.className = [...set].join(' ');
      },
      add: (c) => self.classList.toggle(c, true),
      remove: (c) => self.classList.toggle(c, false),
      contains: (c) => self.className.split(/\s+/).includes(c),
    };
  }
  set textContent(v) {
    this.children = [];
    this._text = String(v);
  }
  get textContent() {
    return this._text + this.children.map((c) => c.textContent).join('');
  }
  append(...n) {
    for (const c of n) this.children.push(typeof c === 'string' ? text(c) : c);
  }
  replaceChildren(...n) {
    this.children = [];
    this._text = '';
    this.append(...n);
  }
  setAttribute(k, v) {
    this.attrs[k] = String(v);
  }
  getAttribute(k) {
    return this.attrs[k];
  }
  addEventListener(type, fn) {
    (this.listeners[type] ||= []).push(fn);
  }
  removeEventListener(type, fn) {
    this.listeners[type] = (this.listeners[type] || []).filter((f) => f !== fn);
  }
  fire(type, ev = {}) {
    for (const fn of this.listeners[type] || [])
      fn({ ...ev, type, stopPropagation() {} });
  }
  focus() {}
  all(pred, out = []) {
    for (const c of this.children) {
      if (pred(c)) out.push(c);
      if (c.all) c.all(pred, out);
    }
    return out;
  }
  byClass(c) {
    return this.all((n) => n.classList?.contains(c));
  }
}
const text = (s) => ({ textContent: s });
function fakeDoc() {
  const d = new Node_('#document');
  d.createElement = (tag) => new Node_(tag);
  d.createTextNode = text;
  return d;
}
const flush = () => new Promise((r) => setTimeout(r, 0));

test('console: loads, lists targets, opens a target lock, switches tabs, closes on Escape', async () => {
  const doc = fakeDoc();
  const calls = [];
  const fetchImpl = async (url) => {
    calls.push(url);
    return { ok: true, status: 200, json: async () => structuredClone(BODY) };
  };
  let closed = 0;
  const c = createArsenalConsole(doc, { fetchImpl, onClose: () => closed++ });
  c.open();
  await flush();
  assert.deepEqual(calls, ['/api/venom/arsenal']);
  assert.equal(c.isOpen(), true);
  const rows = c.element
    .byClass('vn-row')
    .filter((r) => !r.classList.contains('vn-row-h'));
  assert.equal(rows.length, 2);
  assert.match(rows[0].textContent, /CVE-2024-3400/);
  assert.match(c.element.textContent, /CVEs in play/);

  rows[0].fire('click');
  const drawer = c.element.byClass('vn-drawer')[0];
  assert.match(drawer.textContent, /TARGET LOCK/);
  assert.match(drawer.textContent, /WHY IT’S HOT/);
  assert.match(drawer.textContent, /Disclosure/);
  // every link is http(s) and opens safely
  for (const a of c.element.all((n) => n.tagName === 'a')) {
    assert.match(a.href, /^https?:\/\//);
    assert.equal(a.rel, 'noopener noreferrer');
  }

  for (const [label, expect] of [
    ['C2 DOSSIERS', /QakBot/],
    ['OT/ICS', /Modbus/],
    ['ATT&CK MATRIX', /PYRAMID OF PAIN/],
  ]) {
    const tab = c.element
      .byClass('vn-tab')
      .find((b) => b.textContent === label);
    tab.fire('click');
    assert.match(c.element.byClass('vn-body')[0].textContent, expect, label);
  }
  // C2 dossier: adversary is never named
  c.element
    .byClass('vn-tab')
    .find((b) => b.textContent === 'C2 DOSSIERS')
    .fire('click');
  assert.match(c.element.textContent, /Unattributed/);

  doc.fire('keydown', { key: 'Escape' });
  assert.equal(c.isOpen(), true, 'first Escape releases the target lock');
  assert.equal(c._state.selected, null);
  doc.fire('keydown', { key: 'Escape' });
  assert.equal(c.isOpen(), false);
  assert.equal(closed, 1);
});

test('console: a failed load says so instead of showing an empty board', async () => {
  const doc = fakeDoc();
  const c = createArsenalConsole(doc, {
    fetchImpl: async () => ({ ok: false, status: 503, json: async () => ({}) }),
  });
  c.open();
  await flush();
  assert.match(c.element.textContent, /No signal from V\.E\.N\.O\.M: HTTP 503/);
  assert.match(c.element.textContent, /NO SIGNAL/);
  c.close();
});

test('day(): ISO dates format, junk is a dash', () => {
  assert.equal(day('2024-04-12'), 'Apr 12, 2024');
  assert.equal(day('2026-12-01T04:00:00Z'), 'Dec 1, 2026');
  assert.equal(day(''), '—');
  assert.equal(day('soon'), '—');
});
