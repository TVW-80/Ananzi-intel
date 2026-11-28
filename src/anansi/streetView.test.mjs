import test from 'node:test';
import assert from 'node:assert/strict';
import {
  googlePanoUrl, googleMetaUrl, googleStaticUrl,
  registerStreetViewOpener, clearStreetViewOpener, openStreetView,
} from './streetView.js';

test('URL builders target the right endpoints', () => {
  assert.match(googlePanoUrl(50.1, 8.68), /google\.com\/maps\/@\?api=1&map_action=pano&viewpoint=50\.100000,8\.680000/);
  assert.match(googleMetaUrl(50.1, 8.68, 'k e+y'), /streetview\/metadata\?location=50\.100000,8\.680000&key=k%20e%2By/);
  assert.match(googleStaticUrl(50.1, 8.68, 'KEY'), /\/streetview\?size=640x400&location=50\.100000,8\.680000&fov=90&key=KEY/);
});

// Minimal DOM stub for the Google panel path.
function stubDoc() {
  const make = () => ({
    children: [], style: {}, _attrs: {},
    set className(v) { this._cls = v; }, get className() { return this._cls; },
    setAttribute(k, v) { this._attrs[k] = v; },
    set textContent(v) { this._text = v; }, get textContent() { return this._text; },
    addEventListener() {}, append(...n) { this.children.push(...n); },
    remove() {},
  });
  const byId = {};
  return {
    created: 0,
    getElementById: (id) => byId[id] || null,
    createElement() { this.created += 1; return make(); },
    body: { append(n) { byId['anansi-streetview'] = n; } },
  };
}

test('openStreetView: a lit free provider with coverage wins first', async () => {
  registerStreetViewOpener(async () => true);
  let aerial = 0;
  const r = await openStreetView({ lat: 1, lon: 2 }, { flyToArea: () => { aerial += 1; }, doc: stubDoc(), key: 'KEY', fetchImpl: () => { throw new Error('should not fetch'); } });
  assert.equal(r, 'free');
  assert.equal(aerial, 0);
  clearStreetViewOpener();
});

test('openStreetView: no free image → Google when a pano exists', async () => {
  clearStreetViewOpener();
  const doc = stubDoc();
  let aerial = 0;
  const r = await openStreetView({ lat: 1, lon: 2, place: 'Testville' },
    { flyToArea: () => { aerial += 1; }, doc, key: 'KEY', fetchImpl: async () => ({ json: async () => ({ status: 'OK' }) }) });
  assert.equal(r, 'google');
  assert.equal(aerial, 0);
  assert.ok(doc.created > 0); // the panel was built
});

test('openStreetView: Google ZERO_RESULTS or no key → aerial fallback', async () => {
  clearStreetViewOpener();
  let aerial = 0;
  const zero = await openStreetView({ lat: 1, lon: 2 },
    { flyToArea: () => { aerial += 1; }, doc: stubDoc(), key: 'KEY', fetchImpl: async () => ({ json: async () => ({ status: 'ZERO_RESULTS' }) }) });
  assert.equal(zero, 'aerial');
  assert.equal(aerial, 1);
  // no key at all → straight to aerial, no fetch
  const noKey = await openStreetView({ lat: 1, lon: 2 }, { flyToArea: () => { aerial += 1; }, doc: stubDoc(), key: null });
  assert.equal(noKey, 'aerial');
  assert.equal(aerial, 2);
});

test('openStreetView: bad coordinates do nothing', async () => {
  clearStreetViewOpener();
  assert.equal(await openStreetView({ lat: NaN, lon: 2 }, {}), 'none');
});
