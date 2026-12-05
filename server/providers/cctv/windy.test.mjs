import test from 'node:test';
import assert from 'node:assert/strict';
import { windyWebcamToSource, loadWindyWebcams } from './windy.js';

const cam = (over = {}) => ({
  webcamId: 12345, status: 'active', title: 'Frankfurt Skyline',
  categories: [{ id: 'city', name: 'City' }],
  images: { current: { icon: 'i.jpg', thumbnail: 't.jpg', preview: 'p.jpg' } },
  location: { city: 'Frankfurt', region: 'Hesse', country: 'Germany', country_code: 'de', latitude: 50.11, longitude: 8.68 },
  urls: { detail: 'https://windy.com/webcams/12345' },
  ...over,
});

test('windyWebcamToSource maps a webcam to a camera source and prefers the largest image', () => {
  const s = windyWebcamToSource(cam());
  assert.equal(s.id, 'windy-12345');
  assert.equal(s.name, 'Frankfurt Skyline');
  assert.equal(s.provider, 'Windy Webcams');
  assert.equal(s.lat, 50.11);
  assert.equal(s.lon, 8.68);
  assert.equal(s.feedType, 'image');
  assert.equal(s.url, 'p.jpg'); // preview preferred over thumbnail/icon
  assert.equal(s.sourceKind, 'windy-webcams');
  assert.equal(s.credit, 'Powered by Windy.com');
  assert.equal(s.category, 'City');
  assert.equal(s.country, 'DE');
  assert.equal(s.city, 'Frankfurt');
});

test('windyWebcamToSource falls back through image sizes and skips unusable records', () => {
  assert.equal(windyWebcamToSource(cam({ images: { current: { icon: 'only-icon.jpg' } } })).url, 'only-icon.jpg');
  assert.equal(windyWebcamToSource(cam({ status: 'inactive' })), null); // inactive
  assert.equal(windyWebcamToSource(cam({ location: { latitude: null, longitude: 8 } })), null); // no coords
  assert.equal(windyWebcamToSource(cam({ location: { latitude: 500, longitude: 8 } })), null); // out of range
  assert.equal(windyWebcamToSource(cam({ images: { current: {} } })), null); // no image
  assert.equal(windyWebcamToSource(null), null);
});

test('loadWindyWebcams returns nothing without an API key (keyless-first)', async () => {
  const calls = [];
  const impl = async (u) => { calls.push(u); return { ok: true, json: async () => ({ webcams: [cam()] }) }; };
  assert.deepEqual(await loadWindyWebcams({ fetchImpl: impl, apiKey: '' }), []);
  assert.deepEqual(await loadWindyWebcams({ fetchImpl: impl, apiKey: undefined }), []);
  assert.equal(calls.length, 0); // never calls out without a key
});

test('loadWindyWebcams sends the key header, paginates, and caps at max', async () => {
  const seen = [];
  const impl = async (url, opts) => {
    seen.push({ url, key: opts.headers['X-WINDY-API-KEY'] });
    const u = new URL(url);
    const off = Number(u.searchParams.get('offset'));
    const limit = Number(u.searchParams.get('limit'));
    // Realistic API: return exactly `limit` items.
    const page = Array.from({ length: limit }, (_, i) => cam({ webcamId: off + i }));
    return { ok: true, json: async () => ({ total: 999, webcams: page }) };
  };
  const out = await loadWindyWebcams({ fetchImpl: impl, apiKey: 'K', max: 75 });
  assert.equal(out.length, 75); // capped
  assert.equal(seen[0].key, 'K');
  assert.ok(seen[0].url.includes('limit=50') && seen[0].url.includes('offset=0'));
  assert.ok(seen[1].url.includes('limit=25') && seen[1].url.includes('offset=50')); // remainder
  assert.ok(out.every((s) => s.id.startsWith('windy-')));
});

test('loadWindyWebcams stops at the end of the result set and degrades on errors', async () => {
  // short final page → stop
  const shortImpl = async () => ({ ok: true, json: async () => ({ webcams: [cam(), cam({ webcamId: 2 })] }) });
  assert.equal((await loadWindyWebcams({ fetchImpl: shortImpl, apiKey: 'K', max: 500 })).length, 2);
  // HTTP error → best-effort empty
  const badImpl = async () => ({ ok: false, status: 429, json: async () => ({}) });
  assert.deepEqual(await loadWindyWebcams({ fetchImpl: badImpl, apiKey: 'K' }), []);
  // thrown error → best-effort empty
  const throwImpl = async () => { throw new Error('ENOTFOUND api.windy.com'); };
  assert.deepEqual(await loadWindyWebcams({ fetchImpl: throwImpl, apiKey: 'K' }), []);
});
