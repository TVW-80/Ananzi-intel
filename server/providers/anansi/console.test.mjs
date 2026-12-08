import test from 'node:test';
import assert from 'node:assert/strict';
import { consoleProxy } from './console.js';

// Grab the single middleware consoleProxy mounts at /api/console (it owns both
// the one-shot route and /stream, since connect matches by prefix).
function mountedHandler() {
  let handler = null;
  const server = { middlewares: { use: (p, fn) => { if (p === '/api/console') handler = fn; } } };
  consoleProxy().configureServer(server);
  assert.ok(handler, 'consoleProxy should mount /api/console');
  return handler;
}

function mockRes() {
  return {
    statusCode: 200, headers: null, chunks: [], ended: false, _h: {},
    writeHead(code, h) { this.statusCode = code; this.headers = h; return this; },
    setHeader(k, v) { (this.headers = this.headers || {})[k] = v; },
    write(s) { this.chunks.push(s); return true; },
    end(s) { if (s != null) this.chunks.push(s); this.ended = true; },
    on(ev, cb) { this._h[ev] = cb; },
    fire(ev) { if (this._h[ev]) this._h[ev](); },
    body() { return this.chunks.join(''); },
  };
}
function mockReq(url) {
  return { url, headers: {}, _h: {}, on(ev, cb) { this._h[ev] = cb; }, fire(ev) { if (this._h[ev]) this._h[ev](); } };
}

test('one-shot GET /api/console returns the compact summary as JSON', () => {
  const res = mockRes();
  mountedHandler()(mockReq('/'), res);
  assert.ok(res.ended);
  const json = JSON.parse(res.body());
  assert.equal(json.v, 1);
  assert.ok(json.threat && json.threat.level);
  assert.ok(json.coverage && typeof json.coverage.pct === 'number');
  assert.ok(json.sensor && json.sensor.name === 'Spider Sense');
});

test('GET /api/console/stream opens an SSE stream and pushes an initial summary', () => {
  const req = mockReq('/stream');
  const res = mockRes();
  mountedHandler()(req, res);

  assert.equal(res.statusCode, 200);
  assert.match(res.headers['Content-Type'], /text\/event-stream/);
  assert.equal(res.headers['Cache-Control'], 'no-store');
  assert.ok(!res.ended, 'the stream must stay open');

  const body = res.body();
  assert.match(body, /event: summary/);
  const m = body.match(/data: (\{.*\})\n\n/);
  assert.ok(m, 'an SSE data frame with JSON should have been written');
  const summary = JSON.parse(m[1]);
  assert.ok(summary.threat.level);

  // client disconnects → cleanup runs without throwing (clears timers + unsubscribes)
  assert.doesNotThrow(() => req.fire('close'));
});
