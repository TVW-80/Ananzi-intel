/**
 * @module consoleProxy
 *
 * Serves the CYD (Cheap Yellow Display) desk console:
 *   GET /api/console         → one-shot compact summary (poll fallback)
 *   GET /api/console/stream  → Server-Sent Events: the same summary pushed the
 *                              instant a Spider Sense detection or status lands,
 *                              plus a heartbeat so the device can tell a live
 *                              stream from a dead one.
 *
 * Cheap by design: both read the generated COVERAGE_DATA snapshot and the Spider
 * Sense in-memory feed only — never an upstream fetch — so the push path is as
 * safe as the poll path. The heavy, keyed attack-map aggregate (/api/attackmap)
 * is deliberately left out of this hot path.
 *
 * Optional auth: set CONSOLE_TOKEN to require `Authorization: Bearer <token>` on
 * both routes. Left unset (dev / trusted LAN), they are open.
 */
import { COVERAGE_DATA } from '../../../src/anansi/coverageData.generated.js';
import { buildConsoleSummary } from '../../../src/data/consoleSummary.js';
import { flipperFeedState, subscribeFlipper } from './flipper-serial.js';
import { SSE_HEADERS, SSE_HEARTBEAT_MS, formatSse, sseHeartbeat } from './sse.js';

const TOKEN = process.env.CONSOLE_TOKEN || '';

function authorized(req) {
  if (!TOKEN) return true;
  return (req.headers.authorization || '') === `Bearer ${TOKEN}`;
}

// The Spider Sense feed is optional (no board, serialport not installed): fall
// back to an empty feed so the console still serves coverage + threat.
function safeFlipper() {
  try { return flipperFeedState({ limit: 50 }); } catch { return {}; }
}

function currentSummary() {
  return buildConsoleSummary({ coverage: COVERAGE_DATA, flipper: safeFlipper() });
}

export function consoleProxy() {
  return {
    name: 'console-proxy',
    configureServer(server) { install(server.middlewares); },
    configurePreviewServer(server) { install(server.middlewares); },
  };

  function install(middlewares) {
    // connect matches by prefix, so this one handler owns /api/console AND
    // /api/console/stream (seen here as req.url === '/stream').
    middlewares.use('/api/console', (req, res) => {
      try {
        if (!authorized(req)) {
          res.statusCode = 401;
          res.setHeader('Content-Type', 'application/json; charset=utf-8');
          res.end(JSON.stringify({ error: 'unauthorized' }));
          return;
        }
        const sub = String(req.url || '/').split('?')[0];
        if (sub === '/stream' || sub === '/stream/') { serveStream(req, res); return; }

        res.setHeader('Content-Type', 'application/json; charset=utf-8');
        res.setHeader('Cache-Control', 'no-store');
        res.setHeader('Access-Control-Allow-Origin', '*'); // read-only summary for a LAN device
        res.end(JSON.stringify(currentSummary()));
      } catch (err) {
        res.statusCode = 500;
        res.setHeader('Content-Type', 'application/json; charset=utf-8');
        res.end(JSON.stringify({ error: (err && err.message) || 'console proxy error' }));
      }
    });
  }
}

/**
 * Hold the response open as an SSE stream: push a `summary` frame now, again on
 * every Spider Sense change (instant), on a periodic snapshot (belt and
 * braces), and a heartbeat comment in between. Everything is torn down when the
 * device disconnects.
 */
function serveStream(req, res) {
  res.writeHead(200, { ...SSE_HEADERS, 'Access-Control-Allow-Origin': '*' });

  let open = true;
  const push = () => {
    if (!open) return;
    try { res.write(formatSse('summary', currentSummary())); } catch { /* client gone */ }
  };

  push(); // initial snapshot so the device paints immediately
  const unsub = subscribeFlipper(push); // the point of the stream: push on each hit
  const snap = setInterval(push, 30000); // resync even if nothing changed
  const beat = setInterval(() => {
    if (!open) return;
    try { res.write(sseHeartbeat()); } catch { /* client gone */ }
  }, SSE_HEARTBEAT_MS);

  const done = () => {
    if (!open) return;
    open = false;
    clearInterval(snap);
    clearInterval(beat);
    unsub();
  };
  req.on('close', done);
  res.on('close', done);
  res.on('error', done);
}
