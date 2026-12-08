/**
 * @module consoleProxy
 *
 * Serves `GET /api/console` — the compact summary the CYD (Cheap Yellow Display)
 * desk console polls. Mirrors the other providers' shape (a vite plugin whose
 * `configureServer` mounts the route).
 *
 * Cheap by design: it reads the generated COVERAGE_DATA snapshot and the Spider
 * Sense in-memory feed only — it never triggers an upstream fetch — so it is
 * safe to hit at the CYD's ~15s poll cadence. The heavy, keyed attack-map
 * aggregate (/api/attackmap) is deliberately left out of this hot path.
 *
 * Optional auth: set CONSOLE_TOKEN to require `Authorization: Bearer <token>`.
 * Left unset (dev / trusted LAN), the endpoint is open.
 */
import { COVERAGE_DATA } from '../../../src/anansi/coverageData.generated.js';
import { buildConsoleSummary } from '../../../src/data/consoleSummary.js';
import { flipperFeedState } from './flipper-serial.js';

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

export function consoleProxy() {
  return {
    name: 'console-proxy',
    configureServer(server) { install(server.middlewares); },
    configurePreviewServer(server) { install(server.middlewares); },
  };

  function install(middlewares) {
    middlewares.use('/api/console', (req, res) => {
      try {
        if (!authorized(req)) {
          res.statusCode = 401;
          res.setHeader('Content-Type', 'application/json; charset=utf-8');
          res.end(JSON.stringify({ error: 'unauthorized' }));
          return;
        }
        const summary = buildConsoleSummary({ coverage: COVERAGE_DATA, flipper: safeFlipper() });
        res.setHeader('Content-Type', 'application/json; charset=utf-8');
        res.setHeader('Cache-Control', 'no-store');
        res.setHeader('Access-Control-Allow-Origin', '*'); // read-only summary for a LAN device
        res.end(JSON.stringify(summary));
      } catch (err) {
        res.statusCode = 500;
        res.setHeader('Content-Type', 'application/json; charset=utf-8');
        res.end(JSON.stringify({ error: (err && err.message) || 'console proxy error' }));
      }
    });
  }
}
