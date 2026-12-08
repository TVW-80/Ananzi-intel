/**
 * @module sse
 *
 * Tiny, pure Server-Sent Events framing — no I/O, unit-tested in sse.test.mjs.
 * The console stream (/api/console/stream) uses it to format the frames it
 * writes to a held-open response, so the CYD desk console hears about a new
 * Spider Sense hit the instant it lands instead of on the next poll.
 */

/** Response headers for an SSE stream. `X-Accel-Buffering` stops proxies buffering an alert into uselessness. */
export const SSE_HEADERS = Object.freeze({
  'Content-Type': 'text/event-stream; charset=utf-8',
  'Cache-Control': 'no-store',
  Connection: 'keep-alive',
  'X-Accel-Buffering': 'no',
});

/** Heartbeat cadence (ms): a comment line that proves liveness and keeps idle proxies open. */
export const SSE_HEARTBEAT_MS = 20000;

/**
 * Format one SSE event frame. `data` is JSON-encoded unless it is already a
 * string. Multi-line payloads are split into one `data:` line each, per spec.
 */
export function formatSse(event, data) {
  const payload = typeof data === 'string' ? data : JSON.stringify(data);
  const lines = [];
  if (event) lines.push(`event: ${event}`);
  for (const line of String(payload).split('\n')) lines.push(`data: ${line}`);
  return lines.join('\n') + '\n\n';
}

/** A heartbeat comment frame — clients ignore it, but bytes on the wire mean "still alive". */
export function sseHeartbeat(note = 'hb') {
  return `: ${note}\n\n`;
}
