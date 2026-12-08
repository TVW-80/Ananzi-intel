import test from 'node:test';
import assert from 'node:assert/strict';
import { SSE_HEADERS, SSE_HEARTBEAT_MS, formatSse, sseHeartbeat } from './sse.js';

test('SSE headers mark an event stream and defeat proxy buffering', () => {
  assert.match(SSE_HEADERS['Content-Type'], /text\/event-stream/);
  assert.equal(SSE_HEADERS['Cache-Control'], 'no-store');
  assert.equal(SSE_HEADERS['X-Accel-Buffering'], 'no');
  assert.ok(SSE_HEARTBEAT_MS > 0);
});

test('formatSse frames a named event with JSON data and a blank-line terminator', () => {
  const frame = formatSse('summary', { threat: 'NOMINAL', n: 1 });
  assert.equal(frame, 'event: summary\ndata: {"threat":"NOMINAL","n":1}\n\n');
});

test('formatSse without an event name emits only data', () => {
  assert.equal(formatSse(null, { a: 1 }), 'data: {"a":1}\n\n');
});

test('formatSse passes a string payload through unencoded', () => {
  assert.equal(formatSse('ping', 'hello'), 'event: ping\ndata: hello\n\n');
});

test('formatSse splits a multi-line payload into one data line each (spec-safe)', () => {
  assert.equal(formatSse('x', 'a\nb'), 'event: x\ndata: a\ndata: b\n\n');
});

test('sseHeartbeat is a comment frame that carries no event', () => {
  assert.equal(sseHeartbeat(), ': hb\n\n');
  assert.equal(sseHeartbeat('alive'), ': alive\n\n');
});
