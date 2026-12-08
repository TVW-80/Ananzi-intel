import test from 'node:test';
import assert from 'node:assert/strict';
import { flipperFeedState, subscribeFlipper } from './flipper-serial.js';

// Importing the module does NOT open a serial port (connect() runs in
// configureServer, not at import), so these exercise the pure read + the
// pub/sub contract the SSE stream relies on.

test('flipperFeedState returns the in-memory snapshot shape', () => {
  const s = flipperFeedState();
  assert.ok(s && typeof s === 'object');
  assert.ok('feed' in s && 'recent' in s);
  assert.ok(Array.isArray(s.recent));
});

test('flipperFeedState honours the recent limit', () => {
  const s = flipperFeedState({ limit: 5 });
  assert.ok(s.recent.length <= 5);
});

test('subscribeFlipper returns an unsubscribe function and tolerates a non-function', () => {
  const off = subscribeFlipper(() => {});
  assert.equal(typeof off, 'function');
  off(); // must not throw
  const noop = subscribeFlipper('not a function');
  assert.equal(typeof noop, 'function');
  noop();
});
