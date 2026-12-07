import test from 'node:test';
import assert from 'node:assert/strict';
import {
  emptyHistory,
  recordDay,
  pruneHistory,
  momentum,
  series,
  createArsenalHistory,
  HISTORY_KEEP_DAYS,
} from './history.js';

const DAY = 86_400_000;
const T0 = Date.parse('2026-12-01T12:00:00Z');
const e = (cve, shooters, hits = shooters * 10) => ({
  cve,
  shooters,
  hits,
  countries: [['US', 1]],
});

test('recordDay keeps the latest value for a day', () => {
  const s = emptyHistory();
  recordDay(s, [e('CVE-1', 2)], T0);
  recordDay(s, [e('CVE-1', 5)], T0 + 3_600_000);
  assert.equal(s.days['2026-12-01']['CVE-1'].shooters, 5);
});

test('momentum: insufficient history is said, not guessed', () => {
  const s = emptyHistory();
  recordDay(s, [e('CVE-1', 5)], T0);
  const m = momentum(s, 'CVE-1', { now: T0 });
  assert.equal(m.state, 'insufficient_history');
  assert.equal(m.historyDays, 1);
});

test('momentum: rising, falling, steady, new, gone', () => {
  const s = emptyHistory();
  recordDay(s, [e('UP', 4), e('DOWN', 10), e('FLAT', 10), e('GONE', 3)], T0);
  recordDay(
    s,
    [e('UP', 8), e('DOWN', 2), e('FLAT', 11), e('NEW', 6)],
    T0 + 7 * DAY,
  );
  const now = T0 + 7 * DAY;
  assert.equal(momentum(s, 'UP', { now }).state, 'rising');
  assert.equal(momentum(s, 'UP', { now }).pct, 1);
  assert.equal(momentum(s, 'DOWN', { now }).state, 'falling');
  assert.equal(momentum(s, 'FLAT', { now }).state, 'steady');
  assert.equal(momentum(s, 'NEW', { now }).state, 'new');
  assert.equal(momentum(s, 'GONE', { now }).state, 'gone');
});

test('momentum tolerates a missed day on either end (±1)', () => {
  const s = emptyHistory();
  recordDay(s, [e('X', 2)], T0 - DAY); // 8 days before
  recordDay(s, [e('X', 4)], T0 + 6 * DAY); // "yesterday"
  assert.equal(momentum(s, 'X', { now: T0 + 7 * DAY }).state, 'rising');
});

test('series marks unrecorded days as null, not zero', () => {
  const s = emptyHistory();
  recordDay(s, [e('X', 4)], T0);
  const out = series(s, 'X', { now: T0 + DAY, days: 3 });
  assert.deepEqual(
    out.map((p) => p.shooters),
    [null, 4, null],
  );
  recordDay(s, [e('Y', 1)], T0 + DAY);
  assert.equal(series(s, 'X', { now: T0 + DAY, days: 1 })[0].shooters, 0);
});

test('pruneHistory drops days past the keep window', () => {
  const s = emptyHistory();
  recordDay(s, [e('X', 1)], T0);
  pruneHistory(s, T0 + (HISTORY_KEEP_DAYS + 2) * DAY);
  assert.deepEqual(Object.keys(s.days), []);
});

test('createArsenalHistory: corrupt file and failing writes never break it', () => {
  const h = createArsenalHistory({
    path: 'x',
    now: () => T0,
    readFile: () => '{not json',
    writeFile: () => {
      throw new Error('disk full');
    },
  });
  h.record([e('X', 1)]);
  assert.deepEqual(h.days(), ['2026-12-01']);
});
