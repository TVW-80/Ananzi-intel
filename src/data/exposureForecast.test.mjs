import test from 'node:test';
import assert from 'node:assert/strict';
import { forecastVolume, forecastLabel } from './exposureForecast.js';

const days = (arr) => arr.map((v, i) => ({ date: `d${i}`, uniqueIps: v }));

test('forecastVolume projects a clean rising trend forward with high confidence', () => {
  const f = forecastVolume(days([10, 20, 30, 40, 50, 60, 70, 80])); // perfect line, slope 10, 8 days
  assert.equal(f.current, 80);
  assert.equal(f.projected, 90); // next point on the line
  assert.equal(f.direction, 'rising');
  assert.ok(f.deltaPct > 0);
  assert.ok(f.confidence >= 60, `clean trend should be confident, got ${f.confidence}`);
  assert.ok(f.band[0] <= 90 && f.band[1] >= 90);
});

test('forecastVolume gives low confidence on a noisy series', () => {
  const clean = forecastVolume(days([10, 20, 30, 40, 50, 60, 70, 80]));
  const noisy = forecastVolume(days([50, 5, 80, 10, 70, 15, 90, 20]));
  assert.ok(noisy.confidence < clean.confidence);
  assert.ok(noisy.confidence < 40, `noisy series should be low-confidence, got ${noisy.confidence}`);
});

test('forecastVolume detects a falling trend', () => {
  const f = forecastVolume(days([100, 80, 60, 40, 20]));
  assert.equal(f.direction, 'falling');
  assert.ok(f.deltaPct < 0);
});

test('forecastVolume returns null when there is too little history', () => {
  assert.equal(forecastVolume(days([10, 20, 30])), null); // < minDays (4)
  assert.equal(forecastVolume([]), null);
  assert.equal(forecastVolume(), null);
});

test('forecastVolume honours the window (recent days only) and never goes negative', () => {
  const f = forecastVolume(days([999, 999, 1, 2, 3, 2, 1, 2]), { window: 6 });
  assert.equal(f.basisDays, 6); // only the last 6 days used
  assert.ok(f.projected >= 0);
});

test('forecastLabel is explicitly a projection, not an observation', () => {
  const f = forecastVolume(days([10, 20, 30, 40, 50]));
  assert.match(forecastLabel(f), /projection from \d+-day trend, not an observation/);
  assert.equal(forecastLabel(null), 'not enough history to forecast yet');
});
