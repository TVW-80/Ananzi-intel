/**
 * Ananzi FANGS — EXPOSURE FORECAST (pure, deliberately conservative).
 *
 * A FORECAST, never an observation. This projects the next day's attacker volume
 * from the recent daily trend with plain least-squares regression — a transparent
 * line through the points, not a black box — and reports a confidence that FALLS
 * when the history is short or the trend is noisy. It returns null rather than
 * guess when there isn't enough history.
 *
 * Honesty guardrails, by construction:
 *   - Only overall unique-attacker volume is forecast, because that is the only
 *     series FANGS actually keeps a daily history of (trends.perDay). Per-technique
 *     forecasts are NOT produced — there is no per-technique daily history, and
 *     inventing one would be fabricated precision.
 *   - Confidence = fit quality (R²) scaled by how many days of history exist, so
 *     a noisy or short series yields low confidence, not false certainty.
 *   - The caller MUST render the result as a forecast (distinct styling + the word
 *     FORECAST + the confidence), never as a measured value.
 */

const clamp = (x, lo, hi) => Math.max(lo, Math.min(hi, x));

/**
 * Project next-day attacker volume from the daily series.
 * @param {{date?:string,uniqueIps?:number}[]} perDay trends.perDay (oldest → newest)
 * @param {{minDays?:number,horizon?:number,window?:number}} opts
 * @returns {null | {projected,current,deltaPct,direction,confidence,basisDays,band:[number,number]}}
 *          null when there is too little history to forecast honestly.
 */
export function forecastVolume(perDay = [], { minDays = 4, horizon = 1, window = 14 } = {}) {
  const all = (Array.isArray(perDay) ? perDay : []).map((d) => Number(d && d.uniqueIps) || 0);
  const series = all.slice(-window);
  const n = series.length;
  if (n < minDays) return null; // not enough history — forecasting would be guessing

  // Least-squares line y = a + b·x over x = 0..n-1
  const xs = series.map((_, i) => i);
  const mx = xs.reduce((s, v) => s + v, 0) / n;
  const my = series.reduce((s, v) => s + v, 0) / n;
  let sxy = 0; let sxx = 0; let syy = 0;
  for (let i = 0; i < n; i += 1) { const dx = xs[i] - mx; const dy = series[i] - my; sxy += dx * dy; sxx += dx * dx; syy += dy * dy; }
  const b = sxx ? sxy / sxx : 0;
  const a = my - b * mx;

  const projected = Math.max(0, Math.round(a + b * (n - 1 + horizon)));
  const current = series[n - 1];
  const deltaPct = current ? Math.round(((projected - current) / current) * 100) : 0;
  const direction = projected > current * 1.05 ? 'rising' : projected < current * 0.95 ? 'falling' : 'steady';

  // Residual standard deviation → a ± band on the projection.
  let ssr = 0;
  for (let i = 0; i < n; i += 1) { const pred = a + b * xs[i]; ssr += (series[i] - pred) ** 2; }
  const resStd = Math.sqrt(ssr / Math.max(1, n - 2));
  const band = [Math.max(0, Math.round(projected - resStd)), Math.round(projected + resStd)];

  // Confidence: fit quality (R²) scaled by how much history backs it.
  const r2 = syy > 0 ? clamp(1 - ssr / syy, 0, 1) : 0;
  const sufficiency = clamp(n / 10, 0.3, 1); // ~10 days of history → full trust; short series discounted
  const confidence = Math.round(r2 * sufficiency * 100);

  return { projected, current, deltaPct, direction, confidence, basisDays: n, band };
}

/** One-line forecast summary, explicitly marked as a projection. */
export function forecastLabel(f) {
  if (!f) return 'not enough history to forecast yet';
  const arrow = f.direction === 'rising' ? '▲' : f.direction === 'falling' ? '▼' : '■';
  return `~${f.projected.toLocaleString('en-US')} unique attackers next day (${f.band[0].toLocaleString('en-US')}–${f.band[1].toLocaleString('en-US')}) ${arrow} ${f.deltaPct >= 0 ? '+' : ''}${f.deltaPct}% · ${f.confidence}% confidence · projection from ${f.basisDays}-day trend, not an observation`;
}
