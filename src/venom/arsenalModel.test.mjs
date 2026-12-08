import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  rowView,
  filterRows,
  sortRows,
  consoleKpis,
  healthLine,
  killChainLanes,
  safeHref,
  weaponState,
  pct,
} from './arsenalModel.js';

// A real /api/venom/arsenal body built by the service from test feeds.
const BODY = JSON.parse(
  readFileSync(
    new URL('./fixtures/arsenal-body.json', import.meta.url),
    'utf8',
  ),
);

test('rowView: flags, quadrant, call and weapons, never guessed', () => {
  const r = rowView(BODY.entries[0], 0);
  assert.equal(r.rank, 1);
  assert.equal(r.cve, 'CVE-2024-3400');
  assert.equal(r.target, 'Palo Alto Networks PAN-OS');
  assert.equal(r.kev, true);
  assert.equal(r.ransomware, true);
  assert.equal(r.epss, 0.97);
  assert.equal(r.quadrant, 'severe_and_likely');
  assert.equal(r.action, 'monitor');
  // PoC was checked and none found; the other sources were down → unknown, not "absent"
  assert.deepEqual(
    r.weapons.map((w) => w.state),
    ['absent', 'unknown', 'unknown', 'unknown'],
  );
  assert.equal(r.armedCount, 0);
  const empty = rowView({}, 4);
  assert.equal(empty.quadrant, 'unscored');
  assert.equal(empty.epss, null);
  assert.equal(empty.momentum, 'insufficient_history');
});

test('weaponState reads present/absent/unknown honestly', () => {
  assert.equal(
    weaponState({ poc: { checked: false, count: 0 } }, 'poc'),
    'unknown',
  );
  assert.equal(
    weaponState({ poc: { checked: true, count: 2 } }, 'poc'),
    'present',
  );
  assert.equal(
    weaponState({ nuclei: { status: 'present' } }, 'nuclei'),
    'present',
  );
  assert.equal(
    weaponState({ nuclei: { status: 'weird' } }, 'nuclei'),
    'unknown',
  );
});

test('filters and sorts keep the server ranking as the tie-break', () => {
  const rows = BODY.entries.map(rowView);
  assert.equal(filterRows(rows, { filter: 'kev' }).length, 1);
  assert.equal(filterRows(rows, { filter: 'armed' }).length, 0);
  assert.equal(filterRows(rows, { query: 'pan-os' }).length, 1);
  assert.equal(filterRows(rows, { query: '6387' })[0].cve, 'CVE-2024-6387');
  assert.equal(filterRows(rows, { filter: 'ot' }).length, 0);
  assert.deepEqual(
    sortRows(rows, 'cve').map((r) => r.cve),
    ['CVE-2024-3400', 'CVE-2024-6387'],
  );
  assert.equal(sortRows(rows, 'epss')[0].cve, 'CVE-2024-3400');
  assert.equal(sortRows(rows, 'nope')[0].rank, 1);
});

test('kpis, health and kill-chain lanes', () => {
  const k = consoleKpis(BODY);
  assert.equal(k.cves, 2);
  assert.equal(k.windowDays, 7);
  const h = healthLine(BODY.health);
  assert.ok(h.total > 0);
  assert.ok(h.down.some((f) => f.id === 'nuclei'));
  assert.equal(h.partial, true);
  const lanes = killChainLanes(BODY.entries[0].timeline);
  assert.deepEqual(
    lanes.map((l) => l.phase),
    ['Disclosure', 'Weaponization', 'Exploitation'],
  );
  const ex = lanes.find((l) => l.phase === 'Exploitation').events;
  assert.equal(ex[0].id, 'kev', 'dated events in date order');
});

test('safeHref only lets http(s) through; pct formats', () => {
  assert.equal(safeHref('javascript:alert(1)'), null);
  assert.equal(safeHref('not a url'), null);
  assert.equal(safeHref('https://www.cisa.gov/x'), 'https://www.cisa.gov/x');
  assert.equal(pct(0.97), '97%');
  assert.equal(pct(0.012), '1.2%');
  assert.equal(pct(null), '—');
});
