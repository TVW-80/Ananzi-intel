import test from 'node:test';
import assert from 'node:assert/strict';
import {
  normalizeNwsAlerts,
  normalizeGdeltEvents,
  parseGdeltLinks,
  alertStates,
  nwsAlertsUrl,
  gdeltGeoUrl,
  gdeltCyberUrl,
  normalizeGdeltCyber,
  detectUsState,
  gdeltDocUrl,
  gdeltCyberDocUrl,
  gdeltNewsDocUrl,
  normalizeGdeltDocIncidents,
  parseRssCyberItems,
  normalizeRssCyber,
  RSS_CYBER_FEEDS,
  normalizeHhsBreaches,
  normalizeSecCyber,
  normalizeAgBreaches,
  NORFOLK,
} from './incidents.js';
import { createThreatIntelMiddleware, FEEDS } from './threat-intel.js';

const alert = (over = {}) => ({
  properties: {
    status: 'Actual',
    messageType: 'Alert',
    event: 'Coastal Flood Warning',
    headline: 'Coastal Flood Warning issued October 30 by NWS Wakefield VA',
    severity: 'Moderate',
    urgency: 'Expected',
    areaDesc: 'Norfolk/Portsmouth; Virginia Beach',
    sent: '2026-10-30T12:00:00-04:00',
    geocode: { UGC: ['VAZ095', 'VAZ096'] },
    ...over,
  },
});

test('alertStates reads state codes from UGC and ignores marine zones', () => {
  assert.deepEqual(
    alertStates({
      geocode: { UGC: ['VAZ095', 'NCC073', 'ANZ650', 'VAZ096'] },
    }).sort(),
    ['NC', 'VA'],
  );
  assert.deepEqual(alertStates({}), []);
});

test('NWS alerts group per state, worst severity first, and skip cancels/tests', () => {
  const { points, total } = normalizeNwsAlerts({
    features: [
      alert(),
      alert({
        event: 'Tornado Warning',
        headline: 'Tornado Warning',
        severity: 'Extreme',
        geocode: { UGC: ['VAC710'] },
      }),
      alert({ messageType: 'Cancel' }),
      alert({ status: 'Test' }),
      alert({ geocode: { UGC: ['ANZ650'] } }),
    ],
  });
  assert.equal(total, 2);
  assert.equal(points.length, 1);
  const va = points[0];
  assert.equal(va.id, 'incidents-alerts:VA');
  assert.equal(va.count, 2);
  assert.equal(va.severity, 1);
  assert.equal(va.detail, 'Tornado Warning');
  assert.equal(va.approximate, true);
  assert.equal(va.items[0].text, 'Tornado Warning');
});

test('NWS 757 focus makes one exact point at Norfolk', () => {
  const { points, total } = normalizeNwsAlerts(
    {
      features: [
        alert(),
        alert({
          severity: 'Severe',
          event: 'High Wind Warning',
          headline: 'High Wind Warning',
        }),
      ],
    },
    '757',
  );
  assert.equal(total, 2);
  assert.equal(points.length, 1);
  assert.equal(points[0].lat, NORFOLK.lat);
  assert.equal(points[0].approximate, false);
  assert.equal(points[0].detail, 'High Wind Warning');
  assert.match(points[0].title, /^2 active NWS alerts/);
});

test('NWS handles empty and malformed payloads', () => {
  assert.deepEqual(normalizeNwsAlerts({}), { points: [], total: 0 });
  assert.deepEqual(normalizeNwsAlerts(null, '757'), { points: [], total: 0 });
});

const gdelt = (lon, lat, count, name, html = '') => ({
  type: 'Feature',
  geometry: { type: 'Point', coordinates: [lon, lat] },
  properties: { name, count, html },
});

test('GDELT links parse tolerantly and reject non-http URLs', () => {
  const links = parseGdeltLinks(
    '<a href="https://example.com/a" target="_blank">Fire closes I-64 lanes</a><a href="javascript:alert(1)">bad</a><a href="not a url">worse</a>',
  );
  assert.deepEqual(links, [
    { text: 'Fire closes I-64 lanes', url: 'https://example.com/a' },
  ]);
  assert.deepEqual(parseGdeltLinks(''), []);
});

test('GDELT world focus keeps US clusters; 757 focus keeps only Hampton Roads', () => {
  const payload = {
    features: [
      gdelt(
        -76.29,
        36.85,
        12,
        'Norfolk, Virginia',
        '<a href="https://example.com/n">Crash on Hampton Blvd</a>',
      ),
      gdelt(-97.4, 42.0, 30, 'Norfolk, Nebraska'),
      gdelt(-76.0, 36.8, 3, 'Virginia Beach, Virginia'),
      { geometry: null, properties: {} },
    ],
  };
  const world = normalizeGdeltEvents(payload, 'world');
  assert.equal(world.total, 3);
  assert.equal(world.points[0].place, 'Norfolk, Nebraska'); // sorted by count
  const local = normalizeGdeltEvents(payload, '757');
  assert.deepEqual(
    local.points.map((p) => p.place),
    ['Norfolk, Virginia', 'Virginia Beach, Virginia'],
  );
  assert.equal(local.points[0].title, 'Crash on Hampton Blvd');
  assert.equal(local.points[0].severity, 1);
});

test('request URLs: US-wide vs 757', () => {
  assert.doesNotMatch(nwsAlertsUrl('world'), /point=/);
  assert.match(nwsAlertsUrl('757'), /point=36\.85%2C-76\.29/);
  assert.match(gdeltGeoUrl('world'), /sourcecountry%3AUS/);
  assert.match(gdeltGeoUrl('757'), /Norfolk/);
  assert.match(gdeltGeoUrl('757'), /timespan=48h/);
});

test('cyber incidents: lean US query, not the physical-emergency terms', () => {
  const u = gdeltCyberUrl();
  assert.match(u, /ransomware/);
  assert.match(u, /sourcecountry%3AUS/);
  assert.match(u, /timespan=72h/);
  assert.doesNotMatch(u, /tornado|shooting|flooding/); // lean + cyber-specific
});

test('normalizeGdeltCyber keeps headlines + coords, namespaces ids, labels the rest', () => {
  const payload = {
    features: [
      gdelt(-82.55, 35.6, 9, 'Asheville, North Carolina', '<a href="https://ex.com/a">Buncombe County hit by cyberattack</a>'),
      gdelt(-80.84, 35.23, 4, 'Charlotte, North Carolina'), // no headline → honest fallback label
    ],
  };
  const r = normalizeGdeltCyber(payload);
  assert.equal(r.total, 2);
  assert.ok(r.points.every((p) => p.id.startsWith('incidents-cyber:')));
  const ash = r.points.find((p) => p.place === 'Asheville, North Carolina');
  assert.equal(ash.title, 'Buncombe County hit by cyberattack'); // real headline kept verbatim
  assert.ok(Math.abs(ash.lat - 35.6) < 0.01 && Math.abs(ash.lon + 82.55) < 0.01); // GDELT's own coords
  const clt = r.points.find((p) => p.place === 'Charlotte, North Carolina');
  assert.equal(clt.title, 'Reported cyber incident · Charlotte, North Carolina');
  assert.equal(clt.kind, 'reported-cyber');
});

test('incidents-cyber feed is keyless and served US-wide (not focus-gated)', () => {
  assert.equal(FEEDS['incidents-cyber'].keyEnv, null);
  assert.ok(!FEEDS['incidents-cyber'].focusAware);
});

test('detectUsState finds the state in a headline, longest match wins', () => {
  assert.equal(detectUsState('North Carolina county hit by ransomware'), 'NC');
  assert.equal(detectUsState('West Virginia town breached'), 'WV'); // not Virginia
  assert.equal(detectUsState('Breach disrupts services'), null);
  assert.equal(detectUsState('ATTACK ON OHIO UTILITY'), 'OH'); // case-insensitive
});

test('detectUsState tier 2: explicit "City, ST" names the state', () => {
  assert.equal(detectUsState('Ransomware hits hospital in Tulsa, OK'), 'OK');
  assert.equal(detectUsState('Breach reported in Asheville, NC this morning'), 'NC');
  assert.equal(detectUsState('Washington, DC agency discloses incident'), 'DC');
  // A capitalized place word is required before the comma, so prose "OK" is not Oklahoma:
  assert.equal(detectUsState('The vendor said, OK, we will respond'), null);
  // A full state name still wins over a trailing code:
  assert.equal(detectUsState('North Carolina firm in Dallas, TX office'), 'NC');
});

test('detectUsState tier 3: unambiguous city resolves, ambiguous city does not', () => {
  assert.equal(detectUsState('Asheville water utility knocked offline'), 'NC');
  assert.equal(detectUsState('Phishing campaign targets Seattle schools'), 'WA');
  assert.equal(detectUsState('Attackers breach a Chicago logistics firm'), 'IL');
  // Ambiguous names are intentionally NOT in the table -> null, never a guess:
  assert.equal(detectUsState('Outage reported across Portland'), null);
  assert.equal(detectUsState('Charleston clinic investigates breach'), null);
  assert.equal(detectUsState('Columbus data center outage'), null);
});

test('DOC fallback URLs use the maintained DOC API, not GEO', () => {
  const u = gdeltDocUrl('ransomware sourcecountry:US');
  assert.match(u, /\/api\/v2\/doc\/doc\?/);
  assert.match(u, /mode=ArtList/);
  assert.match(u, /format=json/);
  assert.match(u, /sort=datedesc/);
  assert.match(gdeltCyberDocUrl(), /ransomware/);
  assert.match(gdeltNewsDocUrl(), /\/doc\/doc\?/);
});

test('normalizeGdeltDocIncidents places articles by state, else US centroid, always approximate', () => {
  const payload = { articles: [
    { title: 'North Carolina county hit by ransomware', url: 'https://ex.com/nc', seendate: '20261210T120000Z' },
    { title: 'Hospital cyberattack disrupts services', url: 'https://ex.com/h', seendate: '20261210T130000Z' },
    { title: 'North Carolina county hit by ransomware', url: 'https://ex.com/nc' }, // dupe → dropped
  ]};
  const r = normalizeGdeltDocIncidents(payload, { idPrefix: 'incidents-cyber' });
  assert.equal(r.total, 2);
  assert.ok(r.points.every((p) => p.approximate === true && p.kind === 'reported-doc'));
  assert.ok(r.points.every((p) => p.id.startsWith('incidents-cyber:doc:')));
  const nc = r.points.find((p) => p.title.startsWith('North Carolina'));
  assert.match(nc.place, /North Carolina/); // state-level, from the headline
  assert.equal(nc.time, '2026-12-10T12:00:00Z');
  const other = r.points.find((p) => p.title.startsWith('Hospital'));
  assert.equal(other.place, 'United States (approx.)'); // no state named
  assert.ok(Math.abs(other.lat - 39.83) < 0.1 && Math.abs(other.lon + 98.58) < 0.1);
});

test('parseRssCyberItems reads title/link/time and decodes entities + CDATA', () => {
  const xml = `<rss><channel>
    <item><title><![CDATA[North Carolina county hit by ransomware]]></title>
      <link>https://therecord.media/nc</link><pubDate>Wed, 10 Dec 2026 12:00:00 GMT</pubDate>
      <description>Buncombe &amp; county systems offline</description></item>
    <item><title>Untitled &lt;draft&gt;</title><link>http://insecure/x</link></item>
  </channel></rss>`;
  const items = parseRssCyberItems(xml);
  assert.equal(items.length, 2);
  assert.equal(items[0].title, 'North Carolina county hit by ransomware');
  assert.equal(items[0].link, 'https://therecord.media/nc');
  assert.match(items[0].desc, /Buncombe & county/);
  assert.equal(items[0].time, '2026-12-10T12:00:00.000Z');
  assert.equal(items[1].link, ''); // non-https link dropped
});

test('normalizeRssCyber keeps US-state items, places them by state, drops the rest', () => {
  const xml = `<rss><channel>
    <item><title>North Carolina county hit by ransomware</title><link>https://ex.com/nc</link></item>
    <item><title>London council breached in cyberattack</title><link>https://ex.com/uk</link></item>
    <item><title>North Carolina county hit by ransomware</title><link>https://ex.com/nc</link></item>
  </channel></rss>`;
  const r = normalizeRssCyber(xml);
  assert.equal(r.total, 1); // UK dropped (no US state), NC dupe dropped
  assert.match(r.points[0].place, /North Carolina/);
  assert.equal(r.points[0].approximate, true);
  assert.equal(r.points[0].kind, 'reported-rss');
  assert.ok(r.points[0].id.startsWith('incidents-cyber:rss:'));
});

test('normalizeHhsBreaches groups confirmed breaches by state, sums affected, drops stateless', () => {
  const r = normalizeHhsBreaches({ items: [
    { entity: 'Asheville Clinic', state: 'NC', individuals: 1200, breachType: 'Hacking/IT Incident', submitted: '2026-12-01' },
    { entity: 'Durham Health', state: 'North Carolina', individuals: 800, type: 'Hacking', date: '2026-12-05' },
    { entity: 'Reno Hospital', state: 'NV', individuals: 500 },
    { entity: 'No State Co' }, // no US state → dropped
  ]});
  assert.equal(r.total, 2); // NC (2 merged) + NV
  const byPlace = Object.fromEntries(r.points.map((p) => [p.place, p]));
  assert.equal(byPlace['North Carolina'].id, 'hhs-breaches:NC');
  assert.equal(byPlace['North Carolina'].count, 2); // code + full name both land on NC
  assert.match(byPlace['North Carolina'].detail, /2,000 affected/);
  assert.equal(byPlace['North Carolina'].approximate, true);
  assert.equal(byPlace['North Carolina'].time, '2026-12-05T00:00:00.000Z'); // latest filing
  assert.ok(byPlace.Nevada);
  assert.equal(normalizeHhsBreaches(null).total, 0); // degrades with no data
});

test('normalizeAgBreaches groups AG notices by state, keeps notice url, drops stateless', () => {
  const r = normalizeAgBreaches({ items: [
    { entity: 'Acme Corp', state: 'CA', individuals: 3000, breachType: 'Hacking/IT Incident', reported: '2026-11-20', url: 'https://oag.ca.gov/x' },
    { entity: 'Beta LLC', state: 'California', individuals: 1000, submitted: '2026-11-25' },
    { entity: 'Maine Co', state: 'ME', individuals: 400 },
    { entity: 'Nowhere Inc' }, // no US state → dropped
  ]});
  assert.equal(r.total, 2); // CA (2 merged) + ME
  const byPlace = Object.fromEntries(r.points.map((p) => [p.place, p]));
  assert.equal(byPlace.California.id, 'ag-breach:CA');
  assert.equal(byPlace.California.count, 2);
  assert.equal(byPlace.California.kind, 'ag-breach');
  assert.match(byPlace.California.detail, /4,000 affected/);
  assert.equal(byPlace.California.approximate, true);
  assert.equal(byPlace.California.time, '2026-11-25T00:00:00.000Z'); // latest of reported/submitted
  assert.equal(byPlace.California.items[0].url, 'https://oag.ca.gov/x'); // notice link carried through
  assert.ok(byPlace.Maine);
  assert.equal(byPlace.California.precision, 'state'); // no coords → state centroid
  assert.equal(normalizeAgBreaches(null).total, 0); // degrades with no data
});

test('normalizeAgBreaches strips non-http(s) URLs from feed items (XSS-safe hrefs)', () => {
  const r = normalizeAgBreaches({ items: [
    { entity: 'Evil', state: 'NC', url: 'javascript:alert(document.cookie)' },
    { entity: 'Sneaky', state: 'NC', url: 'data:text/html,<script>bad()</script>' },
    { entity: 'Good', state: 'TX', url: 'https://oag.example/notice' },
  ]});
  const nc = r.points.find((p) => p.id === 'ag-breach:NC');
  assert.ok(nc.items.every((i) => i.url === undefined), 'javascript: and data: URLs are dropped');
  const tx = r.points.find((p) => p.id === 'ag-breach:TX');
  assert.equal(tx.items[0].url, 'https://oag.example/notice'); // https passes through
});

test('normalizeAgBreaches places geocoded items precisely, leaves the rest state-level', () => {
  const r = normalizeAgBreaches({ items: [
    { entity: 'Clinic A', state: 'NC', city: 'Asheville', lat: 35.5951, lon: -82.5515, individuals: 1200, submitted: '2026-12-01' },
    { entity: 'Firm B', state: 'NC' }, // no coords → state-grouped
    { entity: 'Firm C', state: 'NC' },
    { entity: 'Bad Coords', state: 'TX', lat: 0, lon: 0 }, // null-island sentinel → state-grouped, not (0,0)
    { entity: 'Out Of Range', state: 'TX', lat: 999, lon: 5 }, // invalid → state-grouped
  ]});
  const geo = r.points.find((p) => p.precision === 'exact');
  assert.ok(geo, 'the geocoded item is placed precisely');
  assert.equal(geo.approximate, false);
  assert.equal(geo.lat, 35.5951);
  assert.equal(geo.place, 'Asheville');
  // NC had 2 un-geocoded records → one state-level point; TX's bad coords fell back to state too
  const nc = r.points.find((p) => p.id === 'ag-breach:NC');
  assert.equal(nc.count, 2);
  assert.equal(nc.precision, 'state');
  assert.equal(nc.approximate, true);
  const tx = r.points.find((p) => p.id === 'ag-breach:TX');
  assert.equal(tx.count, 2); // both bad-coord TX rows fell back to state
  assert.equal(tx.precision, 'state');
});

test('normalizeSecCyber groups 8-K cyber disclosures by filer state', () => {
  const r = normalizeSecCyber({ items: [
    { entity: 'Acme Corp', state: 'CA', date: '2026-12-02', url: 'https://sec.gov/a' },
    { entity: 'Beta Inc', state: 'California', date: '2026-12-05' },
    { entity: 'Gamma LLC', state: 'TX', date: '2026-12-01' },
    { entity: 'No State Co' }, // dropped
  ]});
  assert.equal(r.total, 2); // CA (2 merged) + TX
  const byPlace = Object.fromEntries(r.points.map((p) => [p.place, p]));
  assert.equal(byPlace.California.id, 'sec-cyber:CA');
  assert.equal(byPlace.California.count, 2);
  assert.equal(byPlace.California.approximate, true);
  assert.equal(byPlace.California.time, '2026-12-05T00:00:00.000Z');
  assert.equal(byPlace.California.items[0].url, 'https://sec.gov/a');
  assert.ok(byPlace.Texas);
});

test('incidents-cyber falls back to the cyber-news RSS feed (different host) when GEO 404s', async () => {
  const seen = [];
  const mw = createThreatIntelMiddleware({
    envSource: {},
    clock: () => 1_000,
    fetchImpl: async (url) => {
      const u = String(url);
      seen.push(u);
      if (u.includes('/geo/geo')) return { ok: false, status: 404, text: async () => 'Not Found' };
      if (RSS_CYBER_FEEDS.includes(u)) return {
        ok: true, status: 200,
        text: async () => `<rss><channel><item><title>Texas city hit by cyberattack</title><link>https://ex.com/tx</link></item></channel></rss>`,
      };
      throw new Error(`unexpected url ${u}`);
    },
  });
  const body = await mw.get('incidents-cyber', 'world');
  assert.equal(body.status, 'ok'); // served from the RSS fallback, not DEGRADED
  assert.equal(body.points.length, 1); // same story across feeds → deduped to one
  assert.equal(body.points[0].approximate, true);
  assert.match(body.points[0].place, /Texas/);
  assert.ok(seen.some((u) => u.includes('/geo/geo')), 'GEO was tried first');
  assert.ok(RSS_CYBER_FEEDS.every((u) => seen.includes(u)), 'every RSS source (different hosts) was fetched');
});

test('incidents-cyber request() default hits GDELT direct; GDELT_CYBER_N8N routes via n8n', () => {
  const feed = FEEDS['incidents-cyber'];
  // default: no env -> GDELT GEO host directly (unchanged behavior)
  assert.match(feed.request({}, 1000, 'world').url, /gdeltproject\.org|\/geo\/geo/);
  // opt-in: env flag -> local n8n webhook, which proxies+caches GDELT
  const viaN8n = feed.request({ GDELT_CYBER_N8N: '1' }, 1000, 'world').url;
  assert.match(viaN8n, /\/gdelt-cyber$/);
  assert.match(viaN8n, /webhook/);
});

test('incident feeds are keyless, focus-aware, and served through the middleware', async () => {
  for (const name of ['incidents-alerts', 'incidents-news']) {
    assert.equal(FEEDS[name].keyEnv, null);
    assert.equal(FEEDS[name].focusAware, true);
  }
  const seen = [];
  const mw = createThreatIntelMiddleware({
    envSource: {},
    clock: () => 1_000,
    fetchImpl: async (url, init) => {
      seen.push({ url: String(url), accept: init.headers.Accept });
      return {
        ok: true,
        status: 200,
        text: async () => JSON.stringify({ features: [alert()] }),
      };
    },
  });
  const body = await mw.get('incidents-alerts', '757');
  assert.equal(body.status, 'ok');
  assert.equal(body.focused, true);
  assert.equal(body.points[0].id, 'incidents-alerts:757');
  assert.match(seen[0].url, /api\.weather\.gov\/alerts\/active\?.*point=/);
  assert.equal(seen[0].accept, 'application/geo+json');
});
