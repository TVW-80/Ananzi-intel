/**
 * V.E.N.O.M globe layer: pure view model (no Cesium, no DOM).
 *
 * Turns the `globe` block of GET /api/venom/arsenal into popups, HUD numbers
 * and animation tempos. The server's honesty rules carry through:
 *   - every position is approximate and says whether it's a city or a country
 *   - a strike has an origin and no victim end, because the feed names none
 *   - a weapon drop is placed at the vendor's home country, not at a target
 */
import { formatNumber, msg, t, tn } from '../i18n/index.js';

export const VENOM_LAYER = Object.freeze({
  id: 'venom-arsenal',
  name: 'V.E.N.O.M',
  icon: '⊕',
  color: '#ff1f45',
  source:
    'Feodo Tracker · C2IntelFeeds · ThreatFox · SSLBL · Mirage honeypots · CISA KEV · Exploit-DB · Nuclei · Metasploit · GitHub PoCs',
  updateInterval: 15 * 60_000,
  // The FANGS Diamond worksheet assumes an inbound scan of a local sensor; for
  // C2 servers and weapon drops it would mislabel the vertices, so it's off.
  intrusionAnalysis: false,
});

/** The four things VENOM puts on the globe; each can be switched off in the HUD. */
export const SUBLAYERS = Object.freeze([
  {
    id: 'c2',
    icon: 'reticle',
    label: msg('C2 servers'),
    hint: msg('Live malware command-and-control servers from public trackers'),
  },
  {
    id: 'frameworks',
    icon: 'framework',
    label: msg('Red-team frameworks'),
    hint: msg(
      'Cobalt Strike, Sliver, Metasploit and other dual-use frameworks seen as C2',
    ),
  },
  {
    id: 'strikes',
    icon: 'strike',
    label: msg('Exploit strikes'),
    hint: msg('Honeypot attackers by origin country, with the CVEs they fired'),
  },
  {
    id: 'drops',
    icon: 'drop',
    label: msg('Weapon drops'),
    hint: msg(
      'CVEs that gained a public exploit or template in the last 14 days',
    ),
  },
]);

export const DEFAULT_TOGGLES = Object.freeze({
  c2: true,
  frameworks: true,
  strikes: true,
  drops: true,
});

const num = (n) => formatNumber(Number(n) || 0);

/** Which sub-layer a C2 node belongs to. */
export const c2Sublayer = (node) =>
  node?.kind === 'framework' ? 'frameworks' : 'c2';

/**
 * Beacon tempo for a C2 node, in ms per pulse. Frameworks beacon faster (like a
 * short sleep timer), bigger clusters faster still. Clamped so nothing strobes.
 */
export function beaconPeriodMs(node) {
  const base = node?.kind === 'framework' ? 1300 : 2100;
  const n = Math.max(1, Number(node?.servers) || 1);
  return Math.max(700, Math.round(base - Math.log2(n) * 110));
}

/** 0..1 strength of a strike origin relative to the busiest one. */
export function strikeIntensity(strike, maxShooters) {
  const m = Math.max(1, Number(maxShooters) || 1);
  return Math.min(1, Math.sqrt((Number(strike?.shooters) || 0) / m));
}

/** Icon size in px for a C2 node, by how many servers sit there. */
export function c2IconSize(node) {
  return Math.round(
    22 + Math.min(18, Math.log2(Math.max(1, node?.servers || 1)) * 4),
  );
}

/** "Armed 2/4", or "Armed 0/4 · 3 unknown" when some sources didn't answer. */
export function armedText(c) {
  const checked = Number.isFinite(c?.armedChecked) ? c.armedChecked : 4;
  const base = `${t('Armed')} ${c?.armed ?? 0}/4`;
  return checked < 4
    ? `${base} · ${t('{count} unknown', { count: 4 - checked })}`
    : base;
}

const placeLine = (p) =>
  p?.precision === 'city' ? p.place : `${p?.place || p?.country || ''}`;

/** Popup for a C2 node. */
export function c2Popup(node) {
  const items = [
    {
      text: tn(node.servers, '{count} server', '{count} servers', {
        count: num(node.servers),
      }),
      plain:
        node.kind === 'framework'
          ? t(
              'A red-team framework used as command-and-control. Pentesters use it too, so this alone is not proof of a crime.',
            )
          : t(
              'Malware command-and-control: infected machines check in here for orders.',
            ),
      tech: [
        node.ports?.length ? `${t('Ports')}: ${node.ports.join(', ')}` : '',
        `${t('Seen by')}: ${(node.sources || []).join(', ')}`,
      ]
        .filter(Boolean)
        .join(' · '),
    },
    {
      text: `${t('Intel confidence')}: ${node.confidence === 'moderate' ? t('moderate') : t('low')}`,
      plain:
        node.confidence === 'moderate'
          ? t('More than one tracker lists servers here.')
          : t('Only one tracker lists these servers. Treat it as a lead.'),
    },
  ];
  if (node.sensorOverlap > 0)
    items.push({
      text: tn(
        node.sensorOverlap,
        '{count} also hit our sensors',
        '{count} also hit our sensors',
        { count: num(node.sensorOverlap) },
      ),
      plain: t(
        'The same IP that runs this C2 was also seen attacking the honeypots.',
      ),
    });
  items.push({
    text:
      node.precision === 'city'
        ? t('City-level position from public IP geolocation')
        : t('Country-level position (no city known)'),
    tech: t('Attribution: none. Correlation is a lead, not attribution.'),
  });
  return {
    title: `${node.kind === 'framework' ? '◆' : '⌖'} ${node.family}`,
    place: placeLine(node),
    approximate: node.precision !== 'city',
    time: node.lastSeen || null,
    items,
  };
}

/** Popup for a strike origin. */
export function strikePopup(strike) {
  const items = (strike.cves || []).map((c) => ({
    text: `${c.cve}${c.kev ? ' · KEV' : ''}${c.name ? ` · ${c.name}` : ''}`,
    plain: tn(c.shooters, '{count} shooter', '{count} shooters', {
      count: num(c.shooters),
    }),
    tech: `${armedText(c)} (PoC · EDB · NUC · MSF)`,
    link: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(c.cve)}`,
  }));
  items.push({
    text: t('Origin only'),
    plain: t(
      'The honeypot feed names the attacker, not which sensor was hit, so there is no arc to a victim.',
    ),
  });
  return {
    title: `✶ ${t('Strikes from {place}', { place: strike.name || strike.country })}`,
    place: `${tn(strike.shooters, '{count} shooter', '{count} shooters', { count: num(strike.shooters) })} · ${tn(strike.cveCount, '{count} CVE', '{count} CVEs', { count: num(strike.cveCount) })}`,
    approximate: true,
    count: strike.cveCount + 1,
    items,
  };
}

const WEAPON_NAME = Object.freeze({
  poc: msg('Public PoC'),
  exploitdb: msg('Exploit-DB entry'),
  nuclei: msg('Nuclei template'),
  metasploit: msg('Metasploit module'),
});

/** Popup for a weapon drop. */
export function dropPopup(drop) {
  return {
    title: `💧 ${drop.cve}`,
    place: [drop.vendor, drop.product].filter(Boolean).join(' '),
    approximate: true,
    time: drop.date,
    items: [
      {
        text: t(WEAPON_NAME[drop.weapon] || drop.label || drop.weapon),
        plain: t(
          'A public weapon for this CVE appeared. Scanning for it usually follows soon after.',
        ),
        tech: t('Placed at the vendor’s home country, not at a target.'),
        link:
          drop.link ||
          `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(drop.cve)}`,
      },
    ],
  };
}

/** HUD numbers. */
export function hudKpis(globe) {
  const c = globe?.counts || {};
  return [
    {
      id: 'c2',
      label: msg('C2 servers'),
      value: num(c.c2Servers),
      tone: 'crimson',
    },
    {
      id: 'frameworks',
      label: msg('Framework C2'),
      value: num(c.frameworks),
      tone: 'acid',
    },
    {
      id: 'strikes',
      label: msg('Strike origins'),
      value: num(c.strikeOrigins),
      tone: 'amber',
    },
    {
      id: 'drops',
      label: msg('Drops · 14d'),
      value: num(c.drops),
      tone: 'acid',
    },
  ];
}

/** The hottest strike CVE for the HUD ticker, or null. */
export function topStrikeCve(globe) {
  const best = new Map();
  for (const s of globe?.strikes || [])
    for (const c of s.cves || []) {
      const b = best.get(c.cve) || {
        cve: c.cve,
        shooters: 0,
        origins: 0,
        armed: c.armed,
        armedChecked: c.armedChecked,
        kev: c.kev,
      };
      b.shooters += c.shooters;
      b.origins += 1;
      best.set(c.cve, b);
    }
  return (
    [...best.values()].sort(
      (a, b) =>
        b.shooters - a.shooters ||
        b.armed - a.armed ||
        a.cve.localeCompare(b.cve),
    )[0] || null
  );
}

/** Lines the HUD shows about what could not be placed (never silently dropped). */
export function unplacedNote(globe) {
  const u = globe?.unplaced || {};
  const parts = [];
  if (u.c2)
    parts.push(
      tn(
        u.c2,
        '{count} C2 server not placed (no location)',
        '{count} C2 servers not placed (no location)',
        { count: num(u.c2) },
      ),
    );
  if (u.drops)
    parts.push(
      tn(
        u.drops,
        '{count} drop not placed (vendor unknown)',
        '{count} drops not placed (vendor unknown)',
        { count: num(u.drops) },
      ),
    );
  return parts.join(' · ');
}
