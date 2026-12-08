/**
 * MITRE ATT&CK (Enterprise, STIX 2.1 from mitre-attack/attack-stix-data) →
 * a compact catalog V.E.N.O.M can use without keeping 55 MB in memory:
 * tactics in matrix order, and per technique its name, tactics, platforms,
 * detection strategy (analytics + the log sources to check) and mitigations.
 *
 * Feeds two features:
 *   • heatMap: which techniques honeypot attackers used, per tactic (CySA+ 1.4)
 *   • huntStarter: a hypothesis-driven hunt for a hot CVE (CySA+ 1.4): the
 *     technique, the logs to pull, the chain to look for, the mitigations.
 * Pure functions only; the service fetches the bundle.
 */

const str = (v) => (v == null ? '' : String(v).trim());
const clip = (s, n) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);
const extId = (o) =>
  (o?.external_references || []).find((r) => r?.source_name === 'mitre-attack')
    ?.external_id || '';
const live = (o) => o && !o.revoked && !o.x_mitre_deprecated;

export const ATTACK_URL =
  'https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json';

/** Pyramid of Pain (David Bianco): what each indicator type costs an attacker to change. */
export const PYRAMID_OF_PAIN = Object.freeze([
  { level: 1, type: 'Hash values', pain: 'trivial', shelfLife: 'hours' },
  { level: 2, type: 'IP addresses', pain: 'easy', shelfLife: 'days' },
  {
    level: 3,
    type: 'Domain names',
    pain: 'simple',
    shelfLife: 'days to weeks',
  },
  {
    level: 4,
    type: 'Network/host artifacts',
    pain: 'annoying',
    shelfLife: 'weeks',
  },
  { level: 5, type: 'Tools', pain: 'challenging', shelfLife: 'months' },
  { level: 6, type: 'TTPs', pain: 'tough', shelfLife: 'months to years' },
]);

/** Where each kind of V.E.N.O.M data sits on the pyramid. */
export const VENOM_INDICATORS = Object.freeze({
  shooterIps: 2, // honeypot attacker IPs
  exploitTooling: 5, // Nuclei templates, Metasploit modules, Exploit-DB
  techniques: 6, // ATT&CK techniques from the heat map
});

export function compactAttack(bundle) {
  const objs = Array.isArray(bundle?.objects) ? bundle.objects : [];
  const byId = new Map(objs.map((o) => [o.id, o]));
  const collection = objs.find((o) => o.type === 'x-mitre-collection');
  const matrix = objs.find((o) => o.type === 'x-mitre-matrix');

  const tactics = (matrix?.tactic_refs || [])
    .map((ref) => byId.get(ref))
    .filter(live)
    .map((t, order) => ({
      id: extId(t),
      short: str(t.x_mitre_shortname),
      name: str(t.name),
      order,
    }));

  const techniques = new Map();
  const stixToTech = new Map();
  for (const o of objs) {
    if (o.type !== 'attack-pattern' || !live(o)) continue;
    const id = extId(o);
    if (!/^T\d{4}(\.\d{3})?$/.test(id)) continue;
    stixToTech.set(o.id, id);
    techniques.set(id, {
      id,
      name: str(o.name),
      tactics: (o.kill_chain_phases || [])
        .filter((k) => k.kill_chain_name === 'mitre-attack')
        .map((k) => k.phase_name),
      platforms: o.x_mitre_platforms || [],
      url: `https://attack.mitre.org/techniques/${id.replace('.', '/')}/`,
      detection: null,
      mitigations: [],
      groups: 0,
    });
  }

  for (const r of objs) {
    if (r.type !== 'relationship' || !live(r)) continue;
    const tech = techniques.get(stixToTech.get(r.target_ref));
    if (!tech) continue;
    const src = byId.get(r.source_ref);
    if (!live(src)) continue;
    if (r.relationship_type === 'mitigates' && src.type === 'course-of-action')
      tech.mitigations.push({ id: extId(src), name: str(src.name) });
    else if (r.relationship_type === 'uses' && src.type === 'intrusion-set')
      tech.groups += 1;
    else if (
      r.relationship_type === 'detects' &&
      src.type === 'x-mitre-detection-strategy' &&
      !tech.detection
    )
      tech.detection = {
        name: str(src.name),
        analytics: (src.x_mitre_analytic_refs || [])
          .map((ref) => byId.get(ref))
          .filter(live)
          .map((a) => ({
            platforms: a.x_mitre_platforms || [],
            chain: clip(str(a.description), 420),
            logSources: (a.x_mitre_log_source_references || [])
              .slice(0, 6)
              .map((l) => ({
                name: str(l.name),
                channel: clip(str(l.channel), 200),
              })),
          })),
      };
  }
  for (const t of techniques.values())
    t.mitigations.sort((a, b) => a.id.localeCompare(b.id));
  return {
    version: str(collection?.x_mitre_version),
    tactics,
    techniques,
  };
}

const parentOf = (id) => id.split('.')[0];
const lookup = (catalog, id) =>
  catalog?.techniques?.get(id) ||
  catalog?.techniques?.get(parentOf(id)) ||
  null;

/**
 * Technique heat map from honeypot rows: distinct attacker IPs per technique,
 * grouped into ATT&CK tactic columns in matrix order.
 */
export function heatMap(rows, catalog) {
  const counts = new Map(); // tech → { ips:Set, hits }
  for (const r of Array.isArray(rows) ? rows : []) {
    for (const raw of Array.isArray(r?.attack) ? r.attack : []) {
      const id = str(raw).toUpperCase();
      if (!/^T\d{4}(\.\d{3})?$/.test(id)) continue;
      const c = counts.get(id) || { ips: new Set(), hits: 0 };
      if (!c.ips.has(r.ip)) {
        c.ips.add(r.ip);
        c.hits += Number(r.hits) || 0;
      }
      counts.set(id, c);
    }
  }
  const cells = [...counts].map(([id, c]) => {
    const t = lookup(catalog, id);
    return {
      id,
      name: t?.name || id,
      tactics: t?.tactics || [],
      shooters: c.ips.size,
      hits: c.hits,
      url: `https://attack.mitre.org/techniques/${id.replace('.', '/')}/`,
    };
  });
  const max = Math.max(1, ...cells.map((c) => c.shooters));
  for (const c of cells) c.heat = Math.round((c.shooters / max) * 100) / 100;
  const columns = (catalog?.tactics || []).map((t) => ({
    tactic: t.short,
    id: t.id,
    name: t.name,
    techniques: cells
      .filter((c) => c.tactics.includes(t.short))
      .sort((a, b) => b.shooters - a.shooters),
  }));
  return {
    attackVersion: catalog?.version || null,
    columns: columns.filter((c) => c.techniques.length),
    unmapped: cells.filter((c) => !c.tactics.length),
    techniques: cells.length,
    maxShooters: cells.length ? max : 0,
    pyramidLevel: VENOM_INDICATORS.techniques,
  };
}

/**
 * A hypothesis-driven hunt starter for one ARSENAL entry. Defensive: it says
 * what to look for in YOUR logs if you run the affected product.
 */
export function huntStarter(entry, catalog) {
  if (!entry?.cve) return null;
  const tagged = (entry.techniques || [])
    .map((t) => (Array.isArray(t) ? t[0] : t))
    .filter((t) => /^T\d{4}(\.\d{3})?$/.test(str(t)));
  const primaryId =
    tagged.includes('T1190') || !tagged.length ? 'T1190' : tagged[0];
  const primary = lookup(catalog, primaryId);
  const target =
    [entry.vendor, entry.product].filter(Boolean).join(' ') ||
    'the affected product';
  const followOn = tagged
    .filter((t) => t !== primaryId)
    .slice(0, 5)
    .map((id) => {
      const t = lookup(catalog, id);
      return {
        id,
        name: t?.name || id,
        tactics: t?.tactics || [],
        url: t?.url || null,
      };
    });
  return {
    hypothesis:
      `If ${target} is exposed in your environment, someone may already have exploited ${entry.cve} (${primaryId} ${primary?.name || ''}). Look for the request → error → child process → outbound connection chain${followOn.length ? `, then for ${followOn.map((f) => f.id).join(', ')} seen alongside it at the honeypots` : ''}.`.replace(
        /\s+\)/,
        ')',
      ),
    technique: primary
      ? {
          id: primaryId,
          name: primary.name,
          tactics: primary.tactics,
          url: primary.url,
        }
      : { id: primaryId, name: null, tactics: [], url: null },
    detectionStrategy: primary?.detection?.name || null,
    analytics: (primary?.detection?.analytics || []).slice(0, 4),
    mitigations: (primary?.mitigations || []).slice(0, 5),
    followOn,
    iocs: {
      shooterIps: entry.shooters || 0,
      note: 'Attacker IPs sit low on the Pyramid of Pain: useful for quick triage this week, stale within days. Hunt on the behavior.',
    },
    outcomes:
      'Found activity → incident response. Nothing found → document the hypothesis, data and result; a closed detection gap is a successful hunt.',
    attackVersion: catalog?.version || null,
  };
}
