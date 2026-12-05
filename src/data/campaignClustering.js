/**
 * Ananzi FANGS — CAMPAIGN CLUSTERING (pure).
 *
 * Analysts don't care about 50,000 IPs; they care about the operation behind
 * them. This clusters the raw attacker events into campaigns — groups of hosts
 * that share concrete infrastructure — so the primary object becomes the
 * campaign, not the indicator.
 *
 * Clustered by SHARED INFRASTRUCTURE only: two events join the same campaign when
 * they share an autonomous system (ASN) or a malware family. Those are concrete,
 * operator-controlled links. Technique overlap alone is deliberately NOT a
 * clustering signal — everyone runs PowerShell, so it would merge unrelated
 * activity; techniques are reported per campaign as context, not as the glue.
 * A campaign is therefore a LEAD ("these hosts share infrastructure"), never a
 * claim of common operator — co-located hosting can share an ASN too.
 *
 * Pure union-find over the events; deterministic, so it is unit-testable and the
 * same inputs always yield the same campaigns.
 */

const str = (v) => (v == null ? '' : String(v).trim());
const parentTech = (id) => String(id).split('.')[0].toUpperCase();

/** Stable short campaign id from its sorted member IPs. */
function campaignId(ips) {
  let h = 0;
  for (const ip of [...ips].sort()) { for (let i = 0; i < ip.length; i += 1) h = ((h << 5) - h + ip.charCodeAt(i)) | 0; }
  const n = Math.abs(h) % 1000;
  return `A-${String(n).padStart(3, '0')}`;
}

/**
 * Cluster attacker events into campaigns by shared infrastructure.
 * @param {Array<{ip?,asn?,malware?,country?,timeMs?,technique?:{id}}>} events
 * @param {{minIps?:number}} opts a campaign needs at least this many distinct IPs (default 2)
 * @returns {Array<{id,size,ips,asns,techniques,countries,malware,firstSeen,lastSeen,spanDays}>}
 *          largest first. `ips`/`asns`/… are arrays; size = distinct IP count.
 */
export function clusterCampaigns(events = [], { minIps = 2 } = {}) {
  const list = (Array.isArray(events) ? events : []).filter((e) => e && str(e.ip));
  const n = list.length;
  if (!n) return [];

  // Union-find
  const parent = Array.from({ length: n }, (_, i) => i);
  const find = (x) => { let r = x; while (parent[r] !== r) r = parent[r]; while (parent[x] !== r) { const nx = parent[x]; parent[x] = r; x = nx; } return r; };
  const union = (a, b) => { const ra = find(a); const rb = find(b); if (ra !== rb) parent[ra] = rb; };

  // Index events by each shared-infra key; union all events that share a key.
  const byKey = new Map();
  list.forEach((e, i) => {
    const keys = [];
    if (str(e.asn)) keys.push(`asn:${str(e.asn)}`);
    if (str(e.malware)) keys.push(`mal:${str(e.malware).toLowerCase()}`);
    for (const k of keys) {
      if (byKey.has(k)) union(byKey.get(k), i);
      else byKey.set(k, i);
    }
  });

  // Collect components.
  const groups = new Map();
  list.forEach((e, i) => {
    const root = find(i);
    if (!groups.has(root)) groups.set(root, []);
    groups.get(root).push(e);
  });

  const campaigns = [];
  for (const members of groups.values()) {
    const ips = new Set(); const asns = new Set(); const techniques = new Set();
    const countries = new Set(); const malware = new Set();
    let first = Infinity; let last = -Infinity;
    for (const e of members) {
      ips.add(str(e.ip));
      if (str(e.asn)) asns.add(str(e.asn));
      if (e.technique && e.technique.id) techniques.add(parentTech(e.technique.id));
      if (str(e.country)) countries.add(str(e.country).toUpperCase());
      if (str(e.malware)) malware.add(str(e.malware));
      const t = Number(e.timeMs);
      if (Number.isFinite(t)) { if (t < first) first = t; if (t > last) last = t; }
    }
    if (ips.size < minIps) continue; // not a campaign — a lone host
    const firstSeen = Number.isFinite(first) ? first : null;
    const lastSeen = Number.isFinite(last) ? last : null;
    campaigns.push({
      id: campaignId(ips),
      size: ips.size,
      ips: [...ips], asns: [...asns], techniques: [...techniques], countries: [...countries], malware: [...malware],
      firstSeen, lastSeen,
      spanDays: firstSeen != null && lastSeen != null ? Math.round((lastSeen - firstSeen) / 86_400_000) : 0,
    });
  }
  campaigns.sort((a, b) => b.size - a.size || b.asns.length - a.asns.length || a.id.localeCompare(b.id));
  return campaigns;
}

/** One-line label, e.g. "A-214 · 122 IPs · 3 ASNs · 5 techniques · 17d". */
export function campaignLabel(c) {
  const bits = [`${c.size} IP${c.size === 1 ? '' : 's'}`];
  if (c.asns.length) bits.push(`${c.asns.length} ASN${c.asns.length === 1 ? '' : 's'}`);
  if (c.techniques.length) bits.push(`${c.techniques.length} technique${c.techniques.length === 1 ? '' : 's'}`);
  if (c.spanDays) bits.push(`${c.spanDays}d`);
  return `${c.id} · ${bits.join(' · ')}`;
}
