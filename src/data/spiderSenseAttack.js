/**
 * @module spiderSenseAttack
 *
 * Ananzi FANGS — Spider Sense intrusion analytics (pure).
 *
 * The map layer (flipperDetectionsLayer.js) plots what the Spider Sense field
 * sensor (a Flipper-tethered ESP32 running SquachWatch) sees. This module is the
 * analyst's reading of those same detections: it frames each one in the vocab
 * the rest of FANGS already speaks — MITRE ATT&CK, the Diamond Model, and the
 * cyber knowledge graph — so a wireless detection reads like an intelligence
 * event, not just a dot.
 *
 * HONESTY IS THE WHOLE POINT. Spider Sense sees two very different classes of
 * device, and they must not be conflated:
 *
 *   - ATTACK gear — deauthers, evil-twin APs, pentest radios. These ARE adversary
 *     actions against the local network and map cleanly to enterprise ATT&CK
 *     techniques (which already live in attackTtp.js: T1498 / T1557 / T1595).
 *   - SURVEILLANCE / TRACKER / SKIMMER hardware — ALPRs, body/LE cameras, doorbell
 *     cams, camera glasses, Bluetooth trackers, card skimmers. These watch or
 *     collect, but enterprise ATT&CK models an adversary operating ON a network,
 *     not physical/RF surveillance OF a person. So these get an honest capability
 *     label and NO ATT&CK technique — inventing one would be false attribution.
 *
 * And we never claim to know WHO: the sensor sees a MAC, a vendor OUI, an RSSI.
 * That is infrastructure, not an identity. The Diamond's adversary vertex names
 * the operator CLASS (e.g. "ALPR / LE camera network", "Unattributed RF
 * operator"), never a person, and any actor link in the knowledge graph is a
 * labelled lead, not attribution.
 *
 * Pure data — no Cesium, no DOM — unit-tested in spiderSenseAttack.test.mjs.
 */
import { TECHNIQUES, techniqueUrl } from './attackTtp.js';

/** Device classes Spider Sense distinguishes. Drives colour/claims downstream. */
export const DEVICE_CLASS = Object.freeze({
  ATTACK: 'attack', // active RF/network attack on the local airspace
  SURVEILLANCE: 'surveillance', // watching/recording a place (cameras, ALPR, sensors)
  TRACKER: 'tracker', // follows a person/object (BLE tags)
  SKIMMER: 'skimmer', // steals payment data (physical)
  BEACON: 'beacon', // commercial/retail BLE beacon — usually benign
  UNKNOWN: 'unknown',
});

/**
 * Per detection-type reading. `technique` is a key into attackTtp TECHNIQUES and
 * is set ONLY for the ATTACK class — the honest mapping. `adversary` is the
 * operator CLASS used at the Diamond's adversary vertex (never a person).
 */
const TYPE_TTP = Object.freeze({
  // ── Active attack gear → real ATT&CK techniques ─────────────────────────────
  DEAUTH: { cls: DEVICE_CLASS.ATTACK, technique: 'T1498', capability: 'Wi-Fi deauthentication flood — forces clients off the network', adversary: 'Unattributed RF operator' },
  EVILTWIN: { cls: DEVICE_CLASS.ATTACK, technique: 'T1557', capability: 'Rogue access point (evil twin) — intercepts traffic / harvests credentials', adversary: 'Unattributed RF operator' },
  'EVIL TWIN': { cls: DEVICE_CLASS.ATTACK, technique: 'T1557', capability: 'Rogue access point (evil twin) — intercepts traffic / harvests credentials', adversary: 'Unattributed RF operator' },
  HACKER: { cls: DEVICE_CLASS.ATTACK, technique: 'T1595', capability: 'Pentest / Wi-Fi attack radio — scanning and probing the local airspace', adversary: 'Unattributed RF operator' },

  // ── Surveillance of a place → honest label, NO ATT&CK technique ─────────────
  FLOCK: { cls: DEVICE_CLASS.SURVEILLANCE, technique: null, capability: 'Automated licence-plate reader (Flock) — logs passing vehicles', adversary: 'ALPR / LE camera network' },
  ALPR: { cls: DEVICE_CLASS.SURVEILLANCE, technique: null, capability: 'Automated licence-plate reader — logs passing vehicles', adversary: 'ALPR / LE camera network' },
  AXON: { cls: DEVICE_CLASS.SURVEILLANCE, technique: null, capability: 'Axon / law-enforcement device (body camera or dock)', adversary: 'Law-enforcement equipment' },
  CAMERA: { cls: DEVICE_CLASS.SURVEILLANCE, technique: null, capability: 'Networked surveillance camera', adversary: 'Camera operator (unknown)' },
  RING: { cls: DEVICE_CLASS.SURVEILLANCE, technique: null, capability: 'Ring / doorbell camera — records its approach', adversary: 'Camera operator (unknown)' },
  META: { cls: DEVICE_CLASS.SURVEILLANCE, technique: null, capability: 'Camera glasses — possible covert recording', adversary: 'Wearer (unknown)' },
  RAVEN: { cls: DEVICE_CLASS.SURVEILLANCE, technique: null, capability: 'Acoustic gunshot sensor (ShotSpotter-class)', adversary: 'Acoustic sensor network' },
  DRONE: { cls: DEVICE_CLASS.SURVEILLANCE, technique: null, capability: 'UAV / drone — aerial observation', adversary: 'Drone operator (unknown)' },

  // ── Trackers that follow a person/object → honest, possibility not fact ──────
  AIRTAG: { cls: DEVICE_CLASS.TRACKER, technique: null, capability: 'Bluetooth tracker (AirTag) — may be benign or following you', adversary: 'Tracker owner (unknown)' },
  TILE: { cls: DEVICE_CLASS.TRACKER, technique: null, capability: 'Bluetooth tracker (Tile) — may be benign or following you', adversary: 'Tracker owner (unknown)' },
  SAMSUNG_TAG: { cls: DEVICE_CLASS.TRACKER, technique: null, capability: 'Bluetooth tracker (SmartTag) — may be benign or following you', adversary: 'Tracker owner (unknown)' },
  GOOGLE_TAG: { cls: DEVICE_CLASS.TRACKER, technique: null, capability: 'Bluetooth tracker (Find My Device) — may be benign or following you', adversary: 'Tracker owner (unknown)' },

  // ── Theft hardware (physical, not enterprise ATT&CK) ────────────────────────
  SKIMMER: { cls: DEVICE_CLASS.SKIMMER, technique: null, capability: 'Bluetooth payment-card skimmer — steals card data at a terminal', adversary: 'Skimmer operator (unknown)' },

  // ── Mostly benign / ambient ─────────────────────────────────────────────────
  IBEACON: { cls: DEVICE_CLASS.BEACON, technique: null, capability: 'BLE beacon — usually retail/commercial proximity', adversary: 'Venue / app (commercial)' },
  UNKNOWN: { cls: DEVICE_CLASS.UNKNOWN, technique: null, capability: 'Unclassified radio emitter', adversary: 'Unknown' },
});

const DEFAULT_TTP = TYPE_TTP.UNKNOWN;

/** Normalise a detection type string to a TYPE_TTP key. */
function keyOf(type) {
  return String(type || 'UNKNOWN').toUpperCase().trim();
}

/**
 * The analyst reading of one detection type (case-insensitive).
 * @returns {{cls, capability, adversary, technique:({id,name,tacticId,tacticName}|null), techniqueUrl:(string|null), note:string}}
 */
export function spiderSenseTtp(type) {
  const m = TYPE_TTP[keyOf(type)] || DEFAULT_TTP;
  const technique = m.technique ? TECHNIQUES[m.technique] || null : null;
  return {
    cls: m.cls,
    capability: m.capability,
    adversary: m.adversary,
    technique,
    techniqueUrl: technique ? techniqueUrl(technique.id) : null,
    // The honest caveat the view should surface for the non-attack classes.
    note: technique
      ? ''
      : m.cls === DEVICE_CLASS.UNKNOWN
        ? 'Unclassified — no ATT&CK mapping.'
        : 'Physical/RF surveillance — outside enterprise ATT&CK; shown without a technique on purpose.',
  };
}

/** True when a detection type is an active attack on the local network. */
export function isAttackType(type) {
  return (TYPE_TTP[keyOf(type)] || DEFAULT_TTP).cls === DEVICE_CLASS.ATTACK;
}

/** Infrastructure string from what the sensor actually observed — MAC + vendor. */
function infraOf(det) {
  const mac = det && det.mac ? String(det.mac).toUpperCase() : '';
  const vendor = det && det.vendor ? String(det.vendor) : '';
  if (mac && vendor) return `${mac} · ${vendor}`;
  if (mac) return mac;
  if (vendor) return `${vendor} (MAC unseen)`;
  return 'Unknown radio';
}

/**
 * The Diamond Model reading of one Spider Sense detection. Mirrors
 * diamond.buildDiamond's shape so the same renderer draws it, but keyed on a
 * detection (type/mac/vendor) rather than a map point. The VICTIM vertex is the
 * sensor's local airspace — honest about what is on the receiving end.
 * @returns {{adversary, capability, technique:(object|null), techniqueUrl:(string|null), infrastructure, victim, cls, note}}
 */
export function buildDetectionDiamond(det, { sensor = 'Spider Sense (local airspace)' } = {}) {
  const d = det || {};
  const ttp = spiderSenseTtp(d.type);
  return {
    adversary: ttp.adversary,
    capability: ttp.capability,
    technique: ttp.technique,
    techniqueUrl: ttp.techniqueUrl,
    infrastructure: infraOf(d),
    victim: sensor,
    cls: ttp.cls,
    note: ttp.note,
  };
}

/** Confidence char (H/M/L) → the 0–100 the knowledge graph edges expect. */
function confPct(conf) {
  return { H: 90, M: 60, L: 30 }[String(conf || '').toUpperCase().charAt(0)] ?? null;
}

/**
 * Convert Spider Sense detections into canonical knowledge-graph events so they
 * flow through buildKnowledgeGraph as a "Spider Sense" sensor. Only ATTACK-class
 * detections carry an ATT&CK technique — surveillance/tracker/skimmer devices do
 * not create technique nodes, because they are not enterprise ATT&CK adversary
 * actions. We emit NO adversary (we don't know who), so the graph never invents
 * an actor node from a MAC.
 * @returns {Array<{technique:{id,name}, source:'Spider Sense', confidence:(number|null), reason:string}>}
 */
export function detectionsToKgEvents(detections = []) {
  const events = [];
  for (const d of detections || []) {
    if (!d || !isAttackType(d.type)) continue;
    const ttp = spiderSenseTtp(d.type);
    if (!ttp.technique) continue; // defensive — ATTACK class always has one
    events.push({
      technique: { id: ttp.technique.id, name: ttp.technique.name },
      source: 'Spider Sense',
      confidence: confPct(d.conf),
      reason: `Spider Sense RF detection: ${ttp.capability} (${infraOf(d)})`,
    });
  }
  return events;
}

/**
 * Roll detections up for the view/console: counts per class, the distinct ATT&CK
 * techniques seen (attack class only), and whether any active attack is present.
 * @returns {{total, byClass:Record<string,number>, techniques:Array<{id,name,count}>, hasAttack:boolean}}
 */
export function summarizeDetectionTtps(detections = []) {
  const byClass = {};
  const techMap = new Map();
  let hasAttack = false;
  for (const d of detections || []) {
    if (!d) continue;
    const ttp = spiderSenseTtp(d.type);
    byClass[ttp.cls] = (byClass[ttp.cls] || 0) + 1;
    if (ttp.cls === DEVICE_CLASS.ATTACK) hasAttack = true;
    if (ttp.technique) {
      const cur = techMap.get(ttp.technique.id) || { id: ttp.technique.id, name: ttp.technique.name, count: 0 };
      cur.count += 1;
      techMap.set(ttp.technique.id, cur);
    }
  }
  return {
    total: (detections || []).filter(Boolean).length,
    byClass,
    techniques: [...techMap.values()].sort((a, b) => b.count - a.count),
    hasAttack,
  };
}
