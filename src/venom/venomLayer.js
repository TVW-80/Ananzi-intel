/**
 * V.E.N.O.M globe layer: the attacker's-eye view, a peer of FANGS (not inside it).
 * Data: the `globe` block of GET /api/venom/arsenal (server/providers/venom/globe.js).
 *
 *   crimson reticle, beaconing          malware C2 server cluster (public trackers)
 *   rotating diamond reticle, acid core red-team framework C2 (Cobalt Strike, Sliver…)
 *   fang burst + shockwaves             attacker origin firing CVEs at the honeypots.
 *                                       Origin only: the feed doesn't say which
 *                                       sensor was hit, so no arc to a made-up victim.
 *   falling venom drop + impact ring    a CVE that gained a public weapon in the last
 *                                       14 days, at the vendor's home country
 *
 * Every icon opens the shared Cyber popover. Its own HUD opens the ARSENAL console.
 * Passive: nothing here contacts any of these servers.
 */
import * as Cesium from 'cesium';
import {
  registerPickOwner,
  unregisterPickOwner,
} from '../data/pickRegistry.js';
import {
  governorRequestRender,
  holdContinuousRender,
  releaseContinuousRender,
} from '../renderGovernor.js';
import {
  POINT_LIFT_M,
  hidePopover,
  attachThreatClick,
  detachThreatClick,
  forgetThreatPoint,
  registerThreatPoint,
} from '../anansi/threatLayers.js';
import { ARSENAL_URL } from './arsenalModel.js';
import { createArsenalConsole } from './arsenalConsole.js';
import { createVenomHud } from './venomHud.js';
import { VENOM_COLORS, venomBillboard } from './venomIcons.js';
import {
  VENOM_LAYER,
  beaconPeriodMs,
  c2IconSize,
  c2Popup,
  c2Sublayer,
  dropPopup,
  strikeIntensity,
  strikePopup,
} from './venomGlobeModel.js';

const ID_PREFIX = 'venom:';
const RENDER_HOLD = 'venom-arsenal';
const LABEL_LIMIT = 6;
const DROP_HEIGHT_M = 900_000; // the streak falls from orbit-ish height
const now = () => performance.now();
const phaseOf = (period, offset) => (((now() / period + offset) % 1) + 1) % 1;

export function createVenomLayer({
  overlayHost,
  fetchImpl = (...a) => globalThis.fetch(...a),
  doc = globalThis.document,
} = {}) {
  const def = VENOM_LAYER;
  let _viewer = null;
  let _ds = null;
  let _enabled = false;
  let _request = null;
  let _count = 0;
  let _lastUpdate = null;
  let _lastError = null;
  let _hud = null;
  let _console = null;
  const overlayId = `venom-${def.id}`;
  const ownedIds = new Set();
  /** sub-layer id → entities, so a HUD switch can hide a whole kind at once */
  const groups = new Map();
  let toggles = { c2: true, frameworks: true, strikes: true, drops: true };
  let _labels = [];

  const crimson = Cesium.Color.fromCssColorString(VENOM_COLORS.crimson);
  const acid = Cesium.Color.fromCssColorString(VENOM_COLORS.acid);
  const amber = Cesium.Color.fromCssColorString(VENOM_COLORS.amber);

  function add(sub, entity) {
    const e = _ds.entities.add({ ...entity, show: toggles[sub] !== false });
    if (!groups.has(sub)) groups.set(sub, []);
    groups.get(sub).push(e);
    return e;
  }

  function clickable(ids, popup) {
    for (const id of ids) {
      ownedIds.add(id);
      registerThreatPoint(id, def, popup);
    }
  }

  function clearAll() {
    for (const id of ownedIds) forgetThreatPoint(id);
    ownedIds.clear();
    groups.clear();
    _ds?.entities.removeAll();
  }

  function setSublayer(id, on) {
    toggles = { ...toggles, [id]: on };
    for (const e of groups.get(id) || []) e.show = on;
    setLabels(_labels);
    governorRequestRender(`venom:${def.id}`);
  }

  /** A pulsing ring: grows from `from` to `to` px and fades, once per period. */
  function ring({ id, sub, position, color, from, to, period, offset }) {
    return add(sub, {
      id,
      position,
      point: {
        pixelSize: new Cesium.CallbackProperty(
          () => from + (to - from) * phaseOf(period, offset),
          false,
        ),
        color: Cesium.Color.TRANSPARENT,
        outlineColor: new Cesium.CallbackProperty(
          () => color.withAlpha(0.85 * (1 - phaseOf(period, offset))),
          false,
        ),
        outlineWidth: 2,
      },
    });
  }

  // ── C2 nodes: beaconing reticles ──────────────────────────────────────────
  function addC2(node, i) {
    const sub = c2Sublayer(node);
    const framework = sub === 'frameworks';
    const position = Cesium.Cartesian3.fromDegrees(
      node.lon,
      node.lat,
      POINT_LIFT_M.world,
    );
    const size = c2IconSize(node);
    const period = beaconPeriodMs(node);
    const offset = (i * 0.173) % 1;
    const iconId = `${ID_PREFIX}c2:${node.id}`;
    const ringId = `${ID_PREFIX}c2:beacon:${node.id}`;
    ring({
      id: ringId,
      sub,
      position,
      color: framework ? acid : crimson,
      from: size * 0.55,
      to: size * 1.5,
      period,
      offset,
    });
    const billboard = venomBillboard(
      Cesium,
      framework ? 'framework' : 'reticle',
      { size },
    );
    // Frameworks slowly rotate, like a reticle hunting for a lock.
    if (framework)
      billboard.rotation = new Cesium.CallbackProperty(
        () => (now() / 2600 + offset) % (Math.PI * 2),
        false,
      );
    add(sub, { id: iconId, position, billboard });
    clickable([iconId, ringId], c2Popup(node));
    return {
      id: node.id,
      sub,
      position,
      title: `${framework ? '◆' : '⌖'} ${node.family}`,
      accent: framework ? VENOM_COLORS.acid : VENOM_COLORS.crimson,
      priority: node.servers + node.sensorOverlap * 50,
    };
  }

  // ── strikes: fang burst at the origin, double shockwave, no arc ───────────
  function addStrike(strike, i, maxShooters) {
    const w = strikeIntensity(strike, maxShooters);
    const position = Cesium.Cartesian3.fromDegrees(
      strike.lon,
      strike.lat,
      POINT_LIFT_M.world,
    );
    const size = 22 + w * 16;
    const period = 2600 - w * 1000;
    const offset = (i * 0.211) % 1;
    const color = strike.kev ? crimson : amber;
    const ids = [
      `${ID_PREFIX}strike:${strike.id}`,
      `${ID_PREFIX}strike:wave1:${strike.id}`,
      `${ID_PREFIX}strike:wave2:${strike.id}`,
    ];
    ring({
      id: ids[1],
      sub: 'strikes',
      position,
      color,
      from: size * 0.5,
      to: size * 1.7,
      period,
      offset,
    });
    ring({
      id: ids[2],
      sub: 'strikes',
      position,
      color,
      from: size * 0.5,
      to: size * 1.7,
      period,
      offset: offset + 0.5,
    });
    const billboard = venomBillboard(Cesium, 'strike', {
      size,
      color: strike.kev ? VENOM_COLORS.crimson : VENOM_COLORS.amber,
    });
    // The bite: a quick snap bigger at the start of each wave, then settle.
    billboard.scale = new Cesium.CallbackProperty(() => {
      const p = phaseOf(period / 2, offset * 2);
      return 1 + 0.28 * Math.max(0, 1 - p * 5);
    }, false);
    add('strikes', { id: ids[0], position, billboard });
    clickable(ids, strikePopup(strike));
    return {
      id: strike.id,
      sub: 'strikes',
      position,
      title: `✶ ${strike.name}`,
      accent: VENOM_COLORS.amber,
      priority: strike.shooters * 10,
    };
  }

  // ── drops: a venom drop falls to the vendor's country and splashes ────────
  function addDrop(drop, i) {
    const ground = Cesium.Cartesian3.fromDegrees(
      drop.lon,
      drop.lat,
      POINT_LIFT_M.world,
    );
    const top = Cesium.Cartesian3.fromDegrees(
      drop.lon,
      drop.lat,
      POINT_LIFT_M.world + DROP_HEIGHT_M,
    );
    const period = 4200;
    const offset = (i * 0.29) % 1;
    const fall = 0.55; // share of the loop spent falling; the rest is splash
    const ids = [
      `${ID_PREFIX}drop:${drop.id}`,
      `${ID_PREFIX}drop:splash:${drop.id}`,
    ];
    // faint streak the drop runs down
    add('drops', {
      id: `${ID_PREFIX}drop:streak:${drop.id}`,
      polyline: {
        positions: [top, ground],
        width: 3,
        arcType: Cesium.ArcType.NONE,
        material: new Cesium.PolylineGlowMaterialProperty({
          glowPower: 0.25,
          color: acid.withAlpha(0.35),
        }),
      },
    });
    // the falling droplet
    const scratch = new Cesium.Cartesian3();
    add('drops', {
      id: `${ID_PREFIX}drop:head:${drop.id}`,
      position: new Cesium.CallbackPositionProperty((time, result) => {
        const p = Math.min(1, phaseOf(period, offset) / fall);
        return Cesium.Cartesian3.lerp(top, ground, p * p, result || scratch); // accelerates as it falls
      }, false),
      point: {
        pixelSize: 7,
        color: new Cesium.CallbackProperty(
          () => acid.withAlpha(phaseOf(period, offset) < fall ? 0.95 : 0),
          false,
        ),
        outlineColor: Cesium.Color.fromCssColorString(VENOM_COLORS.void),
        outlineWidth: 1.5,
      },
    });
    // splash ring after impact
    add('drops', {
      id: ids[1],
      position: ground,
      point: {
        pixelSize: new Cesium.CallbackProperty(() => {
          const p = phaseOf(period, offset);
          return p < fall ? 0 : 8 + 26 * ((p - fall) / (1 - fall));
        }, false),
        color: Cesium.Color.TRANSPARENT,
        outlineColor: new Cesium.CallbackProperty(() => {
          const p = phaseOf(period, offset);
          return acid.withAlpha(
            p < fall ? 0 : 0.9 * (1 - (p - fall) / (1 - fall)),
          );
        }, false),
        outlineWidth: 2.5,
      },
    });
    add('drops', {
      id: ids[0],
      position: ground,
      billboard: venomBillboard(Cesium, 'drop', { size: 26 }),
    });
    ownedIds.add(`${ID_PREFIX}drop:streak:${drop.id}`);
    clickable([...ids, `${ID_PREFIX}drop:streak:${drop.id}`], dropPopup(drop));
  }

  function setLabels(labels) {
    overlayHost?.setEntries(
      overlayId,
      labels
        .filter((l) => toggles[l.sub] !== false)
        .sort((a, b) => b.priority - a.priority)
        .slice(0, LABEL_LIMIT)
        .map(({ sub, ...l }) => ({
          ...l,
          variant: 'label',
          collisionGroup: 'ambient-label',
          paintLane: 'ambient-label',
          interactive: false,
          edgeFade: 'keyhole',
          horizonCull: true,
          terrainOcclusion: false,
          gapPx: 12,
          verticalOnly: true,
          placement: 'above',
        })),
      {
        cohortLimit: LABEL_LIMIT,
        collisionCapacity: LABEL_LIMIT,
        moving: false,
      },
    );
  }

  function draw(globe) {
    clearAll();
    const nodes = globe?.c2Nodes || [];
    const strikes = globe?.strikes || [];
    const drops = globe?.drops || [];
    const labels = [];
    nodes.forEach((n, i) => labels.push(addC2(n, i)));
    const maxShooters = Math.max(1, ...strikes.map((s) => s.shooters));
    strikes.forEach((s, i) => labels.push(addStrike(s, i, maxShooters)));
    drops.forEach(addDrop);
    _labels = labels;
    setLabels(labels);
    _count = nodes.length + strikes.length + drops.length;
  }

  function openArsenal() {
    if (!_console) return;
    hidePopover();
    if (_console.isOpen()) _console.close();
    else _console.open();
  }

  return {
    id: def.id,
    name: def.name,
    icon: def.icon,
    source: def.source,
    updateInterval: def.updateInterval,
    requiresKeyId: null,

    init(viewer) {
      _viewer = viewer;
      _ds = new Cesium.CustomDataSource(def.id);
      _ds.show = false;
      viewer.dataSources.add(_ds);
      overlayHost?.setVisible(overlayId, false);
    },

    enable(viewer) {
      _enabled = true;
      if (_ds) _ds.show = true;
      overlayHost?.setVisible(overlayId, true);
      registerPickOwner(
        def.id,
        (id) => ownedIds.has(String(id)) || String(id).startsWith(ID_PREFIX),
      );
      attachThreatClick(viewer || _viewer);
      _console = createArsenalConsole(doc, { fetchImpl });
      doc.body.append(_console.element);
      _hud = createVenomHud(doc, {
        onToggle: setSublayer,
        onOpenArsenal: openArsenal,
      });
      _hud.mount();
      holdContinuousRender(RENDER_HOLD);
    },

    disable() {
      _request?.abort();
      _request = null;
      _enabled = false;
      if (_ds) _ds.show = false;
      overlayHost?.clearSource(overlayId);
      overlayHost?.setVisible(overlayId, false);
      unregisterPickOwner(def.id);
      clearAll();
      detachThreatClick();
      _hud?.unmount();
      _hud = null;
      if (_console?.isOpen()) _console.close();
      _console?.element.remove?.();
      _console = null;
      releaseContinuousRender(RENDER_HOLD);
    },

    async update() {
      if (!_enabled || !_ds) return false;
      _request?.abort();
      const request = new AbortController();
      _request = request;
      try {
        const res = await fetchImpl(ARSENAL_URL, {
          signal: request.signal,
          cache: 'no-store',
        });
        if (!res.ok) throw new Error(`venom: HTTP ${res.status}`);
        const body = await res.json();
        if (request.signal.aborted || !_enabled) return false;
        draw(body.globe);
        _hud?.update(body.globe, {
          stale: body.status === 'stale',
          error: body.status === 'error' ? body.errors?.[0] || 'error' : null,
        });
        _lastUpdate = Date.now();
        _lastError = body.status === 'ok' ? null : body.errors?.[0] || null;
        governorRequestRender(`venom:${def.id}`);
        return true;
      } catch (e) {
        if (request.signal.aborted || !_enabled) return false;
        _lastError = e?.message || 'VENOM unavailable'; // i18n-ignore (layer stats, not UI copy)
        _hud?.update(null, { error: _lastError });
        return false;
      } finally {
        if (_request === request) _request = null;
      }
    },

    destroy(viewer = _viewer) {
      if (_enabled) this.disable();
      overlayHost?.clearSource(overlayId);
      if (_ds && viewer) viewer.dataSources.remove(_ds, true);
      _ds = null;
      _viewer = null;
    },

    getStats() {
      return { count: _count, lastUpdate: _lastUpdate, error: _lastError };
    },
  };
}
