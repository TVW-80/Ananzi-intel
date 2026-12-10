import * as Cesium from 'cesium';

/**
 * Open on the whole world with a gentle cinematic settle. F.A.N.G.S is a global
 * view — it shows everything, everywhere — so it starts on the full globe rather
 * than diving into any one city. Centered on the Atlantic so the Americas,
 * Europe and Africa are all in frame at once.
 * @returns {Function} Cancels the pending or active startup flight.
 */
export function flyToWorld(viewer) {
  // Far enough to see the whole Earth.
  viewer.camera.setView({
    destination: Cesium.Cartesian3.fromDegrees(-40, 20, 34_000_000),
    orientation: {
      heading: Cesium.Math.toRadians(0),
      pitch: Cesium.Math.toRadians(-90),
      roll: 0.0,
    },
  });

  // Gentle pull-in that keeps the whole globe in view.
  const timer = setTimeout(() => {
    if (viewer.isDestroyed()) return;
    viewer.camera.flyTo({
      destination: Cesium.Cartesian3.fromDegrees(-40, 20, 24_000_000),
      orientation: {
        heading: Cesium.Math.toRadians(0),
        pitch: Cesium.Math.toRadians(-90),
        roll: 0.0,
      },
      duration: 3.0,
      easingFunction: Cesium.EasingFunction.CUBIC_IN_OUT,
    });
  }, 400);
  return () => {
    clearTimeout(timer);
    if (!viewer.isDestroyed()) viewer.camera.cancelFlight();
  };
}
