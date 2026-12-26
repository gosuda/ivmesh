(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.IVMeshClothoid = factory();
  }
}(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  var HALF_PI = Math.PI * 0.5;
  var T_MAX = Math.SQRT1_2; // 1 / sqrt(2): exact pi/4 turn per half -> pi/2 corner

  // 8-point Gauss-Legendre quadrature nodes and weights on [-1, 1].
  var GL8_X = [
    -0.9602898564975363,
    -0.7966664774136267,
    -0.5255324099163290,
    -0.1834346424956498,
    0.1834346424956498,
    0.5255324099163290,
    0.7966664774136267,
    0.9602898564975363
  ];

  var GL8_W = [
    0.1012285362903763,
    0.2223810344533745,
    0.3137066458778873,
    0.3626837833783620,
    0.3626837833783620,
    0.3137066458778873,
    0.2223810344533745,
    0.1012285362903763
  ];

  /**
   * Computes Fresnel integrals C(t) and S(t) via composite 8-point Gauss-Legendre
   * numerical quadrature:
   *   C(t) = integral_0^t cos((pi/2) * u^2) du
   *   S(t) = integral_0^t sin((pi/2) * u^2) du
   */
  function fresnelCS(t, panels) {
    if (t === 0) {
      return { c: 0, s: 0 };
    }
    var sign = t < 0 ? -1 : 1;
    var absT = Math.abs(t);
    var nPanels = panels || Math.max(4, Math.ceil(absT * 4));
    var h = absT / nPanels;
    var halfH = h * 0.5;
    var sumC = 0;
    var sumS = 0;

    for (var p = 0; p < nPanels; p++) {
      var mid = (p + 0.5) * h;
      for (var i = 0; i < 8; i++) {
        var u = mid + halfH * GL8_X[i];
        var phase = HALF_PI * u * u;
        var w = GL8_W[i];
        sumC += w * Math.cos(phase);
        sumS += w * Math.sin(phase);
      }
    }
    return {
      c: sign * halfH * sumC,
      s: sign * halfH * sumS
    };
  }

  function fresnelC(t) {
    return fresnelCS(t).c;
  }

  function fresnelS(t) {
    return fresnelCS(t).s;
  }

  var MAX_CS = fresnelCS(T_MAX, 8);
  var UNIT_REACH = MAX_CS.c + MAX_CS.s;

  var cornerCache = Object.create(null);

  /**
   * Samples a symmetric G2-continuous twin-Clothoid 90-degree corner in unit local
   * coordinates (u in [-1, 0], v in [0, 1]), ramping curvature linearly from 0 at
   * the incoming straight edge to peak at the 45-degree apex and back to 0.
   * Returns (2 * samplesPerHalf + 1) discrete points (default 25 points per corner).
   */
  function sampleTwinClothoidCorner(samplesPerHalf) {
    var m = Math.max(12, samplesPerHalf || 12);
    if (cornerCache[m]) {
      return cornerCache[m];
    }
    var pts = [];
    var k;
    var t;
    var cs;
    for (k = 0; k <= m; k++) {
      t = T_MAX * (k / m);
      cs = fresnelCS(t, 6);
      pts.push({
        u: -1 + (cs.c / UNIT_REACH),
        v: cs.s / UNIT_REACH
      });
    }
    for (k = m - 1; k >= 0; k--) {
      t = T_MAX * (k / m);
      cs = fresnelCS(t, 6);
      pts.push({
        u: -(cs.s / UNIT_REACH),
        v: 1 - (cs.c / UNIT_REACH)
      });
    }
    cornerCache[m] = pts;
    return pts;
  }

  /**
   * Generates clockwise pixel coordinates for a closed rectangle whose 4 corners
   * are G2 twin-Clothoid Euler spirals sampled from the Fresnel integrals.
   * Default produces 4 * 25 = 100 discrete vertices.
   */
  function clothoidRectPoints(width, height, reachPx, samplesPerHalf) {
    var w = Math.max(0, width);
    var h = Math.max(0, height);
    var L = Math.max(0, Math.min(reachPx, w * 0.5, h * 0.5));
    var corner = sampleTwinClothoidCorner(samplesPerHalf || 12);
    var out = [];
    var i;
    var pt;

    // Top-right corner at (w, 0)
    for (i = 0; i < corner.length; i++) {
      pt = corner[i];
      out.push({ x: w + L * pt.u, y: L * pt.v });
    }
    // Bottom-right corner at (w, h)
    for (i = 0; i < corner.length; i++) {
      pt = corner[i];
      out.push({ x: w - L * pt.v, y: h + L * pt.u });
    }
    // Bottom-left corner at (0, h)
    for (i = 0; i < corner.length; i++) {
      pt = corner[i];
      out.push({ x: -L * pt.u, y: h - L * pt.v });
    }
    // Top-left corner at (0, 0)
    for (i = 0; i < corner.length; i++) {
      pt = corner[i];
      out.push({ x: L * pt.v, y: -L * pt.u });
    }
    return out;
  }

  function formatClipPolygon(points) {
    var parts = new Array(points.length);
    for (var i = 0; i < points.length; i++) {
      parts[i] = points[i].x.toFixed(2) + 'px ' + points[i].y.toFixed(2) + 'px';
    }
    return 'polygon(' + parts.join(', ') + ')';
  }

  function clothoidClipPath(width, height, reachPx, samplesPerHalf) {
    if (width <= 0 || height <= 0) {
      return '';
    }
    return formatClipPolygon(clothoidRectPoints(width, height, reachPx, samplesPerHalf));
  }

  function clothoidSvgPoints(x, y, width, height, reachPx, samplesPerHalf) {
    var pts = clothoidRectPoints(width, height, reachPx, samplesPerHalf);
    var parts = new Array(pts.length);
    for (var i = 0; i < pts.length; i++) {
      parts[i] = (x + pts[i].x).toFixed(2) + ',' + (y + pts[i].y).toFixed(2);
    }
    return parts.join(' ');
  }

  /**
   * Generates a 180-degree Fresnel Clothoid arch polyline from (x0, baseY) up to
   * apex height archH and down to (x1, baseY), using two mirrored 90-degree
   * twin-Clothoid corners joined smoothly at the top.
   */
  function clothoidArchSvgPoints(x0, x1, baseY, topY, samplesPerHalf) {
    var halfW = (x1 - x0) * 0.5;
    var archH = baseY - topY;
    var L = Math.min(halfW, archH);
    var corner = sampleTwinClothoidCorner(samplesPerHalf || 12);
    var pts = [];
    var i;
    var pt;

    pts.push({ x: x0, y: baseY });
    // Left top corner turning from up (0, -1) to right (+1, 0)
    for (i = 0; i < corner.length; i++) {
      pt = corner[i];
      pts.push({ x: x0 + L * pt.v, y: topY - L * pt.u });
    }
    // Right top corner turning from right (+1, 0) to down (0, +1)
    for (i = 0; i < corner.length; i++) {
      pt = corner[i];
      pts.push({ x: x1 + L * pt.u, y: topY + L * pt.v });
    }
    pts.push({ x: x1, y: baseY });

    var parts = new Array(pts.length);
    for (i = 0; i < pts.length; i++) {
      parts[i] = pts[i].x.toFixed(2) + ',' + pts[i].y.toFixed(2);
    }
    return parts.join(' ');
  }

  /**
   * Generates a closed Fresnel-Clothoid eye/lens polygon centered at (cx, cy)
   * with half-axes (rx, ry), using 4 mirrored Fresnel integral branches.
   */
  function clothoidEyeSvgPoints(cx, cy, rx, ry, samplesPerQuad) {
    var m = Math.max(12, samplesPerQuad || 12);
    var cMax = MAX_CS.c;
    var sMax = MAX_CS.s;
    var pts = [];
    var k;
    var t;
    var cs;
    var nx;
    var ny;

    // Top-right: (cx, cy - ry) -> (cx + rx, cy)
    for (k = 0; k <= m; k++) {
      t = T_MAX * (k / m);
      cs = fresnelCS(t, 6);
      nx = cs.c / cMax;
      ny = 1 - (cs.s / sMax);
      pts.push({ x: cx + rx * nx, y: cy - ry * ny });
    }
    // Bottom-right: (cx + rx, cy) -> (cx, cy + ry)
    for (k = m - 1; k >= 0; k--) {
      t = T_MAX * (k / m);
      cs = fresnelCS(t, 6);
      nx = cs.c / cMax;
      ny = 1 - (cs.s / sMax);
      pts.push({ x: cx + rx * nx, y: cy + ry * ny });
    }
    // Bottom-left: (cx, cy + ry) -> (cx - rx, cy)
    for (k = 1; k <= m; k++) {
      t = T_MAX * (k / m);
      cs = fresnelCS(t, 6);
      nx = cs.c / cMax;
      ny = 1 - (cs.s / sMax);
      pts.push({ x: cx - rx * nx, y: cy + ry * ny });
    }
    // Top-left: (cx - rx, cy) -> (cx, cy - ry)
    for (k = m - 1; k >= 1; k--) {
      t = T_MAX * (k / m);
      cs = fresnelCS(t, 6);
      nx = cs.c / cMax;
      ny = 1 - (cs.s / sMax);
      pts.push({ x: cx - rx * nx, y: cy - ry * ny });
    }

    var parts = new Array(pts.length);
    for (k = 0; k < pts.length; k++) {
      parts[k] = pts[k].x.toFixed(2) + ',' + pts[k].y.toFixed(2);
    }
    return parts.join(' ');
  }

  /**
   * Applies exact pixel-space Fresnel Clothoid clip-path polygons to every
   * [data-clothoid] element and keeps them exact on resize.
   */
  function applyElement(el) {
    var rect = el.getBoundingClientRect();
    if (!rect || rect.width <= 0 || rect.height <= 0) {
      return;
    }
    var reach = parseFloat(el.getAttribute('data-clothoid'));
    if (!(reach >= 0)) {
      reach = 16;
    }
    var samples = parseInt(el.getAttribute('data-clothoid-samples'), 10);
    if (!(samples >= 12)) {
      samples = 12;
    }
    el.style.clipPath = clothoidClipPath(rect.width, rect.height, reach, samples);
  }

  function hydrateSvgGeometry(rootEl) {
    var scope = rootEl || document;
    var rectPolys = scope.querySelectorAll('polygon[data-clothoid-rect]');
    rectPolys.forEach(function (poly) {
      var spec = poly.getAttribute('data-clothoid-rect').split(',');
      if (spec.length < 5) return;
      var x = parseFloat(spec[0]);
      var y = parseFloat(spec[1]);
      var w = parseFloat(spec[2]);
      var h = parseFloat(spec[3]);
      var r = parseFloat(spec[4]);
      poly.setAttribute('points', clothoidSvgPoints(x, y, w, h, r, 12));
    });

    var archLines = scope.querySelectorAll('polyline[data-clothoid-arch]');
    archLines.forEach(function (line) {
      var spec = line.getAttribute('data-clothoid-arch').split(',');
      if (spec.length < 4) return;
      var x0 = parseFloat(spec[0]);
      var x1 = parseFloat(spec[1]);
      var baseY = parseFloat(spec[2]);
      var topY = parseFloat(spec[3]);
      line.setAttribute('points', clothoidArchSvgPoints(x0, x1, baseY, topY, 12));
    });

    var eyePolys = scope.querySelectorAll('polygon[data-clothoid-eye]');
    eyePolys.forEach(function (poly) {
      var spec = poly.getAttribute('data-clothoid-eye').split(',');
      if (spec.length < 4) return;
      var cx = parseFloat(spec[0]);
      var cy = parseFloat(spec[1]);
      var rx = parseFloat(spec[2]);
      var ry = parseFloat(spec[3]);
      poly.setAttribute('points', clothoidEyeSvgPoints(cx, cy, rx, ry, 12));
    });
  }

  function observeClothoidElements(rootEl) {
    var scope = rootEl || document;
    hydrateSvgGeometry(scope);

    var elements = Array.prototype.slice.call(scope.querySelectorAll('[data-clothoid]'));
    elements.forEach(applyElement);

    if (typeof ResizeObserver === 'function') {
      var ro = new ResizeObserver(function (entries) {
        for (var i = 0; i < entries.length; i++) {
          applyElement(entries[i].target);
        }
      });
      elements.forEach(function (el) {
        ro.observe(el);
      });
      return ro;
    }

    window.addEventListener('resize', function () {
      elements.forEach(applyElement);
    });
    return null;
  }

  return {
    T_MAX: T_MAX,
    UNIT_REACH: UNIT_REACH,
    fresnelCS: fresnelCS,
    fresnelC: fresnelC,
    fresnelS: fresnelS,
    sampleTwinClothoidCorner: sampleTwinClothoidCorner,
    clothoidRectPoints: clothoidRectPoints,
    clothoidClipPath: clothoidClipPath,
    clothoidSvgPoints: clothoidSvgPoints,
    clothoidArchSvgPoints: clothoidArchSvgPoints,
    clothoidEyeSvgPoints: clothoidEyeSvgPoints,
    applyElement: applyElement,
    hydrateSvgGeometry: hydrateSvgGeometry,
    observeClothoidElements: observeClothoidElements
  };
}));
