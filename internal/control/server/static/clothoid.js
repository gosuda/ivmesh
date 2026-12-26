(function (root, factory) {
  if (typeof module === "object" && module.exports) {
    module.exports = factory();
  } else {
    root.IVMeshClothoid = factory();
  }
}(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  // 8-point Gauss-Legendre quadrature nodes and weights on [-1, 1].
  const GL_NODES = [
    -0.9602898564975363,
    -0.7966664774136267,
    -0.5255324099163290,
    -0.1834346424956498,
    0.1834346424956498,
    0.5255324099163290,
    0.7966664774136267,
    0.9602898564975363
  ];
  const GL_WEIGHTS = [
    0.10122853629037626,
    0.22238103445337447,
    0.3137066458778873,
    0.3626837833783620,
    0.3626837833783620,
    0.3137066458778873,
    0.22238103445337447,
    0.10122853629037626
  ];

  const HALF_PI = Math.PI * 0.5;
  // Peak parameter t_max = 1 / sqrt(2) yields tangent turn pi/4 per half-clothoid (pi/2 total).
  const T_MAX = Math.SQRT1_2;
  const DEFAULT_CORNER_SAMPLES = 28;

  /**
   * Evaluates the non-elementary transcendental Fresnel integrals:
   *   C(t) = integral[0..t] cos((pi/2) * u^2) du
   *   S(t) = integral[0..t] sin((pi/2) * u^2) du
   * using composite 8-point Gauss-Legendre quadrature.
   */
  function fresnelCS(t, subintervals) {
    if (t === 0) {
      return { c: 0, s: 0 };
    }
    const sign = t < 0 ? -1 : 1;
    const absT = Math.abs(t);
    const nSub = subintervals || 4;
    const h = absT / nSub;
    let sumC = 0;
    let sumS = 0;
    for (let seg = 0; seg < nSub; seg++) {
      const a = seg * h;
      const mid = a + h * 0.5;
      const halfH = h * 0.5;
      for (let k = 0; k < 8; k++) {
        const u = mid + halfH * GL_NODES[k];
        const angle = HALF_PI * u * u;
        const w = GL_WEIGHTS[k];
        sumC += w * Math.cos(angle);
        sumS += w * Math.sin(angle);
      }
    }
    const scale = sign * (h * 0.5);
    return { c: sumC * scale, s: sumS * scale };
  }

  const cornerCache = Object.create(null);

  /**
   * Builds a normalized G2-continuous symmetric twin-Clothoid 90-degree corner
   * turning from (0, 0) along +x to (1, 1) along +y with curvature ramping
   * linearly 0 -> kappa_max -> 0.
   */
  function getUnitCorner(samplesPerCorner) {
    const n = Math.max(24, (samplesPerCorner || DEFAULT_CORNER_SAMPLES) & ~1);
    if (cornerCache[n]) {
      return cornerCache[n];
    }
    const half = n / 2;
    const apex = fresnelCS(T_MAX, 4);
    const span = apex.c + apex.s;
    const pts = new Array(n + 1);

    for (let i = 0; i <= half; i++) {
      const t = T_MAX * (i / half);
      const val = fresnelCS(t, 4);
      pts[i] = { u: val.c / span, v: val.s / span };
    }
    for (let i = 1; i <= half; i++) {
      const t = T_MAX * ((half - i) / half);
      const val = fresnelCS(t, 4);
      pts[half + i] = { u: 1 - val.s / span, v: 1 - val.c / span };
    }
    cornerCache[n] = pts;
    return pts;
  }

  /**
   * Samples a closed Euler-spiral Clothoid rectangle contour in exact pixel coordinates.
   * Returns 4 * (samplesPerCorner + 1) vertices (>= 100 points for default 28).
   */
  function sampleClothoidRect(width, height, radius, samplesPerCorner) {
    const w = Math.max(0, Number(width) || 0);
    const h = Math.max(0, Number(height) || 0);
    const r = Math.max(0, Math.min(Number(radius) || 0, w * 0.5, h * 0.5));
    const unit = getUnitCorner(samplesPerCorner);
    const len = unit.length;
    const out = new Array(len * 4);
    let idx = 0;

    // Top-right corner: (w - r, 0) -> (w, r)
    for (let i = 0; i < len; i++) {
      out[idx++] = { x: w - r + r * unit[i].u, y: r * unit[i].v };
    }
    // Bottom-right corner: (w, h - r) -> (w - r, h)
    for (let i = 0; i < len; i++) {
      out[idx++] = { x: w - r * unit[i].v, y: h - r + r * unit[i].u };
    }
    // Bottom-left corner: (r, h) -> (0, h - r)
    for (let i = 0; i < len; i++) {
      out[idx++] = { x: r - r * unit[i].u, y: h - r * unit[i].v };
    }
    // Top-left corner: (0, r) -> (r, 0)
    for (let i = 0; i < len; i++) {
      out[idx++] = { x: r * unit[i].v, y: r - r * unit[i].u };
    }
    return out;
  }

  function buildClothoidPolygonCSS(width, height, radius, samplesPerCorner) {
    const pts = sampleClothoidRect(width, height, radius, samplesPerCorner);
    const parts = new Array(pts.length);
    for (let i = 0; i < pts.length; i++) {
      parts[i] = pts[i].x.toFixed(2) + "px " + pts[i].y.toFixed(2) + "px";
    }
    return "polygon(" + parts.join(", ") + ")";
  }

  function buildClothoidSVGPoints(x0, y0, width, height, radius, samplesPerCorner) {
    const pts = sampleClothoidRect(width, height, radius, samplesPerCorner);
    const parts = new Array(pts.length);
    for (let i = 0; i < pts.length; i++) {
      parts[i] = (x0 + pts[i].x).toFixed(2) + "," + (y0 + pts[i].y).toFixed(2);
    }
    return parts.join(" ");
  }

  function applyElement(el) {
    if (!el || typeof el.getBoundingClientRect !== "function") {
      return;
    }
    const radiusAttr = parseFloat(el.getAttribute("data-clothoid"));
    if (!(radiusAttr > 0)) {
      return;
    }
    const rect = el.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) {
      return;
    }
    const samplesAttr = parseInt(el.getAttribute("data-clothoid-samples") || "", 10);
    const samples = samplesAttr >= 24 ? samplesAttr : DEFAULT_CORNER_SAMPLES;
    el.style.clipPath = buildClothoidPolygonCSS(rect.width, rect.height, radiusAttr, samples);
  }

  function applySVGPolygons(rootNode) {
    const scope = rootNode || document;
    scope.querySelectorAll("[data-clothoid-svg]").forEach(function (poly) {
      const x = parseFloat(poly.getAttribute("data-x") || "0");
      const y = parseFloat(poly.getAttribute("data-y") || "0");
      const w = parseFloat(poly.getAttribute("data-w") || "24");
      const h = parseFloat(poly.getAttribute("data-h") || "24");
      const r = parseFloat(poly.getAttribute("data-r") || "6");
      poly.setAttribute("points", buildClothoidSVGPoints(x, y, w, h, r, 24));
    });
  }

  function initClothoidObserver() {
    if (typeof document === "undefined" || typeof window === "undefined") {
      return null;
    }
    const pending = new Set();
    let rafId = 0;

    function flush() {
      rafId = 0;
      pending.forEach(function (el) {
        applyElement(el);
      });
      pending.clear();
    }

    function schedule(el) {
      if (!el) return;
      pending.add(el);
      if (!rafId) {
        rafId = window.requestAnimationFrame(flush);
      }
    }

    const ro = typeof ResizeObserver !== "undefined"
      ? new ResizeObserver(function (entries) {
          for (let i = 0; i < entries.length; i++) {
            schedule(entries[i].target);
          }
        })
      : null;

    const observed = new WeakSet();

    function registerNode(node) {
      if (!node || node.nodeType !== 1) return;
      if (node.hasAttribute("data-clothoid") && !observed.has(node)) {
        observed.add(node);
        if (ro) ro.observe(node);
        applyElement(node);
      }
      if (node.querySelectorAll) {
        node.querySelectorAll("[data-clothoid]").forEach(function (el) {
          if (!observed.has(el)) {
            observed.add(el);
            if (ro) ro.observe(el);
            applyElement(el);
          }
        });
      }
    }

    registerNode(document.body);
    applySVGPolygons(document);

    if (typeof MutationObserver !== "undefined") {
      const mo = new MutationObserver(function (mutations) {
        for (let i = 0; i < mutations.length; i++) {
          const added = mutations[i].addedNodes;
          for (let j = 0; j < added.length; j++) {
            registerNode(added[j]);
          }
        }
      });
      mo.observe(document.body, { childList: true, subtree: true });
    }

    window.addEventListener("resize", function () {
      document.querySelectorAll("[data-clothoid]").forEach(schedule);
    });

    return {
      refreshAll: function () {
        document.querySelectorAll("[data-clothoid]").forEach(applyElement);
        applySVGPolygons(document);
      }
    };
  }

  return {
    T_MAX: T_MAX,
    DEFAULT_CORNER_SAMPLES: DEFAULT_CORNER_SAMPLES,
    fresnelCS: fresnelCS,
    getUnitCorner: getUnitCorner,
    sampleClothoidRect: sampleClothoidRect,
    buildClothoidPolygonCSS: buildClothoidPolygonCSS,
    buildClothoidSVGPoints: buildClothoidSVGPoints,
    applyElement: applyElement,
    applySVGPolygons: applySVGPolygons,
    initClothoidObserver: initClothoidObserver
  };
}));
