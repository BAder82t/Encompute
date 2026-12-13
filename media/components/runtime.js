// Deterministic motion runtime. A scene is a pure function of time:
// render(t) sets every style from t alone, so any frame can be rendered in
// any order and the output is identical on every run.

export const clamp = (v, a = 0, b = 1) => Math.min(b, Math.max(a, v));
export const lerp = (a, b, p) => a + (b - a) * p;
/** Progress of t through [a, b], clamped to 0..1. */
export const seg = (t, a, b) => clamp((t - a) / (b - a));

export const ease = {
  linear: (p) => p,
  inOut: (p) => (p < 0.5 ? 4 * p * p * p : 1 - Math.pow(-2 * p + 2, 3) / 2),
  out: (p) => 1 - Math.pow(1 - p, 3),
  outQuint: (p) => 1 - Math.pow(1 - p, 5),
  outExpo: (p) => (p === 1 ? 1 : 1 - Math.pow(2, -10 * p)),
  in: (p) => p * p * p,
  inOutSine: (p) => -(Math.cos(Math.PI * p) - 1) / 2,
  outBack: (p) => { const c1 = 1.2, c3 = c1 + 1; return 1 + c3 * Math.pow(p - 1, 3) + c1 * Math.pow(p - 1, 2); },
};

/** Visibility window: fades in over [a, a+fi] and out over [b-fo, b]. */
export function win(t, a, b, fi = 0.45, fo = 0.45) {
  if (t < a || t > b) return 0;
  const i = fi > 0 ? ease.out(seg(t, a, a + fi)) : 1;
  const o = fo > 0 ? 1 - ease.in(seg(t, b - fo, b)) : 1;
  return Math.min(i, o);
}

/** Create an element from an HTML string. */
export function h(html) {
  const tpl = document.createElement("template");
  tpl.innerHTML = html.trim();
  return tpl.content.firstElementChild;
}

/** Create an SVG element. */
export function svg(tag, attrs = {}, parent) {
  const n = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
  if (parent) parent.appendChild(n);
  return n;
}

/** Set opacity and transform in one call. */
export function put(node, { o = 1, x = 0, y = 0, s = 1, r = 0, blur = 0 } = {}) {
  node.style.opacity = o.toFixed(4);
  node.style.transform = `translate(${x.toFixed(2)}px, ${y.toFixed(2)}px) scale(${s.toFixed(4)}) rotate(${r.toFixed(2)}deg)`;
  node.style.filter = blur > 0.05 ? `blur(${blur.toFixed(2)}px)` : "none";
  node.style.visibility = o <= 0.001 ? "hidden" : "visible";
}

/** Standard entrance: rise and fade in over [a, a+d]; optional exit at b. */
export function rise(node, t, a, d = 0.6, dist = 26, b = Infinity, fo = 0.4) {
  const p = ease.outQuint(seg(t, a, a + d));
  const q = b === Infinity ? 0 : ease.in(seg(t, b - fo, b));
  put(node, { o: p * (1 - q), y: (1 - p) * dist - q * 10, blur: (1 - p) * 6 });
}

/** Seeded PRNG (mulberry32), so particles land in the same place every run. */
export function rng(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/** Point along a cubic Bezier. */
export function bez(p0, p1, p2, p3, u) {
  const v = 1 - u;
  return [
    v * v * v * p0[0] + 3 * v * v * u * p1[0] + 3 * v * u * u * p2[0] + u * u * u * p3[0],
    v * v * v * p0[1] + 3 * v * v * u * p1[1] + 3 * v * u * u * p2[1] + u * u * u * p3[1],
  ];
}

/** Reveal text character by character (for typed values), deterministic. */
export function typed(full, p) {
  const n = Math.round(clamp(p) * full.length);
  return full.slice(0, n);
}

export const fmtBytes = (n) => {
  if (n >= 1e6) return `${(n / 1e6).toFixed(1)} MB`;
  if (n >= 1e3) return `${Math.round(n / 1e3)} KB`;
  return `${n} B`;
};
