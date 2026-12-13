// Shared scene furniture: background light, corner logo, step indicator,
// narrative captions and provenance tags. Same look in every animation.

import { h, put, seg, ease, win, rise } from "./runtime.js";
import { buildLogo } from "./logo.js";

/** Background: base colour, two slow glows and a faint static dot grid. */
export function background(stage, { cyan = [0.18, 0.22], violet = [0.82, 0.8], grid = false } = {}) {
  const W = stage.clientWidth, H = stage.clientHeight;
  const bg = h(`<div class="layer"></div>`);
  bg.appendChild(h(`<div class="layer" style="background:radial-gradient(ellipse at 50% 40%, #0B1428 0%, #060B18 70%)"></div>`));
  if (grid) {
    bg.appendChild(h(`<div class="layer" style="opacity:.5;background-image:radial-gradient(rgba(148,163,184,.16) 1.2px, transparent 1.3px);background-size:40px 40px;background-position:20px 20px;mask-image:radial-gradient(ellipse at 50% 45%, #000 20%, transparent 75%);-webkit-mask-image:radial-gradient(ellipse at 50% 45%, #000 20%, transparent 75%)"></div>`));
  }
  // Radial gradients, not blurred boxes: blur filters on large layers tile in headless Chromium.
  const g1 = h(`<div class="abs" style="width:${W * 0.5}px;height:${W * 0.5}px;background:radial-gradient(closest-side, rgba(34,211,238,.08), rgba(34,211,238,.06) 20%, rgba(34,211,238,.035) 45%, rgba(34,211,238,.012) 72%, rgba(34,211,238,0))"></div>`);
  const g2 = h(`<div class="abs" style="width:${W * 0.5}px;height:${W * 0.5}px;background:radial-gradient(closest-side, rgba(139,92,246,.09), rgba(139,92,246,.07) 20%, rgba(139,92,246,.04) 45%, rgba(139,92,246,.014) 72%, rgba(139,92,246,0))"></div>`);
  bg.append(g1, g2);
  stage.appendChild(bg);
  const place = (g, [fx, fy], t, ph) => {
    // Static light: a drifting gradient repaints every pixel of every GIF frame.
    const dx = 0, dy = 0;
    g.style.left = `${fx * W - W * 0.25 + dx}px`;
    g.style.top = `${fy * H - W * 0.25 + dy}px`;
  };
  return { render(t) { place(g1, cyan, t, 0); place(g2, violet, t, 2); } };
}

/** Small corner logo (mark + wordmark). */
export function cornerLogo(stage, { x = 72, y = 52, height = 40 } = {}) {
  const host = h(`<div class="abs" style="left:${x}px;top:${y}px"></div>`);
  stage.appendChild(host);
  const logo = buildLogo(host, { height, wordmark: true });
  return { host, logo, render(o) { put(host, { o }); } };
}

/** Step indicator: labels with an active underline. */
export function steps(stage, labels, { y = 62, gap = 44, size = 21 } = {}) {
  const row = h(`<div class="abs" style="left:0;right:0;top:${y}px;display:flex;justify-content:center;gap:${gap}px"></div>`);
  const items = labels.map((l, i) => {
    const it = h(`<div style="display:flex;align-items:center;gap:12px;font-size:${size}px;font-weight:600;letter-spacing:.09em;text-transform:uppercase;white-space:nowrap;color:var(--text-3)">
      <span class="t-num" style="display:inline-flex;align-items:center;justify-content:center;width:34px;height:34px;border-radius:50%;border:1px solid var(--line-2);font-size:${size - 4}px;letter-spacing:0">${i + 1}</span><span>${l}</span></div>`);
    row.appendChild(it);
    return it;
  });
  stage.appendChild(row);
  return {
    row,
    /** active: fractional index (e.g. 1.0 = second step fully active). */
    render(o, active) {
      put(row, { o });
      items.forEach((it, i) => {
        const k = Math.max(0, 1 - Math.abs(active - i));
        const done = active > i + 0.5;
        const c = k > 0.5 ? "var(--cyan)" : done ? "var(--text-2)" : "var(--text-3)";
        it.style.color = c;
        const num = it.firstElementChild;
        num.style.borderColor = k > 0.5 ? "rgba(34,211,238,.6)" : "var(--line-2)";
        num.style.background = k > 0.5 ? "rgba(34,211,238,.12)" : "transparent";
      });
    },
  };
}

/** Narrative captions: one line each, cross-faded by time window. */
export function captions(stage, list, { bottom = 62, size = 34, width } = {}) {
  const nodes = list.map(([a, b, html]) => {
    const n = h(`<div class="caption" style="bottom:${bottom}px;font-size:${size}px${width ? `;white-space:normal;left:50%;right:auto;width:${width}px;margin-left:${-width / 2}px` : ""}">${html}</div>`);
    stage.appendChild(n);
    return { n, a, b };
  });
  return {
    nodes,
    render(t) {
      for (const { n, a, b } of nodes) {
        const o = win(t, a, b, 0.4, 0.35);
        const p = ease.outQuint(seg(t, a, a + 0.6));
        put(n, { o, y: (1 - p) * 14 });
      }
    },
  };
}

/** Provenance tag in a corner: MEASURED / CONCEPTUAL / SYNTHETIC DATA. */
export function tag(stage, kind, text, { right = 72, top = 58, left } = {}) {
  const pos = left !== undefined ? `left:${left}px` : `right:${right}px`;
  const n = h(`<div class="abs tag ${kind}" style="${pos};top:${top}px">${text}</div>`);
  stage.appendChild(n);
  return { n, render(o) { put(n, { o }); } };
}

export { rise };
