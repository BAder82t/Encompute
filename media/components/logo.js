// The approved Encompute logo as live SVG, so each bar can move on its own.
// Geometry comes from brand/encompute-mark.svg (measured from the approved
// PNG); the wordmark is the traced path in brand/encompute-wordmark.svg.

import { svg, put, seg, ease, lerp } from "./runtime.js";

const BARS = [
  { cls: "bar1", fill: "#00C4E8", pts: [[0, 109.125], [291, 0], [291, 79], [0, 188.125]] },
  { cls: "bar2", fill: "#00C4E8", pts: [[0, 237.125], [198, 162.875], [198, 241.875], [0, 316.125]] },
  { cls: "bar3", fill: "#7247EB", pts: [[0, 365.125], [291, 256], [291, 335], [0, 444.125]] },
];

let wordmarkCache = null;

/** Fetch the traced wordmark once. @returns {Promise<{viewBox: string, inner: string}>} */
export async function loadWordmark() {
  if (wordmarkCache) return wordmarkCache;
  const text = await (await fetch(new URL("../brand/encompute-wordmark.svg", import.meta.url))).text();
  const viewBox = text.match(/viewBox="([^"]+)"/)[1];
  const inner = text.replace(/^[\s\S]*?<svg[^>]*>/, "").replace(/<\/svg>\s*$/, "");
  wordmarkCache = { viewBox, inner };
  return wordmarkCache;
}

/**
 * Build the mark (and optionally the wordmark) inside `parent`.
 * @param {HTMLElement} parent
 * @param {{height: number, wordmark?: boolean, color?: string}} opts  height of the mark in px
 */
export function buildLogo(parent, { height, wordmark = true, color = "#FFFFFF" }) {
  const k = height / 444.125;
  const wrap = document.createElement("div");
  wrap.style.cssText = `position:absolute;left:0;top:0;height:${height}px;`;
  const mark = svg("svg", { viewBox: "0 0 291 444.125", width: (291 * k).toFixed(2), height: height.toFixed(2) });
  mark.style.cssText = "position:absolute;left:0;top:0;overflow:visible";
  const bars = BARS.map((b) => {
    const g = svg("g", {}, mark);
    const p = svg("polygon", { points: b.pts.map((q) => q.join(",")).join(" "), fill: b.fill, class: b.cls }, g);
    return { g, p, def: b };
  });
  wrap.appendChild(mark);
  let word = null;
  if (wordmark && wordmarkCache) {
    // Approved layout: wordmark starts 371 units right of the mark's left edge,
    // 113 units down, 1341 x 234 units.
    word = svg("svg", { viewBox: wordmarkCache.viewBox, width: (1341 * k).toFixed(2), height: (234 * k).toFixed(2) });
    word.style.cssText = `position:absolute;left:${(371 * k).toFixed(2)}px;top:${(113 * k).toFixed(2)}px;color:${color};overflow:visible`;
    word.innerHTML = wordmarkCache.inner;
    wrap.appendChild(word);
  }
  parent.appendChild(wrap);
  const width = wordmark ? 1712 * k : 291 * k;
  wrap.style.width = `${width}px`;
  return { wrap, mark, bars, word, width, height, k };
}

/**
 * Assemble the mark from its three bars: each slides in along its own slope
 * (3/8) and settles. p in 0..1. Purely geometric; the final frame is the
 * approved mark, unchanged.
 */
export function assembleMark(logo, p) {
  logo.bars.forEach((b, i) => {
    const q = ease.outQuint(seg(p, i * 0.14, 0.58 + i * 0.14));
    const dx = lerp(i === 1 ? -150 : 150 * (i === 0 ? -1 : 1), 0, q);
    const dy = -dx * 0.375;
    b.g.setAttribute("transform", `translate(${dx.toFixed(2)} ${dy.toFixed(2)})`);
    b.g.style.opacity = Math.min(1, q * 1.6).toFixed(3);
  });
}

/** Reveal the wordmark left to right with a soft edge. p in 0..1. */
export function revealWordmark(logo, p) {
  if (!logo.word) return;
  const q = ease.outQuint(p);
  const edge = lerp(-8, 108, q);
  logo.word.style.maskImage = `linear-gradient(90deg, #000 ${edge - 8}%, transparent ${edge}%)`;
  logo.word.style.webkitMaskImage = logo.word.style.maskImage;
  put(logo.word, { o: Math.min(1, q * 2), x: (1 - q) * -14 });
}
