// Animation 6: Brand loop (8 s, seamless: the first and last frames are the
// same empty background). The approved logo assembles from its own geometry:
// three guide lines at the mark's 3/8 slope, the three bars sliding in along
// them, then the wordmark and the line "Confidential Computing. Private AI."
// The logo itself is never redrawn or restyled; the final frame of the
// assembly is the approved mark.

import { svg, h, put, seg, ease, rise } from "../components/runtime.js";
import { background } from "../components/chrome.js";
import { buildLogo, assembleMark, revealWordmark } from "../components/logo.js";

const D = 8.0;
const T = { guides: 0.2, bars: 0.6, word: 1.9, line: 2.7, out: 6.5, empty: 7.7 };

// Centre line of each bar in mark units (viewBox 0 0 291 444.125), slope -3/8.
const CENTRES = [
  { x0: 0, y0: 148.625, x1: 291 },
  { x0: 0, y0: 276.625, x1: 198 },
  { x0: 0, y0: 404.625, x1: 291 },
];

export default {
  duration: D,
  poster: 4.6,
  data: [],

  setup(ctx) {
    const { stage, format, W, H } = ctx;
    const wide = format === "wide";
    const S = (this.s = {});
    S.bg = background(stage, { cyan: [0.3, 0.42], violet: [0.7, 0.6] });

    const height = wide ? 156 : 132;
    const host = h(`<div class="abs"></div>`);
    stage.appendChild(host);
    S.logo = buildLogo(host, { height, wordmark: true });
    const top = H / 2 - height / 2 - (wide ? 56 : 64);
    host.style.left = `${(W - S.logo.width) / 2}px`;
    host.style.top = `${top}px`;
    S.host = host;
    // While the mark is alone it sits in the centre; it moves left as the wordmark arrives.
    S.shift = (S.logo.width - 291 * S.logo.k) / 2;

    // Guide lines, drawn in the mark's own coordinate system, beneath the bars.
    const k = S.logo.k;
    S.guides = CENTRES.map((c) => {
      const ext = 230;
      const xa = c.x0 - ext, xb = c.x1 + ext;
      const ya = c.y0 + 0.375 * ext, yb = c.y0 - 0.375 * (c.x1 - c.x0) - 0.375 * ext;
      const line = svg("line", { x1: xa, y1: ya, x2: xb, y2: yb, stroke: "rgba(148,163,184,.42)", "stroke-width": (1.4 / k).toFixed(2), "stroke-linecap": "round" });
      S.logo.mark.insertBefore(line, S.logo.mark.firstChild);
      const len = Math.hypot(xb - xa, yb - ya);
      line.setAttribute("stroke-dasharray", `${len} ${len}`);
      return { line, len };
    });

    S.line = h(`<div class="abs t-title" data-wrap style="left:0;right:0;top:${top + height + (wide ? 70 : 64)}px;text-align:center;font-size:${wide ? 46 : 40}px;font-weight:560;letter-spacing:-.01em">Confidential Computing. <span class="c-cyan">Private AI.</span></div>`);
    stage.appendChild(S.line);
  },

  render(t) {
    const S = this.s;
    S.bg.render(t);

    // Guides draw left to right, then give way to the bars.
    S.guides.forEach((g, i) => {
      const p = ease.inOut(seg(t, T.guides + i * 0.1, T.guides + 0.8 + i * 0.1));
      g.line.setAttribute("stroke-dashoffset", (g.len * (1 - p)).toFixed(2));
      const o = 1 - ease.inOut(seg(t, T.word - 0.2, T.word + 0.4));
      g.line.setAttribute("opacity", (p > 0 ? o : 0).toFixed(3));
    });

    // Bars slide in along the guides; on the way out they slide back.
    const pin = seg(t, T.bars, T.bars + 1.2);
    const pout = seg(t, T.out + 0.6, T.empty);
    assembleMark(S.logo, t < T.out ? pin : 1 - ease.in(pout));
    const centred = t < T.out ? 1 - ease.inOut(seg(t, T.word - 0.2, T.word + 0.6)) : ease.inOut(seg(t, T.out + 0.25, T.out + 0.85));
    S.host.style.transform = `translateX(${(S.shift * centred).toFixed(2)}px)`;

    // Wordmark and line
    // Always apply the reveal (each frame is a pure function of t), then fade on the way out.
    revealWordmark(S.logo, seg(t, T.word, T.word + 1.0));
    if (t >= T.out) put(S.logo.word, { o: 1 - ease.inOut(seg(t, T.out + 0.1, T.out + 0.5)) });
    rise(S.line, t, T.line, 0.8, 18, T.out + 0.35, 0.35);
  },
};
