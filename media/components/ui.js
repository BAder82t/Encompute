// Small UI pieces shared by the product-interface scenes.

/** Inline SVG icons (no font glyph dependence). */
export const icon = {
  check: (c = "var(--green)", s = 22) =>
    `<svg width="${s}" height="${s}" viewBox="0 0 24 24" style="flex:none"><circle cx="12" cy="12" r="11" fill="none" stroke="${c}" stroke-opacity=".45" stroke-width="1.5"/><polyline points="7,12.5 10.5,16 17,8.5" fill="none" stroke="${c}" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/></svg>`,
  cross: (c = "var(--red)", s = 22) =>
    `<svg width="${s}" height="${s}" viewBox="0 0 24 24" style="flex:none"><circle cx="12" cy="12" r="11" fill="none" stroke="${c}" stroke-opacity=".45" stroke-width="1.5"/><path d="M8 8 L16 16 M16 8 L8 16" stroke="${c}" stroke-width="2.2" stroke-linecap="round"/></svg>`,
  dash: (c = "var(--text-3)", s = 22) =>
    `<svg width="${s}" height="${s}" viewBox="0 0 24 24" style="flex:none"><circle cx="12" cy="12" r="11" fill="none" stroke="${c}" stroke-opacity=".5" stroke-width="1.5"/><path d="M8 12 L16 12" stroke="${c}" stroke-width="2" stroke-linecap="round"/></svg>`,
  dot: (c, s = 12) => `<span style="flex:none;display:inline-block;width:${s}px;height:${s}px;border-radius:50%;background:${c}"></span>`,
};

/** Shorten a long hex id for display: 04b73e45ec522090 -> 04b73e45…2090 */
export const shortId = (s, a = 8, b = 4) => (s.length > a + b + 1 ? `${s.slice(0, a)}…${s.slice(-b)}` : s);
