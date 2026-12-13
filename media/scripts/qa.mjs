// Automated visual checks on the live DOM, sampled across the timeline.
//
//   node scripts/qa.mjs <anim> [--format wide|square] [--step 0.2]
//
// For every visible text run (effective opacity > 0.6) it reports:
//   clip      text outside the stage
//   overflow  text outside its panel
//   overlap   two text runs on top of each other
//   wrap      a run broken over lines it was not allowed to wrap (no data-wrap)
//   contrast  WCAG contrast under 4.5:1 (text < 24px) or 3:1 (larger)
// Writes output/qa/<anim>-<format>-qa.json; exits 1 on clip/overflow/overlap.

import { chromium } from "playwright";
import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const MEDIA = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const args = process.argv.slice(2);
const anim = args[0];
const opt = (n, d) => { const i = args.indexOf(`--${n}`); return i >= 0 ? args[i + 1] : d; };
const format = opt("format", "wide");
const step = Number(opt("step", 0.2));
const size = format === "square" ? { width: 1080, height: 1080 } : { width: 1920, height: 1080 };

const TYPES = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".json": "application/json",
  ".svg": "image/svg+xml", ".woff2": "font/woff2", ".py": "text/plain" };
const server = http.createServer((req, res) => {
  const file = path.join(MEDIA, decodeURIComponent(new URL(req.url, "http://x").pathname));
  if (!file.startsWith(MEDIA) || !fs.existsSync(file) || fs.statSync(file).isDirectory()) { res.writeHead(404).end(); return; }
  res.writeHead(200, { "content-type": TYPES[path.extname(file)] || "application/octet-stream" });
  fs.createReadStream(file).pipe(res);
});
await new Promise((r) => server.listen(0, "127.0.0.1", r));
const browser = await chromium.launch();
const page = await browser.newPage({ viewport: size });
await page.goto(`http://127.0.0.1:${server.address().port}/scenes/player.html?anim=${anim}&format=${format}`);
await page.waitForFunction(() => window.__ready || window.__error, null, { timeout: 30000 });
const duration = await page.evaluate(() => window.__duration);

const issues = [];
for (let t = 0; t <= duration + 1e-6; t += step) {
  const found = await page.evaluate((tt) => {
    window.__seek(tt);
    const stage = document.getElementById("stage");
    const S = stage.getBoundingClientRect();
    const effOpacity = (el) => {
      let o = 1;
      for (let e = el; e && e !== document.body; e = e.parentElement) {
        const cs = getComputedStyle(e);
        if (cs.visibility === "hidden" || cs.display === "none") return 0;
        o *= Number(cs.opacity);
      }
      return o;
    };
    const lum = (c) => {
      const m = c.match(/[\d.]+/g).map(Number);
      const ch = m.slice(0, 3).map((v) => { v /= 255; return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); });
      return [0.2126 * ch[0] + 0.7152 * ch[1] + 0.0722 * ch[2], m[3] ?? 1];
    };
    const bgL = lum("rgb(11,18,34)")[0];
    const runs = [];
    const walker = document.createTreeWalker(stage, NodeFilter.SHOW_TEXT);
    for (let n = walker.nextNode(); n; n = walker.nextNode()) {
      if (!n.textContent.trim()) continue;
      const el = n.parentElement;
      const o = effOpacity(el);
      if (o < 0.6) continue;
      const range = document.createRange();
      range.selectNodeContents(n);
      const rects = [...range.getClientRects()].filter((r) => r.width > 1 && r.height > 1);
      if (!rects.length) continue;
      const lines = new Set(rects.map((r) => Math.round(r.top))).size;
      const b = range.getBoundingClientRect();
      runs.push({ el, text: n.textContent.trim().slice(0, 40), b, lines, o });
    }
    const out = [];
    for (const r of runs) {
      const { b, el } = r;
      if (b.left < S.left - 1 || b.top < S.top - 1 || b.right > S.right + 1 || b.bottom > S.bottom + 1) out.push(["clip", r.text]);
      const panel = el.closest(".panel");
      if (panel) {
        const P = panel.getBoundingClientRect();
        if (b.left < P.left - 1 || b.right > P.right + 1 || b.top < P.top - 1 || b.bottom > P.bottom + 1) out.push(["overflow", r.text]);
      }
      if (r.lines > 1 && !el.closest("[data-wrap]") && !el.closest(".code")) out.push(["wrap", r.text]);
      const cs = getComputedStyle(el);
      const [L, a] = lum(cs.color);
      const Lc = L * a * r.o + bgL * (1 - a * r.o);
      const ratio = (Math.max(Lc, bgL) + 0.05) / (Math.min(Lc, bgL) + 0.05);
      const px = parseFloat(cs.fontSize);
      if (ratio < (px >= 24 ? 3 : 4.5) && r.o > 0.95) out.push(["contrast", `${r.text} (${ratio.toFixed(2)}:1 at ${px}px)`]);
    }
    for (let i = 0; i < runs.length; i++) {
      for (let j = i + 1; j < runs.length; j++) {
        const A = runs[i].b, B = runs[j].b;
        const ix = Math.min(A.right, B.right) - Math.max(A.left, B.left);
        const iy = Math.min(A.bottom, B.bottom) - Math.max(A.top, B.top);
        if (ix > 3 && iy > 3 && runs[i].el !== runs[j].el && !runs[i].el.contains(runs[j].el) && !runs[j].el.contains(runs[i].el)) {
          out.push(["overlap", `${runs[i].text} × ${runs[j].text}`]);
        }
      }
    }
    return out;
  }, t);
  for (const [kind, what] of found) issues.push({ t: Number(t.toFixed(2)), kind, what });
}
await browser.close();
server.close();

// Collapse repeats: one line per (kind, what), with the time span.
const byKey = new Map();
for (const i of issues) {
  const k = `${i.kind}|${i.what}`;
  const v = byKey.get(k) || { kind: i.kind, what: i.what, from: i.t, to: i.t, n: 0 };
  v.to = i.t; v.n += 1;
  byKey.set(k, v);
}
const summary = [...byKey.values()];
fs.mkdirSync(path.join(MEDIA, "output/qa"), { recursive: true });
fs.writeFileSync(path.join(MEDIA, `output/qa/${anim}-${format}-qa.json`), JSON.stringify({ anim, format, step, duration, summary }, null, 2));
const hard = summary.filter((s) => ["clip", "overflow", "overlap"].includes(s.kind));
for (const s of summary) console.log(`${s.kind.padEnd(9)} ${String(s.from).padStart(5)}–${String(s.to).padEnd(5)} ${s.what}`);
console.log(`${anim}-${format}: ${hard.length} blocking, ${summary.length - hard.length} warnings`);
process.exit(hard.length ? 1 : 0);
