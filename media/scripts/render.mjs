// Render an animation to PNG frames with headless Chromium, deterministically.
//
//   node scripts/render.mjs <anim> [--format wide|square] [--fps 30]
//                                  [--workers 4] [--times 1,2.5,7] [--poster]
//
// Frames go to .cache/frames/<anim>-<format>/f00000.png. --times renders
// only those instants (to output/qa/) for inspection. --poster renders the
// scene's poster frame at 2x to output/png/.

import { chromium } from "playwright";
import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const MEDIA = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const args = process.argv.slice(2);
const anim = args[0];
if (!anim) {
  console.error("usage: render.mjs <anim> [--format wide|square] [--fps 30] [--workers 4] [--times a,b] [--poster]");
  process.exit(2);
}
const opt = (name, def) => {
  const i = args.indexOf(`--${name}`);
  return i >= 0 ? args[i + 1] : def;
};
const format = opt("format", "wide");
const fps = Number(opt("fps", 30));
const workers = Number(opt("workers", 4));
const times = opt("times", null);
const poster = args.includes("--poster");
const size = format === "square" ? { width: 1080, height: 1080 } : { width: 1920, height: 1080 };

const TYPES = { ".html": "text/html", ".js": "text/javascript", ".mjs": "text/javascript", ".css": "text/css",
  ".json": "application/json", ".svg": "image/svg+xml", ".woff2": "font/woff2", ".png": "image/png" };

/** Static server rooted at media/, so ES modules and fetch() work. */
function serve() {
  const server = http.createServer((req, res) => {
    const rel = decodeURIComponent(new URL(req.url, "http://x").pathname);
    const file = path.join(MEDIA, rel);
    if (!file.startsWith(MEDIA) || !fs.existsSync(file) || fs.statSync(file).isDirectory()) {
      res.writeHead(404).end();
      return;
    }
    res.writeHead(200, { "content-type": TYPES[path.extname(file)] || "application/octet-stream" });
    fs.createReadStream(file).pipe(res);
  });
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve(server)));
}

async function openPage(browser, port, scale = 1) {
  const page = await browser.newPage({ viewport: size, deviceScaleFactor: scale });
  const errors = [];
  page.on("pageerror", (e) => errors.push(String(e)));
  page.on("console", (m) => { if (m.type() === "error") errors.push(m.text()); });
  await page.goto(`http://127.0.0.1:${port}/scenes/player.html?anim=${anim}&format=${format}`);
  try {
    await page.waitForFunction(() => window.__ready === true || window.__error, null, { timeout: 30000 });
  } catch {
    throw new Error(`scene did not load: ${errors.join("; ")}`);
  }
  const err = await page.evaluate(() => window.__error);
  if (err) throw new Error(err);
  return { page, errors };
}

async function shoot(page, t, file) {
  await page.evaluate((tt) => window.__seek(tt), t);
  await page.screenshot({ path: file, type: "png", clip: { x: 0, y: 0, ...size } });
}

const server = await serve();
const port = server.address().port;
const browser = await chromium.launch();
try {
  if (times || poster) {
    const outDir = path.join(MEDIA, poster ? "output/png" : "output/qa");
    fs.mkdirSync(outDir, { recursive: true });
    const { page, errors } = await openPage(browser, port, poster ? 2 : 1);
    if (poster) {
      const t = await page.evaluate(() => window.__poster);
      const file = path.join(outDir, `${anim}-${format}.png`);
      await shoot(page, t, file);
      console.log(file);
    } else {
      for (const t of times.split(",").map(Number)) {
        const file = path.join(outDir, `${anim}-${format}-t${t.toFixed(2)}.png`);
        await shoot(page, t, file);
        console.log(file);
      }
    }
    if (errors.length) throw new Error(errors.join("\n"));
  } else {
    const dir = path.join(MEDIA, ".cache/frames", `${anim}-${format}`);
    fs.rmSync(dir, { recursive: true, force: true });
    fs.mkdirSync(dir, { recursive: true });
    const probe = await openPage(browser, port);
    const duration = await probe.page.evaluate(() => window.__duration);
    await probe.page.close();
    const total = Math.round(duration * fps);
    const started = Date.now();
    let done = 0;
    await Promise.all(Array.from({ length: workers }, async (_, w) => {
      const { page, errors } = await openPage(browser, port);
      for (let i = w; i < total; i += workers) {
        await shoot(page, i / fps, path.join(dir, `f${String(i).padStart(5, "0")}.png`));
        done += 1;
      }
      if (errors.length) throw new Error(errors.join("\n"));
    }));
    fs.writeFileSync(path.join(dir, "meta.json"), JSON.stringify({ anim, format, fps, duration, frames: total }));
    console.log(`${anim}-${format}: ${total} frames in ${((Date.now() - started) / 1000).toFixed(1)} s -> ${path.relative(MEDIA, dir)}`);
  }
} finally {
  await browser.close();
  server.close();
}
