// Loads a scene module into the stage and exposes a seek API for the renderer.
//   scenes/player.html?anim=flagship&format=wide        (render target)
//   scenes/player.html?anim=flagship&format=wide&play=1 (live preview)
//   scenes/player.html?anim=flagship&t=7.5              (one frame)

import { loadWordmark } from "./logo.js";

const VERSION = "v0.3.5";

export async function boot() {
  const q = new URLSearchParams(location.search);
  const anim = q.get("anim") || "flagship";
  const format = q.get("format") || "wide";
  const stage = document.getElementById("stage");
  stage.className = format;

  const mod = await import(`../scenes/${anim}.js`);
  const scene = mod.default;
  const data = {};
  for (const f of scene.data || []) {
    const r = await fetch(`../recordings/${VERSION}/${f}`);
    if (!r.ok) throw new Error(`missing recording ${f}: run scripts/capture.sh and scripts/extract.py`);
    data[f.replace(/\.json$/, "")] = await r.json();
  }
  // Source files shown verbatim in code panels (the same files the captures run).
  data.text = {};
  for (const f of scene.text || []) {
    const r = await fetch(`../${f}`);
    if (!r.ok) throw new Error(`missing source ${f}`);
    data.text[f.split("/").pop()] = (await r.text()).replace(/\n+$/, "");
  }
  await loadWordmark();
  await document.fonts.load('600 40px "Inter"');
  await document.fonts.load('400 20px "JetBrains Mono"');
  await document.fonts.load('600 20px "JetBrains Mono"');
  await document.fonts.ready;

  const ctx = { stage, data, format, version: VERSION, W: stage.clientWidth, H: stage.clientHeight };
  scene.setup(ctx);
  window.__duration = scene.duration;
  window.__poster = scene.poster ?? scene.duration * 0.5;
  window.__seek = (t) => scene.render(t, ctx);
  window.__seek(Number(q.get("t") || 0));
  window.__ready = true;

  if (q.get("play")) {
    const t0 = performance.now();
    const loop = () => {
      window.__seek(((performance.now() - t0) / 1000) % scene.duration);
      requestAnimationFrame(loop);
    };
    requestAnimationFrame(loop);
  }
}
