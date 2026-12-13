// Animation 2: Confidential healthcare AI (~27 s).
// Three synthetic hospitals fine-tune one model with patient-level DP-SGD and
// secure aggregation. Every number comes from recordings/v0.3.5/healthcare.json
// (source/capture_healthcare.py: examples/16's API and synthetic data, three
// hospitals, run on the v0.3.5 release). Synthetic data; development attestation.

import { h, put, seg, ease, win, rise, bez, clamp, lerp } from "../components/runtime.js";
import { background, cornerLogo, captions, tag } from "../components/chrome.js";
import { buildLogo, assembleMark, revealWordmark } from "../components/logo.js";
import { icon } from "../components/ui.js";

const D = 27;
const T = { title: 0, scene: 2.8, train: 8.2, trainEnd: 18.2, result: 18.4, outro: 23.2 };
const VIOLET = "139,92,246", CYAN = "34,211,238";

export default {
  duration: D,
  poster: 17.6,
  data: ["healthcare.json"],

  setup(ctx) {
    const { stage, data, format, W } = ctx;
    const f = data.healthcare;
    const wide = format === "wide";
    const S = (this.s = { wide, f, W });
    if (!f.synthetic || !f.development_attestation) throw new Error("healthcare.json must be the synthetic, development-attestation run");
    S.bg = background(stage, { cyan: [0.75, 0.3], violet: [0.25, 0.75] });
    const R = f.rounds;

    // Title
    S.kicker = h(`<div class="abs t-label c-cyan" style="left:0;right:0;top:${wide ? 350 : 330}px;text-align:center">Confidential healthcare AI · synthetic demonstration</div>`);
    S.title = h(`<div class="abs t-display" data-wrap style="left:0;right:0;top:${wide ? 400 : 380}px;text-align:center;font-size:${wide ? 80 : 58}px">Three hospitals train one model.<br><span class="c-cyan">Patient records stay home.</span></div>`);
    stage.append(S.kicker, S.title);

    S.corner = cornerLogo(stage, wide ? { x: 72, y: 52, height: 40 } : { x: 56, y: 48, height: 34 });
    S.notice = tag(stage, "synthetic", wide ? "Synthetic data · simulated hospitals · development attestation" : "Synthetic data · development attestation", wide ? { right: 72, top: 56 } : { right: 56, top: 50 });

    // ── Hospitals ──
    const hb = wide
      ? (i) => ({ x: 110, y: 168 + i * 214, w: 520, h: 194 })
      : (i) => ({ x: 60 + i * 326, y: 134, w: 306, h: 250 });
    S.hosp = f.hospitals.map((hp, i) => {
      const b = hb(i);
      const letter = hp.name.slice(-1).toUpperCase();
      const e = h(`<div class="panel" style="left:${b.x}px;top:${b.y}px;width:${b.w}px;height:${b.h}px">
        <div class="abs" style="left:22px;top:20px;display:flex;align-items:center;gap:14px;white-space:nowrap">
          <div class="center" style="width:40px;height:40px;border-radius:11px;background:rgba(148,163,184,.12);border:1px solid var(--line-2);font-weight:650;font-size:20px">${letter}</div>
          <div><div style="font-size:${wide ? 24 : 21}px;font-weight:600">Hospital ${letter}</div><div class="c-faint" style="font-size:${wide ? 18 : 16}px;margin-top:2px">${hp.patients.toLocaleString("en-US")} patients${wide ? ` · ${hp.records.toLocaleString("en-US")} records` : ""}</div></div>
        </div>
        <div class="grid abs" style="left:22px;top:${wide ? 82 : 78}px;display:grid;grid-template-columns:repeat(${wide ? 16 : 12}, 11px);gap:5px"></div>
        <div class="abs c-faint" style="left:22px;bottom:${wide ? 16 : 14}px;font-size:${wide ? 17 : 15}px;white-space:nowrap;display:flex;align-items:center;gap:8px">${icon.dot("rgba(148,163,184,.6)", 9)}records stay here</div>
        <div class="worker abs pill" style="${wide ? "right:20px;bottom:12px" : "left:22px;top:150px"};height:36px;font-size:16px;padding:0 12px;white-space:nowrap">${icon.dot("var(--amber)", 8)}worker · mock attestation</div>
        <div class="epsw abs" style="${wide ? "right:22px;top:72px;width:190px" : "left:22px;top:138px;width:262px"}">
          <div class="t-label" style="font-size:14px">privacy budget</div>
          <div class="t-mono eps" style="font-size:${wide ? 19 : 17}px;margin-top:6px;white-space:nowrap">ε 0.00 of ${f.epsilon[`gradient-patients-${hp.name.slice(-1)}`].budget.toFixed(1)}</div>
          <div style="height:8px;border-radius:4px;background:rgba(148,163,184,.14);margin-top:10px;overflow:hidden"><div class="bar" style="height:100%;width:0;background:linear-gradient(90deg,var(--cyan),var(--violet));border-radius:4px"></div></div>
        </div></div>`);
      const grid = e.querySelector(".grid");
      const cells = wide ? 48 : 36;
      for (let k = 0; k < cells; k++) grid.appendChild(h(`<i style="display:block;width:11px;height:11px;border-radius:3px;background:rgba(148,163,184,.28)"></i>`));
      stage.appendChild(e);
      const eps = f.epsilon[`gradient-patients-${hp.name.slice(-1)}`];
      return { e, b, worker: e.querySelector(".worker"), epsw: e.querySelector(".epsw"), bar: e.querySelector(".bar"), epsText: e.querySelector(".eps"), eps, cells: [...grid.children] };
    });

    // ── Secure aggregation node ──
    const ag = wide ? { cx: 860, cy: 488, r: 112 } : { cx: 540, cy: 470, r: 78 };
    S.ag = ag;
    S.agg = h(`<div class="abs center" style="left:${ag.cx - ag.r}px;top:${ag.cy - ag.r}px;width:${2 * ag.r}px;height:${2 * ag.r}px;border-radius:${wide ? 30 : 22}px;border:1px solid rgba(139,92,246,.5);background:radial-gradient(circle at 50% 40%, rgba(139,92,246,.22), rgba(10,17,34,.95) 70%);flex-direction:column;gap:${wide ? 8 : 4}px;text-align:center">
      <div style="font-size:${wide ? 23 : 17}px;font-weight:600;line-height:1.2">Secure<br>aggregation</div>
      <div class="t-mono" style="font-size:${wide ? 17 : 14}px;color:#C4B5FD">threshold ${f.threshold}</div></div>`);
    stage.appendChild(S.agg);
    const dp = /per-patient clip ([\d.]+), Poisson sampling [\d.]+, noise ([\d.]+)/.exec(f.privacy_unit);
    if (!dp) throw new Error("healthcare.json: no DP-SGD parameters in privacy_unit");
    S.aggNote = wide
      ? h(`<div class="abs c-dim" data-wrap style="left:${ag.cx - 160}px;width:320px;top:${ag.cy + ag.r + 22}px;text-align:center;font-size:18px;line-height:1.45">Only the sum is unmasked. DP-SGD:<br>per-patient clip ${dp[1]}, noise ${dp[2]}</div>`)
      : h(`<div class="abs c-dim" data-wrap style="left:${ag.cx + ag.r + 24}px;width:330px;top:${ag.cy - 26}px;text-align:left;font-size:16px;line-height:1.45">Only the sum is unmasked.<br>DP-SGD: per-patient clip ${dp[1]}, noise ${dp[2]}</div>`);
    stage.appendChild(S.aggNote);

    // ── Model and metrics ──
    const mp = wide ? { x: 1100, y: 168, w: 710, h: 622 } : { x: 60, y: 590, w: 960, h: 300 };
    S.model = h(`<div class="panel" style="left:${mp.x}px;top:${mp.y}px;width:${mp.w}px;height:${mp.h}px;background:#0A1122">
      <div class="panel-head"><span style="color:var(--text);font-size:${wide ? 24 : 21}px">Shared model</span><span class="c-faint" style="font-size:${wide ? 19 : 16}px">tiny classifier + LoRA (rank 4)</span><span class="t-mono rnd" style="margin-left:auto;color:var(--cyan);font-size:${wide ? 21 : 18}px">round 0 / ${R}</span></div>
      <svg class="chart abs" style="left:${wide ? 28 : 24}px;top:${wide ? 96 : 76}px;overflow:visible" width="${wide ? mp.w - 56 : 560}" height="${wide ? 290 : 190}"></svg>
      <div class="abs c-faint" style="left:${wide ? 28 : 24}px;top:${wide ? 398 : 274}px;font-size:${wide ? 17 : 14}px;white-space:nowrap">held-out accuracy · ${f.test_records} synthetic records · after each round</div>
      <div class="kpi abs" style="${wide ? "left:28px;right:28px;top:440px" : "left:620px;right:24px;top:84px"}"></div></div>`);
    stage.appendChild(S.model);
    S.rnd = S.model.querySelector(".rnd");
    const svgc = S.model.querySelector(".chart");
    const cw = Number(svgc.getAttribute("width")), ch = Number(svgc.getAttribute("height"));
    const y0 = 0.3, y1 = 0.8;
    const X = (k) => 56 + (k / R) * (cw - 70), Y = (v) => ch - 30 - ((v - y0) / (y1 - y0)) * (ch - 40);
    S.X = X; S.Y = Y;
    let g = "";
    for (const v of [0.4, 0.5, 0.6, 0.7, 0.8]) g += `<line x1="56" x2="${cw - 14}" y1="${Y(v)}" y2="${Y(v)}" stroke="rgba(148,163,184,.13)"/><text x="44" y="${Y(v) + 5}" text-anchor="end" fill="#8591A8" font-size="${wide ? 15 : 13}" font-family="Inter">${v.toFixed(1)}</text>`;
    for (const k of [0, 5, 10, 15, 20]) g += `<text x="${X(k)}" y="${ch - 4}" text-anchor="middle" fill="#8591A8" font-size="${wide ? 15 : 13}" font-family="Inter">${k}</text>`;
    svgc.innerHTML = `${g}<defs><linearGradient id="hg" x1="0" x2="1"><stop offset="0" stop-color="#8B5CF6"/><stop offset="1" stop-color="#22D3EE"/></linearGradient>
      <linearGradient id="ha" x1="0" x2="0" y1="0" y2="1"><stop offset="0" stop-color="rgba(34,211,238,.20)"/><stop offset="1" stop-color="rgba(34,211,238,0)"/></linearGradient></defs>
      <path class="area" fill="url(#ha)"/><polyline class="line" fill="none" stroke="url(#hg)" stroke-width="${wide ? 3.5 : 3}" stroke-linejoin="round" stroke-linecap="round"/>
      <circle class="pt" r="${wide ? 7 : 6}" fill="#22D3EE" stroke="#060B18" stroke-width="3"/>`;
    S.line = svgc.querySelector(".line"); S.area = svgc.querySelector(".area"); S.pt = svgc.querySelector(".pt");
    S.chartH = ch;
    const kpi = S.model.querySelector(".kpi");
    kpi.innerHTML = wide
      ? `<div style="display:flex;align-items:flex-end;gap:26px;white-space:nowrap"><div><div class="t-label" style="font-size:17px">Before</div><div class="t-num" style="font-size:52px;font-weight:600;color:var(--text-2);letter-spacing:-.02em">${f.accuracy_before.toFixed(3)}</div></div>
         <svg width="40" height="24" viewBox="0 0 40 24" style="margin-bottom:18px"><path d="M2 12 H34 M26 4 L35 12 L26 20" stroke="#8591A8" stroke-width="2.4" fill="none" stroke-linecap="round" stroke-linejoin="round"/></svg>
         <div><div class="t-label" style="font-size:17px">After ${R} rounds</div><div class="t-num c-cyan" style="font-size:52px;font-weight:650;letter-spacing:-.02em">${f.accuracy_after.toFixed(3)}</div></div>
</div>
         <div style="display:flex;gap:12px;align-items:center;margin-top:20px;padding-top:16px;border-top:1px solid var(--line);white-space:nowrap">${icon.check("var(--green)", 22)}<span class="t-mono c-green" style="font-size:17px">TRUST REQUIREMENTS SATISFIED</span><span class="c-faint" style="font-size:16px;margin-left:auto">public export denied by inherited policy</span></div>`
      : `<div class="t-label" style="font-size:15px">Accuracy</div><div style="display:flex;align-items:baseline;gap:10px;white-space:nowrap;margin-top:6px"><span class="t-num" style="font-size:34px;color:var(--text-2)">${f.accuracy_before.toFixed(3)}</span><span class="c-faint" style="font-size:22px">→</span><span class="t-num c-cyan" style="font-size:44px;font-weight:650">${f.accuracy_after.toFixed(3)}</span></div>
         <div style="display:flex;gap:8px;align-items:center;margin-top:18px;white-space:nowrap">${icon.check("var(--green)", 20)}<span class="t-mono c-green" style="font-size:14px">TRUST REQUIREMENTS SATISFIED</span></div><div class="c-faint" data-wrap style="font-size:14px;margin-top:10px;line-height:1.4">Public export denied: the adapter inherits its parents' policies.</div>`;
    S.kpi = kpi;

    // ── Connections and particles ──
    const conn = h(`<div class="layer"></div>`);
    stage.insertBefore(conn, S.agg);
    S.conn = conn;
    const svgl = h(`<svg class="abs" style="left:0;top:0;overflow:visible" width="${W}" height="1080"></svg>`);
    conn.appendChild(svgl);
    S.paths = S.hosp.map(({ b }) => {
      const p0 = wide ? [b.x + b.w + 6, b.y + b.h / 2] : [b.x + b.w / 2, b.y + b.h + 6];
      const p3 = wide ? [ag.cx - ag.r - 6, ag.cy + (p0[1] - ag.cy) * 0.25] : [ag.cx + (p0[0] - ag.cx) * 0.3, ag.cy - ag.r - 6];
      const c1 = wide ? [p0[0] + 120, p0[1]] : [p0[0], p0[1] + 40];
      const c2 = wide ? [p3[0] - 100, p3[1]] : [p3[0], p3[1] - 40];
      return [p0, c1, c2, p3];
    });
    const out = wide
      ? [[ag.cx + ag.r + 6, ag.cy], [ag.cx + ag.r + 60, ag.cy], [mp.x - 60, ag.cy], [mp.x - 6, ag.cy]]
      : [[ag.cx, ag.cy + ag.r + 6], [ag.cx, ag.cy + ag.r + 20], [ag.cx, mp.y - 20], [ag.cx, mp.y - 6]];
    S.outPath = out;
    const pathD = (p) => `M ${p[0][0]} ${p[0][1]} C ${p[1][0]} ${p[1][1]}, ${p[2][0]} ${p[2][1]}, ${p[3][0]} ${p[3][1]}`;
    S.links = S.paths.map((p) => (() => {
      const e = document.createElementNS("http://www.w3.org/2000/svg", "path");
      e.setAttribute("d", pathD(p)); e.setAttribute("fill", "none"); e.setAttribute("stroke", `rgba(${VIOLET},.45)`); e.setAttribute("stroke-width", "2"); e.setAttribute("stroke-dasharray", "6 8");
      svgl.appendChild(e); return e;
    })());
    S.outLink = (() => {
      const e = document.createElementNS("http://www.w3.org/2000/svg", "path");
      e.setAttribute("d", pathD(out)); e.setAttribute("fill", "none"); e.setAttribute("stroke", `rgba(${CYAN},.55)`); e.setAttribute("stroke-width", "2"); e.setAttribute("stroke-dasharray", "6 8");
      svgl.appendChild(e); return e;
    })();
    S.parts = Array.from({ length: 3 * 3 + 3 }, () => {
      const e = h(`<div class="abs" style="left:0;top:0;width:12px;height:12px;margin:-6px 0 0 -6px;border-radius:3px"></div>`);
      conn.appendChild(e);
      return e;
    });

    // Legend: the three kinds of thing in this picture.
    const lg = [["rgba(148,163,184,.55)", "Local data", "never leaves its hospital"], [`rgb(${VIOLET})`, "Protected update", "clipped, noised, masked"], [`rgb(${CYAN})`, "Released output", "the aggregate model update"]];
    S.legend = h(`<div class="abs" style="left:0;right:0;top:${wide ? 832 : 914}px;display:flex;justify-content:center;gap:${wide ? 48 : 22}px;white-space:nowrap">
      ${lg.map(([c, a, b]) => `<div style="display:flex;align-items:center;gap:10px;font-size:${wide ? 20 : 16}px">${icon.dot(c, wide ? 12 : 10)}<span style="color:var(--text)">${a}</span>${wide ? `<span class="c-faint">${b}</span>` : ""}</div>`).join("")}</div>`);
    stage.appendChild(S.legend);

    // Outro
    const o = h(`<div class="abs"></div>`);
    stage.appendChild(o);
    S.outLogo = buildLogo(o, { height: wide ? 84 : 72, wordmark: true });
    o.style.left = `${(W - S.outLogo.width) / 2}px`;
    o.style.top = `${(wide ? 290 : 280) - (wide ? 42 : 36)}px`;
    S.out = o;
    S.outLine = h(`<div class="abs t-title" data-wrap style="left:0;right:0;top:${wide ? 420 : 400}px;text-align:center;font-size:${wide ? 62 : 48}px">Collaborate on sensitive data<br><span class="c-cyan">without pooling it.</span></div>`);
    S.outNote = h(`<div class="abs c-faint" data-wrap style="left:${wide ? 260 : 80}px;right:${wide ? 260 : 80}px;top:${wide ? 620 : 590}px;text-align:center;font-size:${wide ? 21 : 18}px;line-height:1.55">Synthetic demonstration: simulated hospitals and synthetic records, no real patients or institutions. Development attestation (mock): no hardware confidentiality. Encompute v${f.encompute_version}; not a medical device and not certified for clinical use.</div>`);
    S.outUrl = h(`<div class="abs center" style="left:0;right:0;top:${wide ? 790 : 800}px"><span class="pill t-mono" style="font-size:22px;height:50px;padding:0 24px;color:var(--text)">github.com/BAder82t/Encompute</span></div>`);
    stage.append(S.outLine, S.outNote, S.outUrl);

    const caps = wide ? [
      [T.scene, T.train - 0.2, "Each hospital keeps its records. Nothing is pooled."],
      [T.train, T.train + 3.4, "Every round, each hospital sends only a <em>masked, noised</em> update."],
      [T.train + 3.4, T.trainEnd, "Secure aggregation reveals only the sum; the model improves."],
      [T.result, T.outro, `Patient-level privacy: ε ${f.epsilon["gradient-patients-a"].used.toFixed(2)} of ${f.epsilon["gradient-patients-a"].budget.toFixed(1)} spent per hospital.`],
    ] : [
      [T.scene, T.train - 0.2, "Each hospital keeps its records."],
      [T.train, T.train + 3.4, "Only <em>masked, noised</em> updates leave."],
      [T.train + 3.4, T.trainEnd, "Only the sum is revealed. The model improves."],
      [T.result, T.outro, `ε ${f.epsilon["gradient-patients-a"].used.toFixed(2)} of ${f.epsilon["gradient-patients-a"].budget.toFixed(1)} spent per hospital.`],
    ];
    S.cap = captions(stage, caps, wide ? { size: 34, bottom: 60 } : { size: 28, bottom: 40 });
  },

  render(t) {
    const S = this.s;
    const { wide, f } = S;
    const R = f.rounds;
    S.bg.render(t);
    rise(S.kicker, t, 0.2, 0.6, 16, T.scene, 0.45);
    rise(S.title, t, 0.4, 0.8, 30, T.scene, 0.45);

    const chromeO = win(t, T.scene - 0.2, T.outro, 0.5, 0.45);
    S.corner.render(chromeO);
    S.notice.render(win(t, T.scene - 0.2, D, 0.5, 0.6));

    const sceneEnd = T.outro;
    S.hosp.forEach((hs, i) => {
      rise(hs.e, t, T.scene + 0.15 + i * 0.22, 0.8, 30, sceneEnd, 0.45);
      hs.cells.forEach((c, k) => { c.style.opacity = ease.out(seg(t, T.scene + 0.5 + i * 0.22 + k * 0.012, T.scene + 0.9 + i * 0.22 + k * 0.012)).toFixed(3); });
      rise(hs.worker, t, T.scene + 1.9 + i * 0.12, 0.5, 8, wide ? Infinity : T.result + 0.2, 0.3);
      const ep = ease.inOut(seg(t, T.result + 0.4, T.result + 1.6));
      put(hs.epsw, { o: ease.out(seg(t, T.result + 0.2, T.result + 0.6)) });
      hs.bar.style.width = `${(ep * 100 * hs.eps.used / hs.eps.budget).toFixed(2)}%`;
      hs.epsText.textContent = `ε ${(ep * hs.eps.used).toFixed(2)} of ${hs.eps.budget.toFixed(1)}`;
      // records pulse softly while they are used locally (never moving)
      const active = t > T.train && t < T.trainEnd;
      hs.cells.forEach((c, k) => {
        const on = active && ((k * 7 + Math.floor(t * 2)) % 11 === 0);
        c.style.background = on ? "rgba(203,213,225,.55)" : "rgba(148,163,184,.28)";
      });
    });
    put(S.agg, { o: win(t, T.scene + 1.4, sceneEnd, 0.6, 0.45), s: 0.92 + 0.08 * ease.outQuint(seg(t, T.scene + 1.4, T.scene + 2.2)) });
    rise(S.aggNote, t, T.scene + 2.0, 0.6, 10, sceneEnd, 0.45);
    rise(S.model, t, T.scene + 1.8, 0.8, 30, sceneEnd, 0.45);
    rise(S.legend, t, T.scene + 1.0, 0.7, 12, sceneEnd, 0.45);
    S.conn.style.opacity = win(t, T.scene + 1.8, sceneEnd, 0.6, 0.45).toFixed(3);

    // Training rounds
    const per = (T.trainEnd - T.train) / R;
    const rp = clamp((t - T.train) / (T.trainEnd - T.train)) * R; // 0..R, fractional
    const done = Math.floor(rp + 1e-9);
    S.rnd.textContent = `round ${Math.min(R, t >= T.train ? Math.max(1, Math.ceil(rp)) : 0)} / ${R}`;
    // chart: points 0..done, last segment interpolated
    const curve = f.accuracy_curve;
    const pts = [];
    for (let k = 0; k <= Math.min(done, R); k++) pts.push([S.X(k), S.Y(curve[k])]);
    if (done < R && t >= T.train) {
      const fr = ease.inOut(rp - done);
      pts.push([lerp(S.X(done), S.X(done + 1), fr), lerp(S.Y(curve[done]), S.Y(curve[done + 1]), fr)]);
    }
    const chartO = ease.out(seg(t, T.scene + 2.2, T.scene + 2.8));
    S.line.setAttribute("points", pts.map((p) => p.map((v) => v.toFixed(1)).join(",")).join(" "));
    const last = pts[pts.length - 1];
    S.area.setAttribute("d", pts.length > 1 ? `M ${pts[0][0]} ${S.chartH - 30} L ${pts.map((p) => p.join(" ")).join(" L ")} L ${last[0]} ${S.chartH - 30} Z` : "");
    S.pt.setAttribute("cx", last[0]); S.pt.setAttribute("cy", last[1]);
    S.pt.style.opacity = chartO.toFixed(3);
    S.line.style.opacity = chartO.toFixed(3);
    rise(S.kpi, t, T.result + 0.1, 0.7, 16);

    // Particles: per round, violet from each hospital to the aggregator, then cyan out.
    S.parts.forEach((e, i) => {
      let o = 0, x = 0, y = 0, col = VIOLET;
      if (t > T.train && t < T.trainEnd + per) {
        const k = Math.floor((t - T.train) / per);
        const u = ((t - T.train) / per) - k;
        if (i < 9) {
          const hosp = i % 3, lag = Math.floor(i / 3) * 0.12;
          const v = clamp((u - lag) / 0.62);
          if (v > 0 && v < 1 && k < R) { [x, y] = bez(...S.paths[hosp], ease.inOutSine(v)); o = Math.sin(Math.PI * v); }
        } else {
          const v = clamp((u - 0.55 - (i - 9) * 0.08) / 0.42);
          if (v > 0 && v < 1 && k < R) { [x, y] = bez(...S.outPath, ease.inOutSine(v)); o = Math.sin(Math.PI * v); col = CYAN; }
        }
      }
      e.style.left = `${x}px`; e.style.top = `${y}px`;
      e.style.opacity = o.toFixed(3);
      e.style.background = `rgba(${col},.95)`;
      e.style.boxShadow = `0 0 14px 2px rgba(${col},.5)`;
    });
    const pulse = t > T.train && t < T.trainEnd ? 0.5 + 0.5 * Math.sin(((t - T.train) / per) * Math.PI * 2) : 0;
    S.agg.style.boxShadow = `0 0 ${(40 * pulse).toFixed(1)}px rgba(${VIOLET},${(0.35 * pulse).toFixed(3)})`;

    // Outro
    const oa = T.outro + 0.05;
    assembleMark(S.outLogo, seg(t, oa, oa + 0.9));
    revealWordmark(S.outLogo, seg(t, oa + 0.35, oa + 1.1));
    const fade = 1 - ease.inOut(seg(t, D - 0.6, D));
    put(S.out, { o: (t >= oa ? 1 : 0) * fade });
    rise(S.outLine, t, oa + 0.6, 0.7, 24, D, 0.6);
    rise(S.outNote, t, oa + 0.9, 0.6, 12, D, 0.6);
    rise(S.outUrl, t, oa + 1.1, 0.6, 12, D, 0.6);

    S.cap.render(t);
  },
};
