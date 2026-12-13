// Animation 4: Confidential AI collaboration (~28 s).
// examples/17_huggingface_peft on the v0.3.5 release: two hospitals fine-tune
// ModelCo's Transformers model with PEFT LoRA, patient-level DP-SGD and secure
// aggregation. Data: recordings/v0.3.5/collaboration.json (scripts/extract.py).
// The model diagram is schematic; every number is from the run.

import { h, put, seg, ease, win, rise, bez, clamp } from "../components/runtime.js";
import { background, cornerLogo, captions, tag } from "../components/chrome.js";
import { buildLogo, assembleMark, revealWordmark } from "../components/logo.js";
import { icon } from "../components/ui.js";

const D = 29.6;
const T = { scene: 2.8, model: 2.9, parts: 6.6, train: 10.6, trainEnd: 18.0, result: 18.9, assume: 22.6, outro: 26.3 };
const VIOLET = "139,92,246", CYAN = "34,211,238";

export default {
  duration: D,
  poster: 21.4,
  data: ["collaboration.json"],

  setup(ctx) {
    const { stage, data, format, W, version } = ctx;
    const f = data.collaboration;
    const wide = format === "wide";
    const S = (this.s = { wide, f, W });
    if (!f.development_attestation) throw new Error("expected the development-attestation run");
    S.bg = background(stage, { cyan: [0.3, 0.3], violet: [0.8, 0.7] });

    S.kicker = h(`<div class="abs t-label c-cyan" style="left:0;right:0;top:${wide ? 340 : 320}px;text-align:center">Confidential AI collaboration</div>`);
    S.title = h(`<div class="abs t-display" data-wrap style="left:0;right:0;top:${wide ? 390 : 370}px;text-align:center;font-size:${wide ? 80 : 56}px">One model. Two hospitals.<br><span class="c-cyan">Neither sees the other's notes.</span></div>`);
    S.sub = h(`<div class="abs t-body" style="left:0;right:0;top:${wide ? 600 : 560}px;text-align:center;font-size:${wide ? 30 : 24}px">Hugging Face Transformers + PEFT, governed by Encompute.</div>`);
    stage.append(S.kicker, S.title, S.sub);

    S.corner = cornerLogo(stage, wide ? { x: 72, y: 52, height: 40 } : { x: 56, y: 48, height: 34 });
    S.tag = tag(stage, "measured", wide ? `Real run · ${version} · development attestation` : "Real run · mock attestation", wide ? { right: 72, top: 56 } : { right: 56, top: 50 });

    // ── Model diagram (schematic) ──
    const mb = wide ? { x: 110, y: 168, w: 640, h: 664 } : { x: 60, y: 410, w: 960, h: 290 };
    S.mpanel = h(`<div class="panel" style="left:${mb.x}px;top:${mb.y}px;width:${mb.w}px;height:${mb.h}px">
      <div class="panel-head"><span style="color:var(--text);font-size:${wide ? 23 : 20}px">${f.model_class}</span><span class="tag concept" style="margin-left:auto;font-size:15px;padding:5px 10px">schematic</span></div></div>`);
    S.mgroup = h(`<div class="abs" style="left:0;top:0"></div>`);
    stage.appendChild(S.mgroup);
    S.mgroup.appendChild(S.mpanel);
    const mk = (x, y, w, hh, label, cls = "") => {
      const e = h(`<div class="abs center ${cls}" style="left:${x}px;top:${y}px;width:${w}px;height:${hh}px;border-radius:10px;border:1px solid var(--line-2);background:rgba(148,163,184,.07);font-size:${wide ? 18 : 15}px;color:var(--text-2);white-space:nowrap">${label}</div>`);
      S.mpanel.appendChild(e);
      return e;
    };
    S.blocks = [];
    S.loras = [];
    if (wide) {
      const x0 = 28, w = mb.w - 56;
      S.blocks.push(mk(x0, 92, w, 54, "Classifier head"));
      for (let L = 0; L < 2; L++) {
        const y = 176 + L * 196;
        const enc = h(`<div class="abs" style="left:${x0}px;top:${y}px;width:${w}px;height:170px;border-radius:14px;border:1px dashed var(--line-2)"><div class="abs t-label" style="left:16px;top:12px;font-size:15px">Encoder layer</div></div>`);
        S.mpanel.appendChild(enc);
        S.blocks.push(enc);
        const sub = ["query", "key", "value", "feed-forward"];
        const sw = [112, 112, 112, 170];
        let sx = x0 + 18;
        sub.forEach((n, i) => {
          const b = mk(sx, y + 98, sw[i], 52, n, "sub");
          S.blocks.push(b);
          if (n === "query" || n === "value") {
            const l = h(`<div class="abs center lora" style="left:${sx + 8}px;top:${y + 46}px;width:${sw[i] - 16}px;height:38px;border-radius:9px;border:1px solid rgba(34,211,238,.55);background:rgba(34,211,238,.12);font-size:15px;color:var(--cyan);white-space:nowrap">LoRA r${f.lora_rank}</div>`);
            S.mpanel.appendChild(l);
            S.loras.push(l);
          }
          sx += sw[i] + 14;
        });
      }
      S.blocks.push(mk(x0, 572, w, 54, "Embeddings"));
      S.mlegend = h(`<div class="abs" style="left:28px;top:${mb.h - 40}px;display:flex;gap:26px;font-size:17px;white-space:nowrap">
        <span style="display:flex;gap:8px;align-items:center">${icon.dot("rgba(148,163,184,.5)", 10)}<span class="c-dim">base weights, frozen</span></span>
        <span style="display:flex;gap:8px;align-items:center">${icon.dot("var(--cyan)", 10)}<span class="c-dim">LoRA adapters: ${f.adapter_params.toLocaleString("en-US")} trained parameters</span></span></div>`);
      S.mpanel.appendChild(S.mlegend);
      S.mlegend.style.top = `${mb.h - 32}px`;
    } else {
      // Horizontal: embeddings -> encoder -> encoder -> head
      const y = 84, hh = 150;
      S.blocks.push(mk(24, y + 40, 130, 70, "Embeddings"));
      for (let L = 0; L < 2; L++) {
        const x = 176 + L * 300;
        const enc = h(`<div class="abs" style="left:${x}px;top:${y - 10}px;width:280px;height:${hh + 20}px;border-radius:14px;border:1px dashed var(--line-2)"><div class="abs t-label" style="left:12px;top:8px;font-size:13px">Encoder layer</div></div>`);
        S.mpanel.appendChild(enc);
        S.blocks.push(enc);
        ["query", "key", "value"].forEach((n, i) => {
          const b = mk(x + 12 + i * 88, y + 90, 80, 44, n, "sub");
          S.blocks.push(b);
          if (n !== "key") {
            const l = h(`<div class="abs center lora" style="left:${x + 16 + i * 88}px;top:${y + 40}px;width:72px;height:34px;border-radius:8px;border:1px solid rgba(34,211,238,.55);background:rgba(34,211,238,.12);font-size:13px;color:var(--cyan);white-space:nowrap">LoRA</div>`);
            S.mpanel.appendChild(l);
            S.loras.push(l);
          }
        });
      }
      S.blocks.push(mk(796, y + 40, 140, 70, "Classifier"));
      S.mlegend = h(`<div class="abs" style="left:24px;top:${mb.h - 40}px;display:flex;gap:22px;font-size:15px;white-space:nowrap">
        <span style="display:flex;gap:8px;align-items:center">${icon.dot("rgba(148,163,184,.5)", 9)}<span class="c-dim">frozen base</span></span>
        <span style="display:flex;gap:8px;align-items:center">${icon.dot("var(--cyan)", 9)}<span class="c-dim">LoRA: ${f.adapter_params.toLocaleString("en-US")} trained parameters</span></span></div>`);
      S.mpanel.appendChild(S.mlegend);
    }
    S.mfacts = h(`<div class="abs" style="${wide ? `left:${mb.x}px;top:${mb.y + mb.h + 14}px;width:${mb.w}px` : `left:60px;top:${mb.y + mb.h + 10}px;width:960px`};display:flex;gap:10px;flex-wrap:wrap"></div>`);
    S.mfacts.innerHTML = [[f.weights, "green"], [`remote code ${f.remote_code.toLowerCase()}`, ""], [f.framework.replace(" (LoRA)", ""), ""]]
      .map(([t2, c]) => `<span class="pill ${c}" style="height:${wide ? 38 : 34}px;font-size:${wide ? 17 : 15}px;padding:0 14px">${t2}</span>`).join("");
    S.mgroup.appendChild(S.mfacts);
    S.mnote = h(`<div class="abs c-faint" data-wrap style="${wide ? `left:${mb.x}px;top:${mb.y - 40}px` : "left:60px;top:378px"};font-size:${wide ? 18 : 15}px;white-space:nowrap">ModelCo's model: ${f.model_note}</div>`);
    S.mgroup.appendChild(S.mnote);

    // ── Participants ──
    const hb = wide ? (i) => ({ x: 830 + i * 500, y: 168, w: 480, h: 250 }) : (i) => ({ x: 60 + i * 490, y: 134, w: 470, h: 200 });
    S.hosp = f.hospitals.map((hp, i) => {
      const b = hb(i);
      const L = hp.name.slice(-1).toUpperCase();
      const eps = f.epsilon.find((e) => e.asset.endsWith(hp.name.slice(-1)));
      const e = h(`<div class="panel" style="left:${b.x}px;top:${b.y}px;width:${b.w}px;height:${b.h}px">
        <div class="abs" style="left:22px;top:20px;display:flex;align-items:center;gap:14px;white-space:nowrap">
          <div class="center" style="width:40px;height:40px;border-radius:11px;background:rgba(148,163,184,.12);border:1px solid var(--line-2);font-weight:650;font-size:20px">${L}</div>
          <div><div style="font-size:${wide ? 23 : 20}px;font-weight:600">Hospital ${L}</div><div class="c-faint" style="font-size:${wide ? 17 : 15}px;margin-top:2px">${hp.notes.toLocaleString("en-US")} synthetic notes · ${hp.patients.toLocaleString("en-US")} patients</div></div></div>
        <div class="abs" style="left:22px;right:22px;top:${wide ? 88 : 82}px">
          <div class="key" style="display:flex;align-items:center;gap:10px;font-size:${wide ? 18 : 16}px;white-space:nowrap">${icon.check("var(--green)", 20)}<span class="c-dim">worker attested (mock), model key received</span></div>
          <div class="dp" style="display:flex;align-items:center;gap:10px;font-size:${wide ? 18 : 16}px;margin-top:${wide ? 10 : 12}px;white-space:nowrap">${icon.dot("var(--violet)", 10)}<span class="c-dim">per-patient clip ${f.clip}, noise ${f.noise}, sampling ${f.sampling}</span></div>
          ${wide ? `<div class="stay" style="display:flex;align-items:center;gap:10px;font-size:18px;margin-top:10px;white-space:nowrap">${icon.dot("rgba(148,163,184,.6)", 10)}<span class="c-dim">notes never leave this hospital's worker</span></div>` : ""}
          <div class="epsw" style="margin-top:${wide ? 16 : 14}px">
            <div style="display:flex;justify-content:space-between;font-size:${wide ? 17 : 15}px;white-space:nowrap"><span class="c-faint">patient-level privacy budget</span><span class="t-mono eps">ε 0.00 of ${eps.budget.toFixed(1)}</span></div>
            <div style="height:8px;border-radius:4px;background:rgba(148,163,184,.14);margin-top:9px;overflow:hidden"><div class="bar" style="height:100%;width:0;background:linear-gradient(90deg,var(--cyan),var(--violet));border-radius:4px"></div></div></div>
        </div></div>`);
      stage.appendChild(e);
      return { e, b, eps, key: e.querySelector(".key"), dp: e.querySelector(".dp"), stay: e.querySelector(".stay"), epsw: e.querySelector(".epsw"), bar: e.querySelector(".bar"), epsText: e.querySelector(".eps") };
    });

    // ── Secure aggregation strip ──
    const sa = wide ? { x: 830, y: 452, w: 980, h: 76 } : { x: 60, y: 352, w: 960, h: 0 };
    if (wide) {
      S.sagg = h(`<div class="abs center" style="left:${sa.x}px;top:${sa.y}px;width:${sa.w}px;height:${sa.h}px;border-radius:16px;border:1px solid rgba(139,92,246,.5);background:linear-gradient(90deg, rgba(139,92,246,.16), rgba(10,17,34,.9));gap:18px;white-space:nowrap">
        <span style="font-size:23px;font-weight:600">Secure aggregation</span><span class="t-mono" style="font-size:18px;color:#C4B5FD">threshold ${f.threshold}</span><span class="c-faint" style="font-size:18px">only the sum of clipped, noised updates is unmasked</span></div>`);
      stage.appendChild(S.sagg);
    }

    // ── Training rounds (same slot as the results) ──
    const rb = wide ? { x: 830, y: 576, w: 980, h: 256 } : { x: 60, y: 760, w: 960, h: 196 };
    if (!/never leave/.test(f.dataset_protection)) throw new Error("unexpected dataset protection line");
    if (f.rounds_complete !== f.rounds) throw new Error("not every round completed");
    const tickW = wide ? 16 : 14, tickG = wide ? 5 : 5;
    S.train = h(`<div class="panel" style="left:${rb.x}px;top:${rb.y}px;width:${rb.w}px;height:${rb.h}px;background:#0A1122">
      <div class="abs" style="left:28px;top:${wide ? 24 : 18}px;width:${f.rounds * (tickW + tickG)}px;white-space:nowrap">
        <div class="t-label" style="font-size:${wide ? 16 : 14}px">Federated rounds</div>
        <div style="display:flex;align-items:baseline;gap:12px;margin-top:${wide ? 8 : 4}px"><span class="c-dim" style="font-size:${wide ? 24 : 20}px">Round</span><span class="t-num rnum" style="font-size:${wide ? 56 : 42}px;font-weight:650;min-width:${wide ? 70 : 54}px">0</span><span class="c-faint" style="font-size:${wide ? 24 : 20}px">of ${f.rounds}</span></div>
        <div class="ticks" style="display:flex;gap:${tickG}px;margin-top:${wide ? 12 : 8}px">${Array.from({ length: f.rounds }, () => `<div style="width:${tickW}px;height:${wide ? 28 : 22}px;border-radius:4px;background:rgba(148,163,184,.14)"></div>`).join("")}</div>
        <div style="position:relative;margin-top:${wide ? 16 : 10}px;height:24px;font-size:${wide ? 17 : 15}px">
          <div class="abs t-mono c-faint alab" style="left:0;top:0">adapter-0</div>
          <div class="abs tsat" style="left:0;top:0;display:flex;gap:9px;align-items:center">${icon.check("var(--green)", 20)}<span class="t-mono c-green">${f.trust_result}</span></div></div>
      </div>
      <div class="abs" style="left:${wide ? 520 : 500}px;right:28px;top:${wide ? 24 : 18}px;bottom:${wide ? 24 : 18}px;border-left:1px solid var(--line);padding-left:${wide ? 32 : 26}px;white-space:nowrap">
        <div class="t-label" style="font-size:${wide ? 16 : 14}px">Privacy preview, per hospital</div>
        ${[["projected ε", `${f.projected_epsilon} of ${f.epsilon[0].budget.toFixed(0)}`], ["δ", f.delta], ["budget affords", `${f.affords_rounds} rounds`]].map(([k, v]) => `<div style="display:flex;justify-content:space-between;font-size:${wide ? 19 : 16}px;margin-top:${wide ? 12 : 7}px"><span class="c-dim">${k}</span><span class="t-mono">${v}</span></div>`).join("")}
        <div style="margin-top:${wide ? 16 : 10}px"><span class="pill green" style="height:${wide ? 34 : 30}px;font-size:${wide ? 16 : 14}px;padding:0 12px">${f.preview_result}</span></div>
      </div></div>`);
    stage.appendChild(S.train);
    S.ticks = [...S.train.querySelectorAll(".ticks > div")];
    S.rnum = S.train.querySelector(".rnum");
    S.alab = S.train.querySelector(".alab");
    S.tsat = S.train.querySelector(".tsat");

    // ── Results ──
    S.res = h(`<div class="panel" style="left:${rb.x}px;top:${rb.y}px;width:${rb.w}px;height:${rb.h}px;background:#0A1122">
      <div class="abs" style="left:28px;top:24px;right:28px;display:flex;gap:${wide ? 40 : 26}px;align-items:flex-start;white-space:nowrap">
        <div><div class="t-label" style="font-size:16px">Held-out accuracy</div>
          <div style="display:flex;align-items:baseline;gap:14px;margin-top:10px"><span class="t-num" style="font-size:${wide ? 46 : 38}px;color:var(--text-2)">${f.accuracy_before.toFixed(3)}</span><span class="c-faint" style="font-size:24px">→</span><span class="t-num c-cyan acc" style="font-size:${wide ? 64 : 52}px;font-weight:650;letter-spacing:-.02em">${f.accuracy_after.toFixed(3)}</span></div>
          <div class="c-faint" style="font-size:${wide ? 16 : 14}px;margin-top:6px">base model → adapter, synthetic test notes</div></div>
        <div style="margin-left:auto;display:flex;flex-direction:column;gap:${wide ? 14 : 10}px;font-size:${wide ? 18 : 15}px">
          <div style="display:flex;gap:10px;align-items:center">${icon.check("var(--green)", 22)}<span><span class="t-mono c-green">${f.export}</span><span class="c-faint">  as standard PEFT files</span></span></div>
          <div style="display:flex;gap:10px;align-items:center">${icon.check("var(--green)", 22)}<span><span class="c-dim">PEFT vs Encompute, max logit difference </span><span class="t-mono">${f.peft_logit_diff}</span></span></div>
          <div style="display:flex;gap:10px;align-items:center">${icon.check("var(--green)", 22)}<span><span class="c-dim">${f.attacks} attacks in the example: </span><span class="t-mono c-green">${f.attacks_result.toLowerCase()}</span></span></div>
        </div></div>
      <div class="abs c-faint" style="left:28px;bottom:${wide ? 20 : 14}px;font-size:${wide ? 16 : 14}px;white-space:nowrap">${f.source} · ${f.rounds} rounds · LoRA rank ${f.lora_rank} on ${f.targets}</div></div>`);
    stage.appendChild(S.res);

    // ── Assumptions (shown before the outro) ──
    S.assume = h(`<div class="panel" style="left:${wide ? 360 : 60}px;top:${wide ? 250 : 220}px;width:${wide ? 1200 : 960}px;padding:${wide ? "40px 48px" : "30px 34px"};background:#0A1122">
      <div class="t-label" style="margin-bottom:22px">Privacy assumptions for this run</div>
      ${[
        [`Patient-level differential privacy: ε ${f.epsilon[0].used.toFixed(2)} of ${f.epsilon[0].budget.toFixed(1)} per hospital, δ ${f.delta}. It bounds what the adapter reveals about any one patient.`],
        [`Secure aggregation, threshold ${f.threshold}: individual updates stay masked; only their sum is revealed.`],
        ["Development attestation (mock): this run has no hardware confidentiality. A production run needs a real TEE (Confidential Space support is experimental)."],
        ["A tiny local BERT, CPU training and synthetic notes. Not a benchmark for production-size models."],
      ].map(([t2], i) => `<div class="arow" data-wrap style="display:flex;gap:16px;align-items:flex-start;padding:${wide ? 14 : 10}px 0;border-top:1px solid var(--line);font-size:${wide ? 24 : 20}px;line-height:1.45;color:var(--text)">${i === 2 ? icon.dot("var(--amber)", 12).replace("display:inline-block", "display:inline-block;margin-top:11px") : icon.dot("var(--cyan)", 12).replace("display:inline-block", "display:inline-block;margin-top:11px")}<span>${t2}</span></div>`).join("")}
    </div>`);
    stage.appendChild(S.assume);

    // Flow layer
    const conn = h(`<div class="layer"></div>`);
    stage.appendChild(conn);
    S.conn = conn;
    S.parts = Array.from({ length: 10 }, () => {
      const e = h(`<div class="abs" style="left:0;top:0;width:12px;height:12px;margin:-6px 0 0 -6px;border-radius:3px"></div>`);
      conn.appendChild(e);
      return e;
    });
    const lr = S.loras.map((l) => {
      const r = { x: mb.x + parseFloat(l.style.left) + parseFloat(l.style.width) / 2, y: mb.y + parseFloat(l.style.top) + parseFloat(l.style.height) / 2 };
      return [r.x, r.y];
    });
    if (wide) {
      S.inPaths = S.hosp.map(({ b }) => {
        const p0 = [b.x + b.w / 2, b.y + b.h + 4], p3 = [b.x + b.w / 2, sa.y - 4];
        return [p0, [p0[0], p0[1] + 20], [p3[0], p3[1] - 20], p3];
      });
      S.outPaths = lr.filter((_, i) => i % 2 === 1).map((q) => {
        const p0 = [sa.x - 4, sa.y + sa.h / 2], p3 = [mb.x + mb.w + 6, q[1]];
        return [p0, [p0[0] - 50, p0[1]], [p3[0] + 50, p3[1]], p3];
      });
    } else {
      S.inPaths = S.hosp.map(({ b }) => {
        const p0 = [b.x + b.w / 2, b.y + b.h + 4], p3 = [540, mb.y - 50];
        return [p0, [p0[0], p0[1] + 30], [p3[0], p3[1] - 20], p3];
      });
      S.outPaths = lr.map((q) => [[540, mb.y - 50], [540, mb.y - 10], [q[0], q[1] - 60], [q[0], q[1] - 18]]);
    }

    const o = h(`<div class="abs"></div>`);
    stage.appendChild(o);
    S.outLogo = buildLogo(o, { height: wide ? 84 : 72, wordmark: true });
    o.style.left = `${(W - S.outLogo.width) / 2}px`;
    o.style.top = `${(wide ? 300 : 290) - (wide ? 42 : 36)}px`;
    S.out = o;
    S.outLine = h(`<div class="abs t-title" data-wrap style="left:0;right:0;top:${wide ? 430 : 410}px;text-align:center;font-size:${wide ? 62 : 48}px">Train together.<br><span class="c-cyan">Keep your data and your model.</span></div>`);
    S.outUrl = h(`<div class="abs center" style="left:0;right:0;top:${wide ? 640 : 610}px"><span class="pill t-mono" style="font-size:22px;height:50px;padding:0 24px;color:var(--text)">github.com/BAder82t/Encompute</span></div>`);
    S.outNote = h(`<div class="abs c-faint" data-wrap style="left:${wide ? 300 : 80}px;right:${wide ? 300 : 80}px;top:${wide ? 734 : 700}px;text-align:center;font-size:20px;line-height:1.5">Supported subset: sequence classification with BERT or DistilBERT. Synthetic notes; development attestation.</div>`);
    stage.append(S.outLine, S.outUrl, S.outNote);

    const caps = wide ? [
      [T.model, T.parts, "ModelCo's model stays sealed: base weights frozen, LoRA adapters trained."],
      [T.parts, T.train, "Each hospital's worker attests before it receives the model key."],
      [T.train, T.trainEnd, "Only clipped, noised adapter updates leave, through secure aggregation."],
      [T.result, T.assume, "The shared adapter learned, within each patient's privacy budget."],
    ] : [
      [T.model, T.parts, "Base weights frozen. LoRA adapters trained."],
      [T.parts, T.train, "Workers attest before they get the model key."],
      [T.train, T.trainEnd, "Only clipped, noised updates leave."],
      [T.result, T.assume, "The adapter learned, within budget."],
    ];
    S.cap = captions(stage, caps, wide ? { size: 34, bottom: 60 } : { size: 28, bottom: 40 });
  },

  render(t) {
    const S = this.s;
    const { wide, f } = S;
    S.bg.render(t);
    rise(S.kicker, t, 0.2, 0.6, 16, T.scene, 0.45);
    rise(S.title, t, 0.4, 0.8, 30, T.scene, 0.45);
    rise(S.sub, t, 0.8, 0.7, 20, T.scene, 0.45);

    const end = T.assume;
    const chromeO = win(t, T.scene - 0.2, T.outro, 0.5, 0.45);
    S.corner.render(chromeO);
    S.tag.render(chromeO);

    // Model diagram: centred while it is alone, then it makes room for the hospitals
    if (wide) S.mgroup.style.transform = `translateX(${(530 * (1 - ease.inOut(seg(t, T.parts - 1.0, T.parts + 0.05)))).toFixed(2)}px)`;
    rise(S.mpanel, t, T.model, 0.8, 30, end, 0.45);
    rise(S.mnote, t, T.model + 0.4, 0.6, 10, end, 0.45);
    rise(S.mfacts, t, T.model + 1.6, 0.6, 12, end, 0.45);
    S.blocks.forEach((b, i) => {
      const p = ease.outQuint(seg(t, T.model + 0.3 + i * 0.05, T.model + 0.8 + i * 0.05));
      b.style.opacity = p.toFixed(3);
    });
    const trainP = clamp((t - T.train) / (T.trainEnd - T.train));
    S.loras.forEach((l, i) => {
      put(l, { o: ease.out(seg(t, T.model + 1.4 + i * 0.12, T.model + 1.9 + i * 0.12)), s: 0.9 + 0.1 * ease.outBack(seg(t, T.model + 1.4 + i * 0.12, T.model + 2.0 + i * 0.12)) });
      const per = (T.trainEnd - T.train) / f.rounds, k = Math.floor((t - T.train) / per), u = (t - T.train) / per - k;
      const glow = t < T.train || t > T.trainEnd + 0.3 ? 0 : u >= 0.9 && k < f.rounds ? clamp((u - 0.9) / 0.08) : k > 0 && u < 0.35 ? 1 - u / 0.35 : 0;
      l.style.boxShadow = `0 0 ${(18 * glow).toFixed(1)}px rgba(${CYAN},${(0.45 * glow).toFixed(3)})`;
      l.style.background = `rgba(34,211,238,${(0.12 + 0.18 * trainP).toFixed(3)})`;
    });
    rise(S.mlegend, t, T.model + 2.0, 0.6, 8);

    // Participants
    S.hosp.forEach((hs, i) => {
      rise(hs.e, t, T.parts + i * 0.2, 0.8, 30, end, 0.45);
      rise(hs.key, t, T.parts + 0.9 + i * 0.2, 0.5, 8);
      rise(hs.dp, t, T.parts + 1.4 + i * 0.2, 0.5, 8);
      if (hs.stay) rise(hs.stay, t, T.parts + 1.9 + i * 0.2, 0.5, 8);
      const ep = ease.inOut(seg(t, T.result + 0.4, T.result + 1.6));
      rise(hs.epsw, t, T.result + 0.2, 0.5, 6);
      hs.bar.style.width = `${(ep * 100 * hs.eps.used / hs.eps.budget).toFixed(2)}%`;
      hs.epsText.textContent = `ε ${(ep * hs.eps.used).toFixed(2)} of ${hs.eps.budget.toFixed(1)}`;
    });
    if (S.sagg) rise(S.sagg, t, T.parts + 1.8, 0.7, 14, end, 0.45);
    rise(S.res, t, T.result, 0.8, 26, end, 0.45);

    // Round counter: round k completes at the end of its particle cycle
    rise(S.train, t, T.train - 0.3, 0.6, 20, T.result, 0.35);
    const done = t < T.train ? 0 : Math.min(f.rounds, Math.floor((t - T.train) / ((T.trainEnd - T.train) / f.rounds) + 1e-6));
    const cur = Math.min(f.rounds, done + (t > T.train && done < f.rounds ? 1 : 0));
    S.rnum.textContent = String(cur);
    S.ticks.forEach((k, i) => {
      k.style.background = i < done ? "linear-gradient(180deg,var(--cyan),rgba(34,211,238,.55))" : i === done && t > T.train && done < f.rounds ? "rgba(139,92,246,.6)" : "rgba(148,163,184,.14)";
    });
    S.alab.textContent = `adapter-${done} ← round ${done}`;
    S.alab.style.opacity = done > 0 && done < f.rounds ? "1" : done === 0 ? "0" : String(1 - seg(t, T.trainEnd, T.trainEnd + 0.25));
    S.tsat.style.opacity = seg(t, T.trainEnd + 0.1, T.trainEnd + 0.4).toFixed(3);

    // Particles during training
    const R = f.rounds, per = (T.trainEnd - T.train) / R;
    S.conn.style.opacity = win(t, T.train - 0.2, T.trainEnd + 0.6, 0.3, 0.4).toFixed(3);
    S.parts.forEach((e, i) => {
      let o = 0, x = 0, y = 0, col = VIOLET;
      if (t > T.train && t < T.trainEnd) {
        const u = ((t - T.train) / per) % 1;
        if (i < 4) {
          const v = clamp((u - (i >> 1) * 0.15) / 0.5);
          if (v > 0 && v < 1) { [x, y] = bez(...S.inPaths[i % 2], ease.inOutSine(v)); o = Math.sin(Math.PI * v); }
        } else if (i - 4 < S.outPaths.length) {
          const v = clamp((u - 0.5) / 0.48);
          if (v > 0 && v < 1) { [x, y] = bez(...S.outPaths[i - 4], ease.inOutSine(v)); o = Math.sin(Math.PI * v); col = CYAN; }
        }
      }
      e.style.left = `${x}px`; e.style.top = `${y}px`; e.style.opacity = o.toFixed(3);
      e.style.background = `rgba(${col},.95)`;
      e.style.boxShadow = `0 0 14px 2px rgba(${col},.5)`;
    });

    // Assumptions
    const aO = win(t, T.assume, T.outro + 0.1, 0.5, 0.4);
    put(S.assume, { o: aO, y: (1 - ease.outQuint(seg(t, T.assume, T.assume + 0.7))) * 26 });
    S.assume.querySelectorAll(".arow").forEach((r, i) => rise(r, t, T.assume + 0.2 + i * 0.12, 0.5, 10));

    // Outro
    const oa = T.outro + 0.12;
    assembleMark(S.outLogo, seg(t, oa, oa + 0.9));
    revealWordmark(S.outLogo, seg(t, oa + 0.35, oa + 1.1));
    const fade = 1 - ease.inOut(seg(t, D - 0.6, D));
    put(S.out, { o: (t >= oa ? 1 : 0) * fade });
    rise(S.outLine, t, oa + 0.6, 0.7, 24, D, 0.6);
    rise(S.outUrl, t, oa + 0.9, 0.6, 14, D, 0.6);
    rise(S.outNote, t, oa + 1.1, 0.6, 10, D, 0.6);
    S.cap.render(t);
  },
};
