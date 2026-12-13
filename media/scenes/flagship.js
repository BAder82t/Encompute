// Animation 1: Computing without seeing the data (flagship, ~20 s).
// Every number comes from recordings/v0.3.5/flagship.json (capture_flagship.py);
// the code panel shows source/flagship_snippet.py, the file that run executed.

import { h, put, seg, ease, win, rise, lerp, rng, bez, fmtBytes, clamp } from "../components/runtime.js";
import { background, cornerLogo, steps, captions, tag } from "../components/chrome.js";
import { buildLogo, assembleMark, revealWordmark } from "../components/logo.js";
import { highlightLine, locate } from "../components/code.js";

const D = 20;
const T = {
  introOut: 2.5, code: 2.4, codeOut: 5.7, enc: 5.6, send: 8.0, compute: 9.8,
  back: 12.6, result: 13.8, outro: 16.7, end: D,
};

/** Superscript exponent formatting: 8.72e-05 -> "8.7 × 10⁻⁵". */
function sci(v, d = 1) {
  const [m, e] = v.toExponential(d).split("e");
  return `${m} × 10<sup class="x">${String(Number(e)).replace("-", "−")}</sup>`;
}

function facts(f) {
  const ex = f.explain;
  const grab = (re) => { const m = ex.match(re); if (!m) throw new Error(`explain lacks ${re}`); return m[1]; };
  return {
    scheme: grab(/scheme\s+(CKKS, OpenFHE [\d.]+)/),
    security: grab(/security\s+(\d+-bit classical)/),
    ring: Number(grab(/ring dimension\s+(\d+)/)),
    depth: grab(/multiplicative depth\s+(\d+)/),
    ctMul: grab(/ciphertext multiplies\s+(\d+)/),
    rot: grab(/rotations\s+(\d+)/),
    sigRange: grab(/sigmoid over \[([^\]]+)\]/).split(",").map((s) => Number(s).toFixed(1)).join(", "),
    sigDeg: grab(/sigmoid over \[[^\]]+\], degree (\d+)/),
  };
}

const LAYOUT = {
  wide: {
    intro: { markH: 104, y: 300, head: 92, headY: 520, subY: 650, sub: 32 },
    code: { x: 185, y: 188, w: 1120, size: 26, lh: 1.55, pad: 30 },
    side: { x: 1351, w: 384 },
    client: { x: 140, y: 196, w: 620, h: 664 },
    evalr: { x: 1160, y: 196, w: 620, h: 664 },
    reqY: 0.36, respY: 0.80, vertical: false,
    cg: { chipTop: 136, pitch: 64, chipH: 52, moreTop: 270, hexTop: 330, hexRows: 6, hexPitch: 34, keyTop: 586, opTop: 232, opH: 92, opGap: 18 },
    result: { w: 860 },
    cap: { size: 34, bottom: 60 },
    outro: { markH: 92, y: 250, head: 72, headY: 450, urlY: 580, noteY: 700 },
  },
  square: {
    intro: { markH: 84, y: 300, head: 64, headY: 500, subY: 600, sub: 28 },
    code: { x: 60, y: 168, w: 960, size: 21.5, lh: 1.55, pad: 26 },
    side: null,
    client: { x: 60, y: 150, w: 960, h: 330 },
    evalr: { x: 60, y: 610, w: 960, h: 330 },
    reqY: 0.3, respY: 0.7, vertical: true,
    cg: { chipTop: 112, pitch: 58, chipH: 48, moreTop: 230, hexTop: 72, hexRows: 5, hexPitch: 30, keyTop: 262, opTop: 76, opH: 68, opGap: 12 },
    result: { w: 900 },
    cap: { size: 28, bottom: 52 },
    outro: { markH: 80, y: 250, head: 54, headY: 430, urlY: 560, noteY: 660 },
  },
};

export default {
  duration: D,
  poster: 11.4,
  data: ["flagship.json"],
  text: ["source/flagship_snippet.py", "recordings/v0.3.5/flagship.log"],

  setup(ctx) {
    const { stage, data, format } = ctx;
    const L = LAYOUT[format];
    const W = ctx.W, H = ctx.H;
    const f = data.flagship;
    // The machine the timings were measured on, from the capture log's header.
    const machine = /^# machine: [^;]+; ([^;]+);/m.exec(data.text["flagship.log"]);
    if (!machine) throw new Error("flagship.log has no machine line");
    const cpu = machine[1].trim();
    const F = facts(f);
    const S = (this.s = { L, F, f, W, H });
    const G = L.cg;

    S.bg = background(stage);

    // ── Scene 1 / 8: logo lockup and headline ───────────────────────────
    const lock = h(`<div class="abs"></div>`);
    stage.appendChild(lock);
    S.lockLogo = buildLogo(lock, { height: L.intro.markH, wordmark: true });
    lock.style.left = `${(W - S.lockLogo.width) / 2}px`;
    lock.style.top = `${L.intro.y - L.intro.markH / 2}px`;
    S.lock = lock;
    S.head = h(`<div class="abs t-display" style="left:0;right:0;top:${L.intro.headY}px;text-align:center;font-size:${L.intro.head}px;white-space:nowrap">Compute on encrypted data.</div>`);
    S.sub = h(`<div class="abs t-body" style="left:0;right:0;top:${L.intro.subY}px;text-align:center;font-size:${L.intro.sub}px;white-space:nowrap">Encompute compiles Python into encrypted computation.</div>`);
    stage.append(S.head, S.sub);

    // Chrome
    S.corner = cornerLogo(stage, format === "wide" ? { x: 72, y: 52, height: 40 } : { x: 56, y: 48, height: 34 });
    S.steps = steps(stage, ["Write", "Encrypt", "Compute", "Decrypt"],
      format === "wide" ? { y: 54, gap: 40, size: 20 } : { y: 104, gap: 26, size: 17 });
    S.tag = tag(stage, "measured", `Measured · v${f.encompute_version}`, format === "wide" ? { right: 72, top: 56 } : { right: 56, top: 50 });

    // ── Scene 2: code panel ─────────────────────────────────────────────
    const C = L.code;
    const lines = data.text["flagship_snippet.py"].split("\n");
    const lhpx = C.size * C.lh;
    const codeH = 64 + C.pad * 2 + lines.length * lhpx;
    const code = h(`<div class="panel" style="left:${C.x}px;top:${C.y}px;width:${C.w}px;height:${codeH}px">
      <div class="panel-head"><div class="dots"><i></i><i></i><i></i></div><span class="t-mono" style="font-size:${Math.round(C.size * 0.8)}px">flagship_snippet.py</span>
      <span style="margin-left:auto" class="c-faint">the code that produced every number in this video</span></div>
      <div class="code" style="position:relative;padding:${C.pad}px ${C.pad + 10}px;font-size:${C.size}px;line-height:${C.lh}"></div></div>`);
    if (format === "square") code.querySelector(".panel-head span:last-child").textContent = "the code behind every number";
    const body = code.querySelector(".code");
    // Monospace advance, measured.
    const probe = h(`<span class="code" style="position:absolute;visibility:hidden;font-size:${C.size}px">MMMMMMMMMM</span>`);
    stage.appendChild(probe);
    const cw = probe.getBoundingClientRect().width / 10;
    probe.remove();
    const marks = [
      { text: "secret[Tensor[32], -1.0:1.0]", color: "var(--cyan)", t: 3.5 },
      { text: 'mode="encrypted"', color: "var(--cyan)", t: 4.4 },
    ].map((m) => {
      const [li, col] = locate(lines, m.text);
      const n = h(`<div class="abs" style="left:${C.pad + 10 + col * cw - 6}px;top:${C.pad + li * lhpx + 3}px;width:${m.text.length * cw + 12}px;height:${lhpx - 6}px;border-radius:8px;background:rgba(34,211,238,.13);box-shadow:inset 0 0 0 1.5px rgba(34,211,238,.55)"></div>`);
      body.appendChild(n);
      return { ...m, n, li };
    });
    S.lineEls = lines.map((ln) => {
      const e = h(`<span class="ln">${highlightLine(ln) || " "}</span>`);
      body.appendChild(e);
      return e;
    });
    stage.appendChild(code);
    S.code = code;
    S.marks = marks;

    // Side column: what the compiler chose (from explain()).
    if (L.side) {
      const sd = L.side;
      const rows = [["scheme", F.scheme], ["security", F.security.replace(" classical", "")], ["ring dimension", F.ring.toLocaleString("en-US")], ["mult. depth", F.depth]];
      S.chose = h(`<div class="panel" style="left:${sd.x}px;top:${C.y}px;width:${sd.w}px;padding:26px 28px">
        <div class="t-label" style="margin-bottom:18px;white-space:nowrap">Compiler chose</div>
        ${rows.map(([k, v]) => `<div style="display:flex;justify-content:space-between;gap:12px;height:46px;align-items:center;border-top:1px solid var(--line);font-size:21px;white-space:nowrap"><span class="c-faint">${k}</span><span class="t-mono" style="font-size:20px;color:var(--text)">${v}</span></div>`).join("")}
      </div>`);
      stage.appendChild(S.chose);
      const callY = (li) => C.y + 64 + C.pad + li * lhpx + lhpx / 2 - 24;
      S.call1 = h(`<div class="abs pill cyan" style="left:${sd.x}px;top:${callY(marks[0].li)}px"><span class="dot"></span>secret input, range [−1, 1]</div>`);
      S.call2 = h(`<div class="abs pill cyan" style="left:${sd.x}px;top:${callY(marks[1].li)}px"><span class="dot"></span>runs on ciphertext</div>`);
      stage.append(S.call1, S.call2);
    } else {
      const rows = [F.scheme, F.security.replace(" classical", " security"), `ring dimension ${F.ring.toLocaleString("en-US")}`, `depth ${F.depth}`];
      S.chose = h(`<div class="abs" style="left:${C.x}px;width:${C.w}px;top:${C.y + codeH + 22}px;display:flex;flex-wrap:wrap;gap:12px;justify-content:center">
        ${rows.map((r) => `<span class="pill" style="height:42px;font-size:19px">${r}</span>`).join("")}</div>`);
      stage.appendChild(S.chose);
    }

    // ── Scenes 3–7: client and evaluator ────────────────────────────────
    const cl = L.client, ev = L.evalr;
    const client = h(`<div class="panel" style="left:${cl.x}px;top:${cl.y}px;width:${cl.w}px;height:${cl.h}px">
      <div class="panel-head"><span style="color:var(--text);font-size:24px">Client</span><span class="c-faint" style="margin-left:auto">your machine · holds the keys</span></div></div>`);
    const evaluator = h(`<div class="panel" style="left:${ev.x}px;top:${ev.y}px;width:${ev.w}px;height:${ev.h}px">
      <div class="panel-head"><span style="color:var(--text);font-size:24px">Evaluator</span><span class="c-faint" style="margin-left:auto">separate process · untrusted</span></div></div>`);
    stage.append(client, evaluator);
    S.client = client;
    S.evaluator = evaluator;

    const wide = format === "wide";
    const ctxW = W;
    // Client contents
    const inX = 32;
    const colW = wide ? cl.w - 64 : (cl.w - 96) / 2;
    const chipW = (colW - 3 * 12) / 4;
    S.inLabel = h(`<div class="abs t-label" style="left:${inX}px;top:${wide ? 92 : 72}px">Input x · ${f.n_inputs} numbers</div>`);
    client.appendChild(S.inLabel);
    S.chips = f.inputs_first8.map((v, i) => {
      const c = h(`<div class="abs t-mono center" style="left:${inX + (i % 4) * (chipW + 12)}px;top:${G.chipTop + Math.floor(i / 4) * G.pitch}px;width:${chipW}px;height:${G.chipH}px;border-radius:10px;border:1px solid var(--line-2);background:var(--surface-2);font-size:${wide ? 22 : 19}px;color:var(--text)">${(v < 0 ? "−" : "") + Math.abs(v).toFixed(4)}</div>`);
      client.appendChild(c);
      return { c, v };
    });
    S.more = h(`<div class="abs c-faint" style="left:${inX}px;top:${G.moreTop}px;font-size:20px">+ ${f.n_inputs - 8} more values</div>`);
    client.appendChild(S.more);

    const hexX = wide ? inX : inX + colW + 32;
    const hexTop = G.hexTop;
    S.hexLabel = h(`<div class="abs t-label" style="left:${hexX}px;top:${hexTop}px;white-space:nowrap">Ciphertext · <span class="c-cyan">${fmtBytes(f.request_bytes)}</span></div>`);
    client.appendChild(S.hexLabel);
    const hex = f.request_hex_sample;
    const perRow = wide ? 32 : 24;
    const nRows = G.hexRows;
    S.hexRows = [];
    for (let r = 0; r < nRows; r++) {
      const s = hex.slice(r * perRow, (r + 1) * perRow).padEnd(perRow, "0");
      const grouped = s.match(/.{1,8}/g).join(" ");
      const e = h(`<div class="abs t-mono" style="left:${hexX}px;top:${hexTop + 40 + r * G.hexPitch}px;font-size:${wide ? 21 : 18}px;color:#67E8F9;letter-spacing:.02em;white-space:nowrap">${grouped}</div>`);
      client.appendChild(e);
      S.hexRows.push({ e, s: grouped });
    }
    S.keyPill = h(`<div class="abs pill violet" style="left:${inX}px;top:${G.keyTop}px"><span class="dot"></span>secret key · ${fmtBytes(f.client_keys["secret.key"])} · never sent</div>`);
    client.appendChild(S.keyPill);

    // Evaluator contents
    const info = f.evaluator_info;
    S.infoRows = [["role", info.role], ["holds_secret_keys", String(info.holds_secret_keys)]].map(([k, v], i) => {
      const e = h(`<div class="abs t-mono" style="left:32px;top:${92 + i * 40}px;font-size:${wide ? 21 : 19}px;white-space:nowrap"><span class="c-faint">${k.padEnd(18, " ")}</span><span style="color:${k === "holds_secret_keys" ? "var(--green)" : "var(--text)"}">${v}</span></div>`);
      evaluator.appendChild(e);
      return e;
    });
    S.infoSrc = h(`<div class="abs c-faint" style="left:32px;top:${92 + 2 * 40 + 2}px;font-size:18px">from the evaluator's /v1/info</div>`);
    evaluator.appendChild(S.infoSrc);
    const ops = [
      ["dot(weights, x)", `${F.ctMul} ciphertext multiplies, ${F.rot} rotations`],
      ["+ bias", "plaintext addition"],
      ["sigmoid(·)", `degree-${F.sigDeg} polynomial on [${F.sigRange.replace(", ", ", ")}]`],
    ];
    const opX = wide ? 32 : ev.w / 2 - 8;
    const opW = wide ? ev.w - 64 : ev.w / 2 - 24;
    const opTop = G.opTop;
    const opH = G.opH;
    S.ops = ops.map(([name, sub], i) => {
      const e = h(`<div class="abs" style="left:${opX}px;top:${opTop + i * (opH + G.opGap)}px;width:${opW}px;height:${opH}px;border-radius:14px;border:1px solid var(--line-2);background:var(--surface);overflow:hidden">
        <div class="abs fill" style="left:0;top:0;bottom:0;width:0;background:linear-gradient(90deg, rgba(34,211,238,.0), rgba(34,211,238,.16))"></div>
        <div class="abs t-mono" style="left:22px;top:${wide ? 16 : 9}px;font-size:${wide ? 25 : 21}px;color:var(--text);white-space:nowrap">${name}</div>
        <div class="abs" style="left:22px;top:${wide ? 52 : 40}px;font-size:${wide ? 19 : 16}px;color:var(--text-3);white-space:nowrap">${sub}</div>
        <div class="abs t-mono hexs" style="right:20px;top:${wide ? 30 : 24}px;font-size:${wide ? 18 : 16}px;color:rgba(103,232,249,.75);white-space:nowrap"></div></div>`);
      evaluator.appendChild(e);
      return { e, fill: e.querySelector(".fill"), hexs: e.querySelector(".hexs") };
    });
    const ms = Math.round(f.bench.evaluate_ms);
    S.opStats = h(`<div class="abs" style="left:32px;top:${ev.h - (wide ? 74 : 64)}px;display:flex;gap:${wide ? 12 : 8}px;white-space:nowrap">
      <span class="pill" style="height:${wide ? 44 : 38}px;font-size:${wide ? 20 : 17}px">depth ${F.depth}</span>
      ${wide ? `<span class="pill" style="height:44px;font-size:20px">0 bootstraps</span>` : ""}
      <span class="pill cyan" style="height:${wide ? 44 : 38}px;font-size:${wide ? 20 : 17}px">evaluation ${ms} ms</span></div>`);
    evaluator.appendChild(S.opStats);
    if (!/bootstraps\s+0/.test(f.explain)) throw new Error("explain no longer reports 0 bootstraps");

    // Channel: request (client -> evaluator) and response (back).
    const chan = h(`<div class="layer"></div>`);
    stage.appendChild(chan);
    S.chan = chan;
    const pathFor = (k) => {
      if (!L.vertical) {
        const y = cl.y + cl.h * k;
        return [[cl.x + cl.w + 18, y], [cl.x + cl.w + 160, y], [ev.x - 160, y], [ev.x - 18, y]];
      }
      const x = cl.x + cl.w * k;
      return [[x, cl.y + cl.h + 14], [x, cl.y + cl.h + 50], [x, ev.y - 50], [x, ev.y - 14]];
    };
    S.req = pathFor(L.reqY);
    S.resp = pathFor(L.respY).slice().reverse();
    const line = (p, color) => {
      const [a, , , b] = p;
      const len = Math.hypot(b[0] - a[0], b[1] - a[1]);
      const ang = Math.atan2(b[1] - a[1], b[0] - a[0]) * 180 / Math.PI;
      const e = h(`<div class="abs" style="left:${a[0]}px;top:${a[1] - 1}px;width:${len}px;height:2px;transform-origin:0 50%;transform:rotate(${ang}deg);background:repeating-linear-gradient(90deg, ${color} 0 8px, transparent 8px 16px);opacity:.45"></div>`);
      chan.appendChild(e);
      return e;
    };
    S.reqLine = line(S.req, "rgba(34,211,238,.8)");
    S.respLine = line(S.resp, "rgba(139,92,246,.9)");
    const mid = (p) => [(p[0][0] + p[3][0]) / 2, (p[0][1] + p[3][1]) / 2];
    const [rx, ry] = mid(S.req), [sx, sy] = mid(S.resp);
    const lab = (x, y, html, dy) => {
      const e = h(`<div class="abs" style="left:${x - 200}px;top:${y + dy}px;width:400px;text-align:center;font-size:${wide ? 20 : 18}px;color:var(--text-2);white-space:nowrap">${html}</div>`);
      chan.appendChild(e);
      return e;
    };
    if (wide) {
      S.reqLab = lab(rx, ry, `ciphertext <span class="c-cyan">${fmtBytes(f.request_bytes)}</span>`, -48);
      S.keyLab = lab(rx, ry, `public eval keys ${fmtBytes(f.client_keys["eval.keys"])}`, 18);
      S.respLab = lab(sx, sy, `encrypted result <span style="color:#B79CFF">${fmtBytes(f.response_bytes)}</span>`, 18);
    } else {
      // Vertical channel: request label right of its line (upper half),
      // response label left of its line (lower half), so they never meet.
      const side = (x, y, html, alignRight) => {
        const e = h(`<div class="abs" style="${alignRight ? `right:${ctxW - x + 18}px` : `left:${x + 18}px`};top:${y}px;font-size:18px;color:var(--text-2);white-space:nowrap">${html}</div>`);
        chan.appendChild(e);
        return e;
      };
      const top = L.client.y + L.client.h, bot = L.evalr.y;
      S.reqLab = side(S.req[0][0], top + 22, `ciphertext <span class="c-cyan">${fmtBytes(f.request_bytes)}</span> + public keys`, false);
      S.keyLab = null;
      S.respLab = side(S.resp[3][0], bot - 46, `encrypted result <span style="color:#B79CFF">${fmtBytes(f.response_bytes)}</span>`, true);
    }
    S.packets = Array.from({ length: 12 }, (_, i) => {
      const e = h(`<div class="abs" style="left:0;top:0;width:16px;height:16px;margin:-8px 0 0 -8px;border-radius:4px"></div>`);
      chan.appendChild(e);
      return e;
    });

    // ── Scene 7: result card ────────────────────────────────────────────
    const R = L.result;
    const resultCard = h(`<div class="panel" style="background:#0A1122;left:${(W - R.w) / 2}px;top:${wide ? 214 : 250}px;width:${R.w}px;padding:${wide ? "40px 52px" : "34px 40px"}">
      <div style="display:flex;align-items:center;justify-content:space-between"><div class="t-label">Decrypted on the client</div><div class="tag measured">Measured run</div></div>
      <div class="t-mono t-num c-cyan" style="font-size:${wide ? 112 : 96}px;letter-spacing:-.03em;margin:${wide ? "22px 0 26px" : "18px 0 20px"};line-height:1">${f.encrypted.toFixed(6)}</div>
      <div class="rrow"><span class="c-faint">plaintext reference</span><span class="t-mono">${f.reference.toFixed(6)}</span></div>
      <div class="rrow"><span class="c-faint">absolute error</span><span class="t-mono"><span class="c-green">${sci(f.abs_error)}</span><span class="c-faint">  ≤ declared 10<sup class="x">${String(Math.log10(f.declared_precision)).replace("-", "−")}</sup></span></span></div>
      <div class="rrow"><span class="c-faint">${f.test_cases} sampled encrypted inputs</span><span class="t-mono">max error ${sci(f.test_max_error)}</span></div>
    </div>`);
    resultCard.querySelectorAll(".rrow").forEach((r) => {
      r.style.cssText = `display:flex;justify-content:space-between;align-items:center;height:${wide ? 64 : 58}px;border-top:1px solid var(--line);font-size:${wide ? 26 : 23}px;white-space:nowrap;gap:20px`;
    });
    stage.appendChild(resultCard);
    S.result = resultCard;
    S.resultFoot = h(`<div class="abs c-faint" style="left:0;right:0;top:${wide ? 770 : 720}px;text-align:center;font-size:${wide ? 21 : 18}px;white-space:nowrap">Encompute v${f.encompute_version} release build · CKKS on OpenFHE · ${cpu}</div>`);
    stage.appendChild(S.resultFoot);

    // ── Scene 8: outro ──────────────────────────────────────────────────
    const O = L.outro;
    const out = h(`<div class="abs"></div>`);
    stage.appendChild(out);
    S.outLogo = buildLogo(out, { height: O.markH, wordmark: true });
    out.style.left = `${(W - S.outLogo.width) / 2}px`;
    out.style.top = `${O.y - O.markH / 2}px`;
    S.out = out;
    S.tagline = h(`<div class="abs t-title" data-wrap style="left:0;right:0;top:${O.headY}px;text-align:center;font-size:${O.head}px;white-space:nowrap">Your data. Your keys. <span class="c-cyan">Protected computation.</span></div>`);
    if (!wide) S.tagline.innerHTML = `Your data. Your keys.<br><span class="c-cyan">Protected computation.</span>`;
    if (!wide) S.tagline.style.whiteSpace = "normal";
    S.url = h(`<div class="abs center" style="left:0;right:0;top:${O.urlY + (wide ? 0 : 40)}px"><span class="pill t-mono" style="font-size:${wide ? 24 : 21}px;height:54px;padding:0 26px;color:var(--text)">github.com/BAder82t/Encompute</span></div>`);
    S.note = h(`<div class="abs c-faint" data-wrap style="left:${wide ? 0 : 70}px;right:${wide ? 0 : 70}px;top:${O.noteY + (wide ? 0 : 40)}px;text-align:center;font-size:${wide ? 22 : 19}px;line-height:1.5">The client generates and keeps the secret key. The evaluator receives ciphertext and public<br>evaluation keys only. Threat model: an honest-but-curious evaluator.</div>`);
    if (!wide) S.note.innerHTML = "The client generates and keeps the secret key. The evaluator receives ciphertext and public evaluation keys only. Threat model: an honest-but-curious evaluator.";
    stage.append(S.tagline, S.url, S.note);

    const capsSquare = [
      [T.code, T.codeOut, `Mark an input <em>secret</em>. Encompute does the rest.`],
      [T.enc, T.send, `${f.n_inputs} numbers become <em>${fmtBytes(f.request_bytes)}</em> of ciphertext.`],
      [T.send, T.compute, `The evaluator never gets the <em>secret key</em>.`],
      [T.compute, T.back, `It computes on ciphertext, never on your data.`],
      [T.back, T.result, `The result travels back still encrypted.`],
      [T.result, T.outro - 0.1, `Decrypted on the client, within the declared precision.`],
    ];
    S.cap = captions(stage, !wide ? capsSquare : [
      [T.code, T.codeOut, `Mark an input <em>secret</em>. Encompute compiles the function for encrypted data.`],
      [T.enc, T.send, `${f.n_inputs} numbers become <em>${fmtBytes(f.request_bytes)}</em> of CKKS ciphertext, on your machine.`],
      [T.send, T.compute, `The evaluator gets ciphertext and public keys. <em>Never the secret key.</em>`],
      [T.compute, T.back, `It computes on ciphertext: multiplications, rotations, a polynomial sigmoid.`],
      [T.back, T.result, `The result travels back still encrypted.`],
      [T.result, T.outro - 0.1, `Decrypted on the client: the same answer, within the declared precision.`],
    ], L.cap);
  },

  render(t) {
    const S = this.s;
    const { L, f } = S;
    const wide = !L.vertical;
    S.bg.render(t);

    // Scene 1: lockup assembles, headline rises, all exit by 2.5 s.
    const introOut = ease.in(seg(t, 2.05, T.introOut));
    assembleMark(S.lockLogo, seg(t, 0.05, 1.05));
    revealWordmark(S.lockLogo, seg(t, 0.55, 1.35));
    put(S.lock, { o: (t < 2.6 ? 1 : 0) * (1 - introOut), y: -introOut * 30 });
    rise(S.head, t, 0.85, 0.7, 30, T.introOut, 0.45);
    rise(S.sub, t, 1.15, 0.7, 24, T.introOut, 0.45);

    // Chrome
    const chromeO = win(t, T.code, T.outro, 0.5, 0.45);
    S.corner.render(chromeO);
    S.tag.render(chromeO);
    let active = 0;
    if (t >= T.enc) active = 1;
    if (t >= T.send) active = 2;
    if (t >= T.back) active = 3;
    S.steps.render(chromeO, active);

    // Scene 2: code panel
    const codeO = win(t, T.code, T.codeOut, 0.5, 0.45);
    const codeExit = ease.in(seg(t, T.codeOut - 0.45, T.codeOut));
    put(S.code, { o: codeO, y: (1 - ease.outQuint(seg(t, T.code, T.code + 0.7))) * 30, x: wide ? -codeExit * 80 : 0, s: 1 - codeExit * 0.03 });
    S.lineEls.forEach((e, i) => {
      const p = ease.outQuint(seg(t, T.code + 0.15 + i * 0.045, T.code + 0.55 + i * 0.045));
      e.style.opacity = p.toFixed(3);
      e.style.transform = `translateX(${((1 - p) * 14).toFixed(1)}px)`;
    });
    S.marks.forEach((m) => { m.n.style.opacity = ease.out(seg(t, m.t, m.t + 0.4)).toFixed(3); });
    if (L.side) {
      rise(S.chose, t, T.code + 0.7, 0.7, 24, T.codeOut, 0.45);
      rise(S.call1, t, S.marks[0].t + 0.1, 0.5, 14, T.codeOut, 0.45);
      rise(S.call2, t, S.marks[1].t + 0.1, 0.5, 14, T.codeOut, 0.45);
    } else {
      rise(S.chose, t, T.code + 1.2, 0.7, 18, T.codeOut, 0.45);
    }

    // Scenes 3–7: panels
    const panO = win(t, T.enc, T.outro, 0.55, 0.45);
    const dim = 1 - ease.inOut(seg(t, T.result - 0.15, T.result + 0.35));
    const pIn = ease.outQuint(seg(t, T.enc, T.enc + 0.8));
    put(S.client, { o: panO * dim, y: (1 - pIn) * 30 });
    const pEv = ease.outQuint(seg(t, T.enc + 0.25, T.enc + 1.05));
    put(S.evaluator, { o: win(t, T.enc + 0.25, T.outro, 0.55, 0.45) * dim, y: (1 - pEv) * 30 });

    // Inputs then encryption: chips scramble into hex.
    const encP = seg(t, T.enc + 0.9, T.enc + 1.8);
    S.chips.forEach(({ c, v }, i) => {
      const local = clamp(encP * 1.6 - i * 0.075);
      const shown = (v < 0 ? "−" : "") + Math.abs(v).toFixed(4);
      if (local <= 0) { c.textContent = shown; c.style.color = "var(--text)"; c.style.borderColor = "var(--line-2)"; }
      else {
        const R = rng(i * 977 + Math.floor(t * 6));
        c.textContent = Array.from({ length: 7 }, () => "0123456789abcdef"[Math.floor(R() * 16)]).join("");
        c.style.color = "#67E8F9";
        c.style.borderColor = "rgba(34,211,238,.45)";
      }
    });
    S.inLabel.style.opacity = (1 - 0.4 * encP).toFixed(3);
    rise(S.hexLabel, t, T.enc + 1.5, 0.6, 14);
    S.hexRows.forEach(({ e, s }, r) => {
      const p = seg(t, T.enc + 1.6 + r * 0.1, T.enc + 2.1 + r * 0.1);
      e.textContent = s.slice(0, Math.round(p * s.length));
    });
    rise(S.keyPill, t, T.enc + 0.6, 0.6, 14);
    rise(S.more, t, T.enc + 0.5, 0.5, 8);

    // Evaluator info, ops
    S.infoRows.forEach((e, i) => rise(e, t, T.send + 0.4 + i * 0.15, 0.5, 10));
    rise(S.infoSrc, t, T.send + 0.8, 0.5, 8);
    S.ops.forEach((o, i) => {
      const a = T.compute + 0.15 + i * 0.75;
      rise(o.e, t, T.send + 0.9 + i * 0.12, 0.6, 14);
      const p = ease.inOut(seg(t, a, a + 0.7));
      o.fill.style.width = `${(p * 100).toFixed(1)}%`;
      const on = t >= a && t < T.result + 0.3;
      o.e.style.borderColor = on ? "rgba(34,211,238,.5)" : "var(--line-2)";
      const R = rng(i * 131 + Math.floor(t * 6));
      o.hexs.textContent = t >= a ? Array.from({ length: wide ? 8 : 6 }, () => "0123456789abcdef"[Math.floor(R() * 16)]).join("") : "";
      o.hexs.style.opacity = on ? "1" : "0.35";
    });
    rise(S.opStats, t, T.compute + 2.3, 0.6, 10);

    // Channel and packets
    const chO = win(t, T.send - 0.3, T.result + 0.2, 0.4, 0.4);
    S.chan.style.opacity = chO.toFixed(3);
    S.reqLine.style.opacity = (0.45 * win(t, T.send - 0.3, T.result + 0.2, 0.4, 0.4)).toFixed(3);
    S.respLine.style.opacity = (0.5 * win(t, T.back - 0.3, T.result + 0.2, 0.4, 0.4)).toFixed(3);
    rise(S.reqLab, t, T.send - 0.1, 0.5, 8);
    if (S.keyLab) rise(S.keyLab, t, T.send + 0.3, 0.5, 8);
    rise(S.respLab, t, T.back, 0.5, 8);
    S.packets.forEach((e, i) => {
      const goReq = t >= T.send && t < T.compute + 0.4;
      const goResp = t >= T.back && t < T.result;
      let o = 0, x = 0, y = 0, col = "";
      if (goReq) {
        const u = ((t - T.send) * 0.9 - i / S.packets.length) ;
        if (u >= 0 && u <= 1) {
          const e2 = ease.inOutSine(u);
          [x, y] = bez(...S.req, e2);
          o = Math.sin(Math.PI * u) * win(t, T.send, T.compute + 0.4, 0.2, 0.4);
          col = "34,211,238";
        }
      } else if (goResp) {
        const u = ((t - T.back) * 1.2 - (i % 6) / 6);
        if (u >= 0 && u <= 1 && i < 6) {
          [x, y] = bez(...S.resp, ease.inOutSine(u));
          o = Math.sin(Math.PI * u);
          col = "139,92,246";
        }
      }
      e.style.left = `${x}px`;
      e.style.top = `${y}px`;
      e.style.opacity = o.toFixed(3);
      if (col) {
        e.style.background = `rgba(${col},.95)`;
        e.style.boxShadow = `0 0 18px 3px rgba(${col},.45)`;
      }
    });

    // Scene 7: result
    const resO = win(t, T.result + 0.1, T.outro, 0.55, 0.45);
    const rp = ease.outQuint(seg(t, T.result + 0.1, T.result + 0.9));
    put(S.result, { o: resO, y: (1 - rp) * 36, s: 0.98 + 0.02 * rp });
    put(S.resultFoot, { o: resO * ease.out(seg(t, T.result + 0.8, T.result + 1.3)) });

    // Scene 8: outro
    const oa = T.outro + 0.05;
    assembleMark(S.outLogo, seg(t, oa, oa + 1.0));
    revealWordmark(S.outLogo, seg(t, oa + 0.45, oa + 1.25));
    const fadeAll = 1 - ease.inOut(seg(t, D - 0.7, D));
    put(S.out, { o: (t >= oa ? 1 : 0) * fadeAll });
    rise(S.tagline, t, oa + 0.8, 0.7, 26, D, 0.7);
    rise(S.url, t, oa + 1.2, 0.6, 16, D, 0.7);
    rise(S.note, t, oa + 1.5, 0.6, 12, D, 0.7);

    S.cap.render(t);
  },
};
