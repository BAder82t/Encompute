// Animation 5: Architecture overview (~19.6 s).
// A concept diagram built up layer by layer. It is checked against the
// released source: every connector lists the crate dependencies that justify
// it, and setup() refuses to render if any of them is missing from
// crates/*/Cargo.toml in the v0.3.5 source tarball. Statuses come from the
// support matrix in that release's docs/guide.md.
// Data: recordings/v0.3.5/architecture.json (scripts/extract_architecture.py).

import { h, svg, put, seg, ease, win, rise, clamp } from "../components/runtime.js";
import { background, cornerLogo, captions, tag } from "../components/chrome.js";
import { buildLogo, assembleMark, revealWordmark } from "../components/logo.js";

const D = 19.6;
const T = { l1: 2.6, l2: 4.4, l3: 6.6, l4: 9.0, ai: 11.0, gov: 12.8, verify: 14.6, verify2: 15.5, outro: 16.4 };

export default {
  duration: D,
  poster: 15.3,
  data: ["architecture.json"],

  setup(ctx) {
    const { stage, data, format, W, H, version } = ctx;
    const A = data.architecture;
    const wide = format === "wide";
    const S = (this.s = { wide, W });
    S.bg = background(stage, { cyan: [0.22, 0.3], violet: [0.82, 0.72] });

    // ── Checks against the released source ──
    const has = (a, b) => (A.crates[a]?.deps ?? []).includes(b);
    const checked = new Set();
    const need = (...pairs) => {
      for (const [a, b] of pairs) {
        if (!has(a, b)) throw new Error(`no dependency encompute-${a} -> encompute-${b} in the source`);
        checked.add(`${a}>${b}`);
      }
      return pairs;
    };
    // No dependency path, at any depth and with every optional feature on, may lead
    // from the evaluator crate to a client crypto crate (the last caption says so).
    const reach = new Set();
    const walk = (c) => { for (const d of A.crates[c]?.deps ?? []) if (!reach.has(d)) { reach.add(d); walk(d); } };
    walk("evaluator");
    for (const c of ["openfhe-client", "tfhe-client"]) {
      if (reach.has(c)) throw new Error(`the evaluator crate reaches ${c}`);
    }
    if (!A.crates.evaluator.optional.includes("tfhe")) throw new Error("tfhe is not optional in the evaluator");
    if (!A.crates["openfhe-client"].optional.includes("tfhe-client")) throw new Error("tfhe-client is not optional in openfhe-client");
    if (!A.crates.runtime.optional.includes("tfhe-client")) throw new Error("tfhe-client is not optional in the runtime");
    const st = (prefix, re) => {
      const k = Object.keys(A.status).find((x) => x.startsWith(prefix));
      if (!k || !re.test(A.status[k])) throw new Error(`support matrix: '${prefix}' is '${k && A.status[k]}'`);
      return A.status[k];
    };
    st("Approximate programs on OpenFHE CKKS", /production/);
    st("Exact programs on OpenFHE exact (BinFHE)", /production/);
    st("Exact programs on OpenFHE BGV", /^Supported subset/);
    st("TFHE-rs", /^Research only.*production builds refuse it/);
    st("Secure aggregation", /^Supported$/);
    st("Differential privacy", /^Supported$/);
    st("PyTorch LoRA", /^Supported subset: sequence classification with BERT or DistilBERT/);
    st("Attested key release", /^Experimental.*mock is for development only/);
    st("Confidentiality policies, planner, trust graph", /^Supported$/);
    st("Signed execution receipts", /signed claims, not proofs/);
    st("Control plane", /^Supported$/);
    st("Python SDK", /^Supported$/);

    // ── Title ──
    S.kicker = h(`<div class="abs t-label c-cyan" style="left:0;right:0;top:${wide ? 340 : 330}px;text-align:center">Architecture</div>`);
    S.title = h(`<div class="abs t-display" data-wrap style="left:0;right:0;top:${wide ? 390 : 380}px;text-align:center;font-size:${wide ? 80 : 58}px">From a Python function<br><span class="c-cyan">to encrypted execution.</span></div>`);
    S.sub = h(`<div class="abs t-body" style="left:0;right:0;top:${wide ? 600 : 560}px;text-align:center;font-size:${wide ? 30 : 24}px">Python SDK · Rust compiler · OpenFHE backends · governance</div>`);
    stage.append(S.kicker, S.title, S.sub);

    S.corner = cornerLogo(stage, wide ? { x: 72, y: 52, height: 40 } : { x: 56, y: 48, height: 34 });
    S.tag = tag(stage, "concept", wide ? `Concept · checked against the ${version} source` : `Concept · ${version} source`, wide ? { right: 72, top: 56 } : { right: 56, top: 50 });

    // ── Geometry ──
    const G = wide ? {
      sdk: { x: 110, y: 150, w: 760, h: 104 }, cli: { x: 890, y: 150, w: 380, h: 104 },
      comp: { x: 110, y: 302, w: 1070, h: 168 }, run: { x: 110, y: 518, w: 1160, h: 196 },
      be: { x: 110, y: 762, w: 1160, h: 128 }, ai: { x: 1350, y: 150, w: 460, h: 360 }, gov: { x: 1350, y: 540, w: 460, h: 350 },
      head: 16, fs: { name: 22, sub: 17, label: 15, chip: 20, chipSub: 15, row: 20, rowSub: 16 },
      ci: { top: 56, h: 88, ir: [24, 250], an: [330, 330], pl: [716, 330], plh: 40, plg: 8 },
      ri: { top: 56, h: 116, cl: [24, 360], en: [430, 300], ev: [776, 360] },
      bi: { top: 48, h: 62, x0: 24, w: 266, g: 16 },
    } : {
      sdk: { x: 60, y: 126, w: 600, h: 90 }, cli: { x: 680, y: 126, w: 340, h: 90 },
      comp: { x: 60, y: 252, w: 960, h: 150 }, run: { x: 60, y: 440, w: 960, h: 170 },
      be: { x: 60, y: 646, w: 960, h: 106 }, ai: { x: 60, y: 780, w: 470, h: 184 }, gov: { x: 550, y: 780, w: 470, h: 184 },
      head: 14, fs: { name: 19, sub: 15, label: 13, chip: 17, chipSub: 13.5, row: 16, rowSub: 0 },
      ci: { top: 48, h: 80, ir: [20, 200], an: [256, 300], pl: [596, 344], plh: 36, plg: 8 },
      ri: { top: 46, h: 106, cl: [20, 290], en: [340, 260], ev: [630, 310] },
      bi: { top: 40, h: 52, x0: 20, w: 222, g: 10 },
    };
    S.G = G;
    const fs = G.fs;
    const boxCss = "border-radius:12px;border:1px solid var(--line-2);background:rgba(148,163,184,.06)";
    const label = (text, top) => `<div class="abs t-label" style="left:${wide ? 24 : 20}px;top:${top}px;font-size:${fs.label}px">${text}</div>`;

    // ── Layer 1: SDK and CLI ──
    const card = (r, title, sub, mono) => h(`<div class="panel" style="left:${r.x}px;top:${r.y}px;width:${r.w}px;height:${r.h}px">
      <div class="abs" style="left:${wide ? 26 : 22}px;right:${wide ? 26 : 22}px;top:${wide ? 20 : 16}px;white-space:nowrap">
        <div style="font-size:${fs.name + 2}px;font-weight:600">${title}</div>
        <div class="${mono ? "t-mono" : ""} c-dim" style="font-size:${fs.sub}px;margin-top:${wide ? 10 : 7}px">${sub}</div></div></div>`);
    S.sdk = card(G.sdk, "Python SDK", wide ? "@encompute.compile · secret[Tensor[n], lo:hi] · tracing frontend" : "@encompute.compile · secret types", true);
    S.cli = card(G.cli, "CLI", "keys · run · test · verify", true);
    stage.append(S.sdk, S.cli);

    // ── Layer 2: compiler ──
    const C = G.comp, ci = G.ci;
    S.comp = h(`<div class="panel" style="left:${C.x}px;top:${C.y}px;width:${C.w}px;height:${C.h}px">${label("Compiler · Rust", G.head)}</div>`);
    const inner = (parent, x, y, w, hh, html, extra = "") => {
      const e = h(`<div class="abs" style="left:${x}px;top:${y}px;width:${w}px;height:${hh}px;${boxCss};${extra}">${html}</div>`);
      parent.appendChild(e);
      return e;
    };
    const two = (a, b, mono = false) => `<div class="abs" style="left:${wide ? 18 : 14}px;right:${wide ? 18 : 14}px;top:50%;transform:translateY(-50%);white-space:nowrap"><div style="font-size:${fs.name}px;font-weight:600">${a}</div><div class="${mono ? "t-mono " : ""}c-faint" style="font-size:${fs.sub}px;margin-top:${wide ? 6 : 4}px">${b}</div></div>`;
    const one = (a, b) => `<div class="abs" style="left:${wide ? 16 : 12}px;right:${wide ? 16 : 12}px;top:50%;transform:translateY(-50%);white-space:nowrap;font-size:${fs.sub + 1}px"><span style="font-weight:600">${a}</span><span class="c-faint"> · ${b}</span></div>`;
    S.ir = inner(S.comp, ci.ir[0], ci.top, ci.ir[1], ci.h, two("Encompute IR", "SSA · .eir text", true));
    S.an = inner(S.comp, ci.an[0], ci.top, ci.an[1], ci.h, two("Analyses", "range · overflow · privacy"));
    S.ck = inner(S.comp, ci.pl[0], ci.top, ci.pl[1], ci.plh, one("CKKS plan", "approximate"), "border-color:rgba(34,211,238,.4)");
    S.ex = inner(S.comp, ci.pl[0], ci.top + ci.plh + ci.plg, ci.pl[1], ci.plh, one("Exact plan", "integers, Booleans"), "border-color:rgba(139,92,246,.45)");
    stage.appendChild(S.comp);

    // ── Layer 3: runtime ──
    const R = G.run, ri = G.ri;
    S.run = h(`<div class="panel" style="left:${R.x}px;top:${R.y}px;width:${R.w}px;height:${R.h}px">${label("Runtime", G.head)}</div>`);
    const three = (a, b, c, accent) => `<div class="abs" style="left:${wide ? 20 : 14}px;right:${wide ? 20 : 14}px;top:50%;transform:translateY(-50%);white-space:nowrap">
      <div style="font-size:${fs.name}px;font-weight:600;color:${accent}">${a}</div>
      <div class="c-dim" style="font-size:${fs.sub}px;margin-top:${wide ? 8 : 5}px">${b}</div>
      <div class="c-faint" style="font-size:${fs.sub}px;margin-top:${wide ? 4 : 3}px">${c}</div></div>`;
    S.cl = inner(S.run, ri.cl[0], ri.top, ri.cl[1], ri.h, three("Client", "holds the secret key", "keys · encrypt · decrypt", "var(--text)"));
    S.en = inner(S.run, ri.en[0], ri.top, ri.en[1], ri.h, three("Envelopes", "versioned, checksummed", wide ? "bound to program and key" : "bound to the key", "var(--text)"), "border-style:dashed");
    S.ev = inner(S.run, ri.ev[0], ri.top, ri.ev[1], ri.h, three("Evaluator", wide ? "public evaluation keys only" : "evaluation keys only", "never links client crypto", "var(--text)"));
    stage.appendChild(S.run);

    // ── Layer 4: backends ──
    const B = G.be, bi = G.bi;
    S.be = h(`<div class="panel" style="left:${B.x}px;top:${B.y}px;width:${B.w}px;height:${B.h}px">${label("Cryptographic backends", wide ? 14 : 12)}</div>`);
    const chips = [
      ["OpenFHE CKKS", "production", "cyan"],
      ["OpenFHE BinFHE", "production", "cyan"],
      ["OpenFHE BGV", "supported subset", "plain"],
      ["TFHE-rs", wide ? "research only, off by default" : "research only", "research"],
    ];
    S.chips = chips.map(([n, s, kind], i) => {
      const x = bi.x0 + i * (bi.w + bi.g);
      const border = kind === "cyan" ? "rgba(34,211,238,.45)" : kind === "research" ? "rgba(148,163,184,.3)" : "var(--line-2)";
      const sc = kind === "cyan" ? "var(--cyan)" : "var(--text-3)";
      return inner(S.be, x, bi.top, bi.w, bi.h, `<div class="abs" style="left:${wide ? 16 : 12}px;top:50%;transform:translateY(-50%);white-space:nowrap">
        <div style="font-size:${fs.chip}px;font-weight:600;color:${kind === "research" ? "var(--text-2)" : "var(--text)"}">${n}</div>
        <div style="font-size:${fs.chipSub}px;margin-top:${wide ? 4 : 2}px;color:${sc}">${s}</div></div>`,
        `border-color:${border};${kind === "research" ? "border-style:dashed;background:transparent" : ""}`);
    });
    stage.appendChild(S.be);

    // ── Confidential AI and governance ──
    const pillCss = (kind) => ({
      supported: "color:var(--text-2);border-color:var(--line-2)",
      subset: "color:var(--text-2);border-color:var(--line-2)",
      experimental: "color:var(--amber);border-color:rgba(251,191,36,.4);background:rgba(251,191,36,.08)",
    })[kind];
    const pillText = { supported: "supported", subset: "supported subset", experimental: "experimental" };
    const group = (r, title, rows) => {
      const e = h(`<div class="panel" style="left:${r.x}px;top:${r.y}px;width:${r.w}px;height:${r.h}px">${label(title, G.head)}</div>`);
      const top0 = wide ? 56 : 44, rh = wide ? 74 : 33;
      e.rows = rows.map(([name, kind, sub], i) => {
        const row = h(`<div class="abs" style="left:${wide ? 24 : 20}px;right:${wide ? 24 : 20}px;top:${top0 + i * rh}px;height:${rh - (wide ? 8 : 4)}px;${i ? "border-top:1px solid var(--line);" : ""}white-space:nowrap">
          <div style="display:flex;align-items:center;justify-content:space-between;margin-top:${wide ? (i ? 12 : 4) : (i ? 6 : 2)}px">
            <span style="font-size:${fs.row}px;font-weight:600">${name}</span>
            <span class="pill" style="height:${wide ? 28 : 24}px;font-size:${wide ? 14 : 12.5}px;padding:0 ${wide ? 11 : 9}px;${pillCss(kind)}">${pillText[kind]}</span></div>
          ${wide && sub ? `<div class="c-faint" style="font-size:${fs.rowSub}px;margin-top:5px">${sub}</div>` : ""}</div>`);
        e.appendChild(row);
        return row;
      });
      stage.appendChild(e);
      return e;
    };
    S.ai = group(G.ai, "Confidential AI", [
      ["Secure aggregation", "supported", "bound to policies, rounds and receipts"],
      ["Differential privacy", "supported", "organization level; patient-level DP-SGD"],
      ["LoRA fine-tuning", "subset", "PyTorch; Transformers + PEFT (BERT, DistilBERT)"],
      ["Attested key release", "experimental", "Confidential Space; the mock is for development"],
    ]);
    S.gov = group(G.gov, "Governance and evidence", [
      ["Policies and planner", "supported", "trust requirements, mechanism selection"],
      ["Trust graph", "supported", "authorizations, revocations, lineage"],
      ["Signed receipts", "supported", "signed claims, not proofs"],
      ["Control plane", "supported", "OIDC · BYOK · audit"],
    ]);

    // ── Connectors (each backed by crate dependencies) ──
    const abs = (panel, box) => ({ x: panel.x + parseFloat(box.style.left), y: panel.y + parseFloat(box.style.top), w: parseFloat(box.style.width), h: parseFloat(box.style.height) });
    const IR = abs(C, S.ir), AN = abs(C, S.an), CK = abs(C, S.ck), EX = abs(C, S.ex);
    const CL = abs(R, S.cl), EN = abs(R, S.en), EV = abs(R, S.ev);
    const mid = (b) => b.y + b.h / 2, cx = (b) => b.x + b.w / 2;
    const conns = [];
    const add = (d, at, edges) => conns.push({ d, at, edges });
    const sdkX = cx(G.sdk);
    add(`M${sdkX} ${G.sdk.y + G.sdk.h} V${C.y}`, T.l2 + 0.05, need(["py", "ir"]));
    if (wide) {
      const x = G.cli.x + G.cli.w - 45;
      add(`M${x} ${G.cli.y + G.cli.h} V${R.y}`, T.l3 + 0.15, need(["cli", "runtime"], ["py", "runtime"]));
    } else {
      add(`M${cx(G.cli)} ${G.cli.y + G.cli.h} V${C.y}`, T.l2 + 0.1, need(["cli", "ir"]));
    }
    add(`M${IR.x + IR.w} ${mid(IR)} H${AN.x}`, T.l2 + 0.55, need(["analysis", "ir"]));
    const ax = AN.x + AN.w, my = mid(AN), k = (CK.x - ax) / 2;
    add(`M${ax} ${my} C${ax + k} ${my} ${CK.x - k} ${mid(CK)} ${CK.x} ${mid(CK)}`, T.l2 + 0.85, need(["ckks", "analysis"]));
    add(`M${ax} ${my} C${ax + k} ${my} ${EX.x - k} ${mid(EX)} ${EX.x} ${mid(EX)}`, T.l2 + 0.95, need(["exact", "analysis"]));
    add(`M${cx(C)} ${C.y + C.h} V${R.y}`, T.l3 + 0.05, need(["runtime", "ckks"], ["runtime", "exact"], ["runtime", "analysis"]));
    add(`M${CL.x + CL.w} ${mid(CL)} H${EN.x}`, T.l3 + 0.65, need(["runtime", "protocol"]));
    add(`M${EN.x + EN.w} ${mid(EN)} H${EV.x}`, T.l3 + 0.85, need(["evaluator", "protocol"]));
    add(`M${cx(CL)} ${CL.y + CL.h} V${B.y}`, T.l4 + 0.1, need(["runtime", "openfhe-client"], ["openfhe-client", "openfhe"], ["openfhe-client", "openfhe-exact"]));
    add(`M${cx(EV)} ${EV.y + EV.h} V${B.y}`, T.l4 + 0.2, need(["evaluator", "openfhe"], ["evaluator", "openfhe-exact"]));
    const aiEdges = need(["runtime", "secagg"], ["runtime", "privacy"], ["runtime", "training"], ["runtime", "attestation"], ["runtime", "keybroker"]);
    const govEdges = need(["runtime", "planner"], ["runtime", "trust"], ["runtime", "verification"]);
    if (wide) {
      const y0 = R.y + R.h / 2, bx = (R.x + R.w + G.ai.x) / 2;
      add(`M${R.x + R.w} ${y0} H${bx} V${G.ai.y + G.ai.h / 2} H${G.ai.x}`, T.ai + 0.1, aiEdges);
      add(`M${R.x + R.w} ${y0} H${bx} V${G.gov.y + G.gov.h / 2} H${G.gov.x}`, T.gov + 0.1, govEdges);
    } else {
      const y0 = R.y + 85, ya = G.ai.y + G.ai.h / 2;
      add(`M${R.x} ${y0} H${R.x - 24} V${ya} H${G.ai.x}`, T.ai + 0.1, aiEdges);
      add(`M${R.x + R.w} ${y0} H${R.x + R.w + 24} V${ya} H${G.gov.x + G.gov.w}`, T.gov + 0.1, govEdges);
    }
    S.checked = checked.size;

    const layer = svg("svg", { width: W, height: H, viewBox: `0 0 ${W} ${H}`, class: "layer", style: "overflow:visible" });
    stage.appendChild(layer);
    S.conns = conns.map((c) => {
      const p = svg("path", { d: c.d, fill: "none", stroke: "rgba(148,163,184,.55)", "stroke-width": wide ? 2 : 2, "stroke-linecap": "round" }, layer);
      const len = p.getTotalLength();
      p.setAttribute("stroke-dasharray", `${len} ${len}`);
      const a = p.getPointAtLength(0), b = p.getPointAtLength(len);
      const e1 = svg("circle", { cx: a.x, cy: a.y, r: 3.5, fill: "rgba(148,163,184,.8)" }, layer);
      const e2 = svg("circle", { cx: b.x, cy: b.y, r: 3.5, fill: "rgba(148,163,184,.8)" }, layer);
      const pulse = svg("circle", { r: 4.5, fill: "#22D3EE", opacity: 0 }, layer);
      return { ...c, p, len, e1, e2, pulse };
    });

    // ── Outro ──
    const o = h(`<div class="abs"></div>`);
    stage.appendChild(o);
    S.outLogo = buildLogo(o, { height: wide ? 84 : 72, wordmark: true });
    o.style.left = `${(W - S.outLogo.width) / 2}px`;
    o.style.top = `${(wide ? 300 : 290) - (wide ? 42 : 36)}px`;
    S.out = o;
    S.outLine = h(`<div class="abs t-title" data-wrap style="left:0;right:0;top:${wide ? 430 : 410}px;text-align:center;font-size:${wide ? 62 : 48}px">Your data. Your keys.<br><span class="c-cyan">Protected computation.</span></div>`);
    S.outUrl = h(`<div class="abs center" style="left:0;right:0;top:${wide ? 640 : 610}px"><span class="pill t-mono" style="font-size:22px;height:50px;padding:0 24px;color:var(--text)">github.com/BAder82t/Encompute</span></div>`);
    S.outNote = h(`<div class="abs c-faint" data-wrap style="left:${wide ? 300 : 80}px;right:${wide ? 300 : 80}px;top:${wide ? 734 : 700}px;text-align:center;font-size:20px;line-height:1.5">Concept diagram. Each connector is a crate dependency in the ${version} source; statuses are from its support matrix.</div>`);
    stage.append(S.outLine, S.outUrl, S.outNote);

    const caps = wide ? [
      [T.l1, T.l2, "Write Python. Mark what is secret."],
      [T.l2, T.l3, "The compiler checks ranges and picks the scheme from the types."],
      [T.l3, T.l4, "The client keeps the secret key. The evaluator never links client crypto."],
      [T.l4, T.ai, "OpenFHE in production. TFHE-rs stays a research feature."],
      [T.ai, T.gov, "Confidential AI: secure aggregation, differential privacy, fine-tuning."],
      [T.gov, T.verify, "Governance: policies, a trust graph and signed receipts."],
      [T.verify, T.verify2, `Each connector is backed by crate dependencies: ${S.checked} checked.`],
      [T.verify2, T.outro, "No dependency path leads from the evaluator to client crypto."],
    ] : [
      [T.l1, T.l2, "Write Python. Mark what is secret."],
      [T.l2, T.l3, "The compiler picks the scheme."],
      [T.l3, T.l4, "Only the client holds the secret key."],
      [T.l4, T.ai, "OpenFHE in production."],
      [T.ai, T.gov, "Confidential AI on top."],
      [T.gov, T.verify, "Policies, trust graph, receipts."],
      [T.verify, T.verify2, `${S.checked} crate dependencies checked.`],
      [T.verify2, T.outro, "Evaluator: no path to client crypto."],
    ];
    S.cap = captions(stage, caps, wide ? { size: 34, bottom: 60 } : { size: 28, bottom: 40 });
  },

  render(t) {
    const S = this.s;
    S.bg.render(t);
    rise(S.kicker, t, 0.2, 0.6, 16, T.l1, 0.45);
    rise(S.title, t, 0.4, 0.8, 30, T.l1, 0.45);
    rise(S.sub, t, 0.8, 0.7, 20, T.l1, 0.45);

    const end = T.outro;
    const chromeO = win(t, T.l1 - 0.2, T.outro + 0.2, 0.5, 0.45);
    S.corner.render(chromeO);
    S.tag.render(chromeO);

    rise(S.sdk, t, T.l1, 0.7, 24, end, 0.45);
    rise(S.cli, t, T.l1 + 0.15, 0.7, 24, end, 0.45);
    rise(S.comp, t, T.l2, 0.7, 24, end, 0.45);
    [S.ir, S.an, S.ck, S.ex].forEach((b, i) => rise(b, t, T.l2 + 0.25 + i * 0.25, 0.5, 10));
    rise(S.run, t, T.l3, 0.7, 24, end, 0.45);
    [S.cl, S.en, S.ev].forEach((b, i) => rise(b, t, T.l3 + 0.25 + i * 0.2, 0.5, 10));
    rise(S.be, t, T.l4, 0.7, 24, end, 0.45);
    S.chips.forEach((b, i) => rise(b, t, T.l4 + 0.25 + i * 0.15, 0.5, 10));
    rise(S.ai, t, T.ai, 0.7, 24, end, 0.45);
    S.ai.rows.forEach((r, i) => rise(r, t, T.ai + 0.3 + i * 0.15, 0.5, 8));
    rise(S.gov, t, T.gov, 0.7, 24, end, 0.45);
    S.gov.rows.forEach((r, i) => rise(r, t, T.gov + 0.3 + i * 0.15, 0.5, 8));

    // Connectors draw in, then light up together during the check
    const out = 1 - ease.in(seg(t, end - 0.45, end));
    const hi = win(t, T.verify, T.outro - 0.1, 0.4, 0.5);
    S.conns.forEach((c, i) => {
      const p = ease.inOut(seg(t, c.at, c.at + 0.5));
      c.p.setAttribute("stroke-dashoffset", (c.len * (1 - p)).toFixed(2));
      c.p.setAttribute("opacity", (p > 0 ? out : 0).toFixed(3));
      c.p.setAttribute("stroke", hi > 0 ? `rgba(${Math.round(148 + (34 - 148) * hi)},${Math.round(163 + (211 - 163) * hi)},${Math.round(184 + (238 - 184) * hi)},${(0.55 + 0.35 * hi).toFixed(3)})` : "rgba(148,163,184,.55)");
      c.e1.setAttribute("opacity", (p > 0 ? out : 0).toFixed(3));
      c.e2.setAttribute("opacity", (p >= 1 ? out : 0).toFixed(3));
      const q = seg(t, T.verify + 0.1 + i * 0.05, T.verify + 0.9 + i * 0.05);
      if (q > 0 && q < 1) {
        const pt = c.p.getPointAtLength(c.len * ease.inOutSine(q));
        c.pulse.setAttribute("cx", pt.x.toFixed(2));
        c.pulse.setAttribute("cy", pt.y.toFixed(2));
        c.pulse.setAttribute("opacity", Math.sin(Math.PI * q).toFixed(3));
      } else c.pulse.setAttribute("opacity", "0");
    });

    // Outro
    const oa = T.outro + 0.05;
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
