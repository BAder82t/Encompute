// Animation 3: Governed computation (~20 s).
// Act 1 replays one real run (examples/10_trust_graph on v0.3.5): owners'
// authorizations, the plan, a secure-aggregation round with differential
// privacy, the privacy ledger and the trust report. Act 2 shows three real
// refusals, each labelled with the example that produced it.
// Data: recordings/v0.3.5/governance.json (scripts/extract.py).

import { h, put, seg, ease, win, rise, clamp } from "../components/runtime.js";
import { background, cornerLogo, captions, tag } from "../components/chrome.js";
import { buildLogo, assembleMark, revealWordmark } from "../components/logo.js";
import { icon, shortId } from "../components/ui.js";

const D = 20.5;
const STAGES = [3.0, 5.2, 7.4, 9.6, 11.8]; // start of each step
const ACT2 = 14.2, OUTRO = 18.4;

const GOOD = new Set(["VERIFIED", "SATISFIED", "AUTHORIZED", "COMPLETE"]);

export default {
  duration: D,
  poster: 13.4,
  data: ["governance.json"],

  setup(ctx) {
    const { stage, data, format, W, version } = ctx;
    const g = data.governance;
    const wide = format === "wide";
    const S = (this.s = { wide, W, g });
    S.bg = background(stage, { cyan: [0.2, 0.25], violet: [0.85, 0.75] });

    // Title
    S.kicker = h(`<div class="abs t-label c-cyan" style="left:0;right:0;top:${wide ? 360 : 340}px;text-align:center">Governance</div>`);
    S.title = h(`<div class="abs t-display" data-wrap style="left:0;right:0;top:${wide ? 410 : 390}px;text-align:center;font-size:${wide ? 84 : 60}px">Confidential computation<br>with <span class="c-cyan">enforceable policies.</span></div>`);
    stage.append(S.kicker, S.title);

    S.corner = cornerLogo(stage, wide ? { x: 72, y: 52, height: 40 } : { x: 56, y: 48, height: 34 });
    S.tag = tag(stage, "measured", `Real run · ${version}`, wide ? { right: 72, top: 56 } : { right: 56, top: 50 });

    // ── Request card ──
    const prog = shortId(g.program);
    const parties = g.approvals.map((a) => a.owner);
    const req = wide
      ? { x: 110, y: 176, w: 560, h: 650 }
      : { x: 60, y: 140, w: 960, h: 262 };
    S.req = h(`<div class="panel" style="left:${req.x}px;top:${req.y}px;width:${req.w}px;height:${req.h}px">
      <div class="panel-head"><span style="color:var(--text);font-size:24px">Computation request</span><span class="t-mono c-faint" style="margin-left:auto;font-size:19px">program ${prog}</span></div>
      <div class="abs" style="left:30px;right:30px;top:${wide ? 92 : 84}px"></div></div>`);
    const body = S.req.lastElementChild;
    const field = (k, v, extra = "") => `<div style="margin-bottom:${wide ? 26 : 14}px;${extra}"><div class="t-label" style="font-size:18px;margin-bottom:10px">${k}</div>${v}</div>`;
    const chips = parties.map((p) => `<span class="pill" style="height:40px;font-size:19px;padding:0 14px;gap:8px;color:var(--text)">${icon.dot("var(--violet)", 9)}${p}</span>`).join("");
    if (wide) {
      body.innerHTML =
        field("Action", `<div style="font-size:26px;color:var(--text)">Secure-aggregation round</div><div class="t-mono c-dim" style="font-size:20px;margin-top:6px">global_gradient, round 1</div>`) +
        field("Data owners", `<div style="display:flex;gap:8px">${chips}</div>`) +
        field("Mechanism the planner chose", `<div data-wrap style="font-size:22px;line-height:1.45;color:var(--text-2)">${g.mechanism.replace(" + ", "<br>+ ")}</div>`);
    } else {
      body.innerHTML = `<div style="display:grid;grid-template-columns:1fr 1fr;gap:6px 30px">
        ${field("Action", `<div style="font-size:23px;color:var(--text)">Secure-aggregation round</div>`)}
        ${field("Data owners", `<div style="display:flex;gap:8px">${parties.map((p) => `<span class="pill" style="height:36px;font-size:17px;padding:0 12px;color:var(--text)">${p}</span>`).join("")}</div>`)}
        </div>${field("Mechanism the planner chose", `<div data-wrap style="font-size:19px;line-height:1.4;color:var(--text-2)">${g.mechanism}</div>`)}`;
    }
    S.reqFoot = h(`<div class="abs c-faint" style="left:30px;bottom:22px;font-size:18px">${g.sources.run} · encompute ${version}</div>`);
    if (wide) S.req.appendChild(S.reqFoot);
    stage.appendChild(S.req);

    // ── Stepper ──
    const steps = [
      ["Organisational identity", `${g.approvals.length} of ${g.approvals.length} owners authorized`],
      ["Policy evaluation", "all trust requirements satisfied"],
      ["Authorised execution", "aggregation complete"],
      ["Privacy budget", `ε ${g.epsilon_spent.toFixed(3)} of ${g.epsilon_budget.toFixed(1)} spent`],
      ["Signed evidence", "trust report verified"],
    ];
    const stp = wide ? { x: 730, y: 196, gap: 124 } : { x: 60, y: 432, gap: 0 };
    S.stepper = h(`<div class="abs" style="left:${stp.x}px;top:${stp.y}px;width:${wide ? 450 : 960}px;height:${wide ? 4 * stp.gap + 60 : 110}px"></div>`);
    S.rail = h(`<div class="abs" style="${wide ? `left:21px;top:22px;width:2px;height:${4 * stp.gap}px` : `left:96px;top:21px;height:2px;width:${960 - 192}px`};background:var(--line-2)"><div style="position:absolute;inset:0;background:var(--green);transform-origin:${wide ? "top" : "left"} center"></div></div>`);
    S.stepper.appendChild(S.rail);
    S.railFill = S.rail.firstElementChild;
    S.steps = steps.map(([t, sub], i) => {
      const e = wide
        ? h(`<div class="abs" style="left:0;top:${i * stp.gap}px;display:flex;gap:22px;align-items:flex-start;white-space:nowrap">
            <div class="ic" style="width:44px;height:44px;border-radius:50%;background:#0A1122;display:flex;align-items:center;justify-content:center"></div>
            <div><div class="tt" style="font-size:27px;font-weight:600;color:var(--text);margin-top:4px">${t}</div><div class="sb" style="font-size:21px;color:var(--text-3);margin-top:6px">${sub}</div></div></div>`)
        : h(`<div class="abs" style="left:${96 + i * 192 - 96}px;top:0;width:192px;display:flex;flex-direction:column;align-items:center;gap:10px;white-space:nowrap">
            <div class="ic" style="width:44px;height:44px;border-radius:50%;background:#0A1122;display:flex;align-items:center;justify-content:center"></div>
            <div class="tt" style="font-size:18px;font-weight:600;color:var(--text)">${["Identity", "Policy", "Execution", "Budget", "Evidence"][i]}</div></div>`);
      S.stepper.appendChild(e);
      return { e, ic: e.querySelector(".ic"), tt: e.querySelector(".tt"), sb: e.querySelector(".sb"), state: "" };
    });
    stage.appendChild(S.stepper);

    // ── Detail card: one view per step ──
    const det = wide ? { x: 1250, y: 176, w: 560, h: 650 } : { x: 60, y: 580, w: 960, h: 360 };
    S.det = h(`<div class="panel" style="left:${det.x}px;top:${det.y}px;width:${det.w}px;height:${det.h}px;background:#0A1122"></div>`);
    stage.appendChild(S.det);
    const view = (title, html) => {
      const v = h(`<div class="abs" style="left:30px;right:30px;top:26px;bottom:24px"><div class="t-label" style="margin-bottom:${wide ? 24 : 16}px">${title}</div>${html}</div>`);
      S.det.appendChild(v);
      return v;
    };
    const fs = wide ? 22 : 20;
    const mn = g.minimum.match(/threshold (\d+), private against (\d+) colluding/);
    if (!mn) throw new Error("minimum line changed: " + g.minimum);
    const [thr, coll] = [mn[1], mn[2]];
    S.views = [
      view("Owner authorizations", g.approvals.map((a) => `
        <div class="row" style="display:flex;gap:16px;align-items:center;height:${wide ? 92 : 62}px;border-top:1px solid var(--line);white-space:nowrap">
          ${icon.check("var(--green)", 26)}<div><div style="font-size:${fs + 2}px;color:var(--text)">${a.owner}</div>
          <div class="t-mono c-faint" style="font-size:${fs - 4}px;margin-top:4px">approves ${prog} for ${a.asset}</div></div></div>`).join("") +
        `<div data-wrap class="c-faint" style="font-size:${fs - 3}px;line-height:1.45;margin-top:${wide ? 22 : 12}px">Each approval is signed by its owner and checked against keys the verifier holds, never keys inside the bundle.</div>`),
      view("Plan", `<div class="t-mono" style="font-size:${fs - 2}px;color:var(--text-2);margin-bottom:12px">aggregate:global_gradient</div>
        <div data-wrap style="font-size:${fs + 1}px;line-height:1.5;color:var(--text)">${g.mechanism.replace(" + ", `<br><span class="c-faint">+</span> `)}</div>
        <div style="display:flex;gap:14px;align-items:center;margin-top:${wide ? 34 : 20}px;padding:${wide ? 18 : 12}px 20px;border-radius:12px;background:var(--green-soft);border:1px solid rgba(52,211,153,.3);white-space:nowrap">${icon.check("var(--green)", 26)}<span class="t-mono" style="font-size:${fs - 2}px;color:var(--green)">${g.plan_result}</span></div>`),
      view("Execution", `<div class="sum" style="position:relative;height:${wide ? 250 : 150}px"></div>
        ${[["contributors", String(g.approvals.length)], ["threshold", thr], ["private against", `${coll} colluding parties`]].map(([k, v]) => `<div style="display:flex;justify-content:space-between;height:${wide ? 52 : 40}px;align-items:center;border-top:1px solid var(--line);font-size:${fs}px;white-space:nowrap"><span class="c-faint">${k}</span><span class="t-mono">${v}</span></div>`).join("")}`),
      view("Privacy ledger · gradient-a", `<div style="display:flex;align-items:baseline;gap:14px;white-space:nowrap"><span class="t-num eps" style="font-size:${wide ? 76 : 60}px;font-weight:600;letter-spacing:-.03em">0.000</span><span class="c-faint" style="font-size:${fs + 2}px">ε of ${g.epsilon_budget.toFixed(1)} spent</span></div>
        <div style="position:relative;height:14px;border-radius:7px;background:rgba(148,163,184,.14);margin:${wide ? 30 : 18}px 0 ${wide ? 30 : 16}px;overflow:hidden"><div class="bar" style="position:absolute;left:0;top:0;bottom:0;width:0;border-radius:7px;background:linear-gradient(90deg,var(--cyan),var(--violet))"></div></div>
        <div data-wrap class="c-dim" style="font-size:${fs - 1}px;line-height:1.5">One release, discrete Gaussian noise, charged to every hospital's ledger. Ledgers are hash-chained; owners refuse releases over budget.</div>`),
      view("Trust report", `<div class="rep" style="display:grid;grid-template-columns:${wide ? "1fr" : "1fr 1fr"};column-gap:40px"></div>
        <div class="res" style="display:flex;gap:12px;align-items:center;margin-top:${wide ? 14 : 10}px;white-space:nowrap">${icon.check("var(--green)", 24)}<span class="t-mono" style="font-size:${fs - 2}px;color:var(--green)">${g.trust_result}</span></div>`),
    ];
    const rep = S.views[4].querySelector(".rep");
    S.repRows = g.trust_report.map((r) => {
      const ok = GOOD.has(r.status);
      const e = h(`<div style="display:flex;justify-content:space-between;align-items:center;height:${wide ? 37 : 32}px;border-top:1px solid var(--line);font-size:${fs - 3}px;white-space:nowrap">
        <span style="color:${ok ? "var(--text)" : "var(--text-3)"}">${r.check}</span><span class="t-mono" style="font-size:${fs - 5}px;color:${ok ? "var(--green)" : "var(--text-3)"}">${r.status}</span></div>`);
      rep.appendChild(e);
      return e;
    });
    // Execution visual: three contributions merge into one aggregate.
    const sum = S.views[2].querySelector(".sum");
    const sw = det.w - 60, sh = wide ? 250 : 150;
    const lines = h(`<svg class="abs" width="${sw}" height="${sh}" style="left:0;top:0;overflow:visible"></svg>`);
    sum.appendChild(lines);
    S.sumDots = parties.map((p, i) => {
      const x0 = sw / 2 + (i - 1) * (wide ? 165 : 230), y0 = 22;
      const e = h(`<div class="abs center t-mono" style="left:${x0 - (wide ? 72 : 85)}px;top:${y0 - 20}px;width:${wide ? 144 : 170}px;height:40px;border-radius:20px;border:1px solid rgba(139,92,246,.45);background:var(--violet-soft);font-size:17px;color:#C4B5FD;white-space:nowrap">masked ${p.slice(-1).toUpperCase()}</div>`);
      sum.appendChild(e);
      const path = document.createElementNS("http://www.w3.org/2000/svg", "path");
      const yb = sh - 70;
      path.setAttribute("d", `M ${x0} ${y0 + 22} C ${x0} ${(y0 + yb) / 2}, ${sw / 2} ${(y0 + yb) / 2}, ${sw / 2} ${yb}`);
      path.setAttribute("fill", "none");
      path.setAttribute("stroke", "rgba(139,92,246,.7)");
      path.setAttribute("stroke-width", "2");
      lines.appendChild(path);
      const len = path.getTotalLength();
      path.style.strokeDasharray = `${len}`;
      return { e, path, len };
    });
    S.sumOut = h(`<div class="abs center" style="left:${sw / 2 - 150}px;top:${sh - 70}px;width:300px;height:56px;border-radius:14px;border:1px solid rgba(52,211,153,.45);background:var(--green-soft);font-size:21px;color:var(--green);white-space:nowrap;gap:10px">${icon.check("var(--green)", 22)}sum + DP noise</div>`);
    sum.appendChild(S.sumOut);
    S.sum = { sw, sh };

    // ── Act 2: refusals ──
    S.act2Title = h(`<div class="abs t-h2" style="left:0;right:0;top:${wide ? 230 : 132}px;text-align:center;font-size:${wide ? 44 : 34}px">Requests outside the policy are <span class="c-red">refused</span>.</div>`);
    stage.appendChild(S.act2Title);
    const cards = [
      ["Use the patient data for marketing", `REFUSED · ${g.purpose_refused.code}`, g.purpose_refused.message, `${g.sources.purpose}`, "at compile time"],
      ["Release one more aggregate past the budget", `DENIED · ${g.ledger_denied.code}`, g.ledger_denied.message.replace(/^RELEASE DENIED: /, ""), `${g.sources.budget}`, "at release"],
      ["Use gradient-a after its owner revoked it", `${g.revoked.status} · authorization`, g.revoked.reason.replace(/program:(\w{8})\w*\.\./, "program $1…"), `${g.sources.run}`, "at verification"],
    ];
    S.cards = cards.map(([req, badge, msg, src, when], i) => {
      const box = wide ? { x: 110 + i * 580, y: 370, w: 540, h: 380 } : { x: 60, y: 210 + i * 250, w: 960, h: 226 };
      const e = h(`<div class="panel" style="left:${box.x}px;top:${box.y}px;width:${box.w}px;height:${box.h}px;background:#0A1122;border-color:rgba(248,113,113,.28)">
        <div class="abs" style="left:28px;right:28px;top:${wide ? 26 : 20}px">
          <div style="display:flex;justify-content:space-between;margin-bottom:${wide ? 12 : 8}px"><span class="t-label" style="font-size:17px">Request</span><span class="t-label" style="font-size:16px;color:var(--red);opacity:.8">${when}</span></div>
          <div data-wrap style="font-size:${wide ? 27 : 24}px;line-height:1.3;color:var(--text);font-weight:550;${wide ? "min-height:72px" : ""}">${req}</div>
          <div style="display:flex;gap:12px;align-items:center;margin:${wide ? 22 : 12}px 0 ${wide ? 18 : 10}px;white-space:nowrap">${icon.cross("var(--red)", 26)}<span class="t-mono" style="font-size:${wide ? 21 : 19}px;color:var(--red);font-weight:600">${badge}</span></div>
          <div data-wrap class="t-mono" style="font-size:${wide ? 17 : 16}px;line-height:1.55;color:var(--text-2)">${msg}</div>
        </div>
        <div class="abs c-faint" style="left:28px;bottom:${wide ? 20 : 14}px;font-size:16px">${src}</div></div>`);
      stage.appendChild(e);
      return e;
    });

    // Outro
    const out = h(`<div class="abs"></div>`);
    stage.appendChild(out);
    S.outLogo = buildLogo(out, { height: wide ? 84 : 72, wordmark: true });
    out.style.left = `${(W - S.outLogo.width) / 2}px`;
    out.style.top = `${(wide ? 300 : 300) - (wide ? 42 : 36)}px`;
    S.out = out;
    S.outLine = h(`<div class="abs t-title" data-wrap style="left:0;right:0;top:${wide ? 430 : 420}px;text-align:center;font-size:${wide ? 64 : 50}px">Confidential computation<br>with <span class="c-cyan">enforceable policies.</span></div>`);
    S.outUrl = h(`<div class="abs center" style="left:0;right:0;top:${wide ? 640 : 610}px"><span class="pill t-mono" style="font-size:23px;height:52px;padding:0 26px;color:var(--text)">github.com/BAder82t/Encompute</span></div>`);
    S.outNote = h(`<div class="abs c-faint" data-wrap style="left:${wide ? 0 : 80}px;right:${wide ? 0 : 80}px;top:${wide ? 740 : 710}px;text-align:center;font-size:20px;line-height:1.5">Outputs from the release's own examples (${version}). Workload attestation was not part of this run.</div>`);
    stage.append(S.outLine, S.outUrl, S.outNote);

    const C = wide ? [
      [STAGES[0], STAGES[1], "Each data owner signs off on this exact program."],
      [STAGES[1], STAGES[2], "The planner checks the request against every declared policy."],
      [STAGES[2], STAGES[3], "Only then does it run: three hospitals, one aggregate."],
      [STAGES[3], STAGES[4], "Every release is charged to each owner's <em>privacy budget</em>."],
      [STAGES[4], ACT2, "Signed evidence lets anyone check what happened."],
      [ACT2 + 0.3, OUTRO, "Anything outside the policy <em>fails closed</em>."],
    ] : [
      [STAGES[0], STAGES[1], "Each owner signs off on this program."],
      [STAGES[1], STAGES[2], "The request is checked against every policy."],
      [STAGES[2], STAGES[3], "Then it runs: three hospitals, one aggregate."],
      [STAGES[3], STAGES[4], "Each release is charged to a <em>privacy budget</em>."],
      [STAGES[4], ACT2, "Signed evidence anyone can check."],
      [ACT2 + 0.3, OUTRO, "Anything outside the policy <em>fails closed</em>."],
    ];
    S.cap = captions(stage, C, wide ? { size: 34, bottom: 60 } : { size: 28, bottom: 52 });
  },

  render(t) {
    const S = this.s;
    const { wide, g } = S;
    S.bg.render(t);

    // Title
    rise(S.kicker, t, 0.2, 0.6, 16, 2.6, 0.45);
    rise(S.title, t, 0.4, 0.8, 30, 2.6, 0.45);

    const chromeO = win(t, 2.4, OUTRO, 0.5, 0.45);
    S.corner.render(chromeO);
    S.tag.render(chromeO);

    // Act 1
    const act1 = win(t, 2.4, ACT2, 0.6, 0.5);
    const a1y = ease.in(seg(t, ACT2 - 0.5, ACT2)) * -20;
    rise(S.req, t, 2.4, 0.8, 30, ACT2, 0.5);
    put(S.stepper, { o: act1, y: a1y });
    rise(S.det, t, 2.8, 0.8, 30, ACT2, 0.5);

    // Stepper progress: step i completes at STAGES[i] + 1.4
    const done = (i) => t >= STAGES[i] + 1.3;
    const fillP = clamp(STAGES.reduce((acc, s, i) => acc + (i < 4 ? ease.inOut(seg(t, s + 1.3, STAGES[i + 1] + 0.2)) : 0), 0) / 4);
    S.railFill.style.transform = wide ? `scaleY(${fillP})` : `scaleX(${fillP})`;
    S.steps.forEach((s, i) => {
      const active = t >= STAGES[i] && !done(i);
      const st = done(i) ? "done" : active ? "active" : "idle";
      if (s.state !== st) {
        s.state = st;
        s.ic.innerHTML = st === "done" ? icon.check("var(--green)", 44) : st === "active"
          ? `<div style="width:44px;height:44px;border-radius:50%;border:2px solid var(--cyan);box-shadow:0 0 0 6px rgba(34,211,238,.12)"></div>`
          : `<div style="width:44px;height:44px;border-radius:50%;border:1.5px solid var(--line-2)"></div>`;
      }
      s.tt.style.color = st === "idle" ? "var(--text-3)" : "var(--text)";
      if (s.sb) s.sb.style.color = st === "done" ? "var(--green)" : "var(--text-3)";
    });

    // Detail views
    S.views.forEach((v, i) => {
      const a = STAGES[i] + 0.1, b = i < 4 ? STAGES[i + 1] + 0.1 : ACT2;
      const o = win(t, a, b, 0.45, i < 4 ? 0.3 : 0);
      put(v, { o, y: (1 - ease.outQuint(seg(t, a, a + 0.6))) * 18 });
    });
    S.views[0].querySelectorAll(".row").forEach((r, i) => rise(r, t, STAGES[0] + 0.3 + i * 0.28, 0.5, 12));
    // execution: masked contributions converge on one noised sum
    S.sumDots.forEach(({ e, path, len }, i) => {
      rise(e, t, STAGES[2] + 0.2 + i * 0.12, 0.45, 10);
      const p = ease.inOut(seg(t, STAGES[2] + 0.55, STAGES[2] + 1.25));
      path.style.strokeDashoffset = `${(len * (1 - p)).toFixed(1)}`;
    });
    put(S.sumOut, { o: ease.out(seg(t, STAGES[2] + 1.2, STAGES[2] + 1.55)), s: 0.94 + 0.06 * ease.outBack(seg(t, STAGES[2] + 1.2, STAGES[2] + 1.7)) });
    // ledger bar
    const bp = ease.inOut(seg(t, STAGES[3] + 0.4, STAGES[3] + 1.4));
    S.views[3].querySelector(".bar").style.width = `${(bp * 100 * g.epsilon_spent / g.epsilon_budget).toFixed(2)}%`;
    S.views[3].querySelector(".eps").textContent = (bp * g.epsilon_spent).toFixed(3);
    // trust report rows
    S.repRows.forEach((r, i) => rise(r, t, STAGES[4] + 0.25 + i * 0.07, 0.4, 8));
    rise(S.views[4].querySelector(".res"), t, STAGES[4] + 1.2, 0.5, 8);

    // Act 2
    rise(S.act2Title, t, ACT2 + 0.2, 0.7, 20, OUTRO, 0.45);
    S.cards.forEach((c, i) => rise(c, t, ACT2 + 0.5 + i * 0.35, 0.7, 30, OUTRO, 0.45));

    // Outro
    const oa = OUTRO + 0.05;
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
