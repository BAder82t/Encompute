#!/usr/bin/env python3
"""Turn captured example logs into the facts files the scenes read.

Every value is parsed from a log line with a strict pattern; a missing line
stops the script, so an animation can never show a number its log lacks.

    python3 scripts/extract.py [recordings/v0.3.5]

Writes governance.json and collaboration.json next to the logs.
"""

import json
import re
import sys
from pathlib import Path

REC = Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent / "recordings/v0.3.5")


def log(name: str) -> str:
    text = (REC / name).read_text()
    if not re.search(r"^# exit: 0$", text, re.M):
        raise SystemExit(f"{name}: the captured run did not exit 0")
    return text


def one(text: str, pattern: str, name: str, flags: int = re.M) -> re.Match:
    m = re.search(pattern, text, flags)
    if not m:
        raise SystemExit(f"{name}: no line matches {pattern!r}")
    return m


def header(text: str) -> dict:
    return {k: one(text, rf"^# {k}: (.+)$", "header").group(1) for k in ("encompute release", "machine", "started")}


def governance() -> dict:
    n10, n06, n09 = "example-10_trust_graph.log", "example-06_confidentiality_policy.log", "example-09_differential_privacy.log"
    t10, t06, t09 = log(n10), log(n06), log(n09)
    approvals = re.findall(r"^(hospital-\w) approves program (\w+) for (\S+)$", t10, re.M)
    if len(approvals) != 3:
        raise SystemExit(f"{n10}: expected 3 owner approvals, found {len(approvals)}")
    mech = one(t10, r"^aggregate:global_gradient\n\s+across the parties, (.+)$", n10).group(1)
    report_block = one(t10, r"^TRUST REPORT\n(.+?)\nRESULT\n([^\n]+)$", n10, re.M | re.S)
    rows = [tuple(re.split(r"\s{2,}", l.strip(), maxsplit=1)) for l in report_block.group(1).splitlines()[1:]]
    priv = one(t10, r"^Privacy\s+epsilon ([\d.]+) spent of ([\d.]+)", n10)
    minimum = one(t10, r"^Minimum\s+(.+)$", n10).group(1)
    contributors = one(t10, r"^Contributors\s+(.+)$", n10).group(1)
    revoked = one(t10, r"^ATTACK\s+use gradient-a after hospital-a revoked it\n(?:.*\n)*?Owner authorization\s+(\w+)\n\s+- (.+)$", n10)
    purpose = one(t06, r"^ATTACK\s+use the datasets for another purpose \(marketing\)\nREFUSED\s+error\[(ENC\d+)\]: (.+)$", n06)
    rounds = [
        {"round": int(m.group(1)), "status": m.group(2), "eps_round": float(m.group(3)), "spent": float(m.group(4)), "budget": float(m.group(5))}
        for m in re.finditer(r"^Round (\d+)\s+PERMITTED\s+epsilon this round ([\d.]+), spent ([\d.]+) of ([\d.]+)$".replace("PERMITTED", "(PERMITTED)"), t09, re.M)
    ]
    denied = one(t09, r"^Round (\d+)\s+DENIED\s+error\[(ENC\d+)\]: (.+)$", n09)
    reset = one(t09, r"^ATTACK\s+The coordinator resets the ledger to get a new budget\nREFUSED\s+error\[(ENC\d+)\]: (.+)$", n09)
    return {
        "sources": {"run": f"examples/10_trust_graph", "purpose": "examples/06_confidentiality_policy", "budget": "examples/09_differential_privacy"},
        "header": header(t10),
        "program": approvals[0][1],
        "approvals": [{"owner": o, "asset": a} for o, _, a in approvals],
        "mechanism": mech,
        "plan_result": one(t10, r"^(ALL TRUST REQUIREMENTS SATISFIED)$", n10).group(1),
        "contributors": contributors,
        "minimum": minimum,
        "epsilon_spent": float(priv.group(1)),
        "epsilon_budget": float(priv.group(2)),
        "trust_report": [{"check": r[0], "status": r[1]} for r in rows if len(r) == 2],
        "trust_result": report_block.group(2).strip(),
        "revoked": {"status": revoked.group(1), "reason": revoked.group(2).strip()},
        "purpose_refused": {"code": purpose.group(1), "message": purpose.group(2).strip()},
        "ledger_rounds": rounds,
        "ledger_denied": {"round": int(denied.group(1)), "code": denied.group(2), "message": denied.group(3).strip()},
        "ledger_reset": {"code": reset.group(1), "message": reset.group(2).strip()},
    }


def collaboration() -> dict:
    n = "example-17_huggingface_peft.log"
    t = log(n)
    acc = one(t, r"^Held-out accuracy\s+([\d.]+) \(base model\) -> ([\d.]+) \(adapter\)$", n)
    notes = re.findall(r"^(hospital-\w)\s+(\d+) notes -> (\d+) tokenized records -> (\d+) patients$", t, re.M)
    eps = re.findall(r"^gradient-(notes-\w)\s+patient-level DP, ε used ([\d.]+) / ([\d.]+)$", t, re.M)
    lora = one(t, r"^Training\s+LoRA \(rank (\d+), (\d+) adapter parameters\)$", n)
    return {
        "source": "examples/17_huggingface_peft",
        "header": header(t),
        "model_class": one(t, r"^Class\s+(\w+)$", n).group(1),
        "model_note": "a tiny BERT written locally (no download), standing in for a pinned Hugging Face model",
        "weights": one(t, r"^Weights\s+(SAFETENSORS VERIFIED)", n).group(1),
        "remote_code": one(t, r"^Remote code\s+(\w+)$", n).group(1),
        "framework": one(t, r"^Framework\s+(.+)$", n).group(1),
        "lora_rank": int(lora.group(1)),
        "adapter_params": int(lora.group(2)),
        "targets": one(t, r"^Target modules\s+(.+)$", n).group(1),
        "rounds": int(one(t, r"^Rounds\s+(\d+) of \d+$", n).group(1)),
        "privacy": one(t, r"^privacy unit\s+(patient .+)$", n).group(1),
        "sampling": float(one(t, r"Poisson sampling ([\d.]+)", n).group(1)),
        "delta": one(t, r"^Projected\s+epsilon [\d.]+ of [\d.]+ \(delta (\S+)\)$", n).group(1),
        "noise": float(one(t, r"per-patient clip [\d.]+, Poisson sampling [\d.]+, noise ([\d.]+)", n).group(1)),
        "clip": float(one(t, r"per-patient clip ([\d.]+)", n).group(1)),
        "threshold": int(one(t, r"^threshold\s+(\d+)$", n).group(1)),
        "hospitals": [{"name": h, "notes": int(a), "records": int(b), "patients": int(c)} for h, a, b, c in notes],
        "epsilon": [{"asset": a, "used": float(u), "budget": float(b)} for a, u, b in eps],
        "accuracy_before": float(acc.group(1)),
        "accuracy_after": float(acc.group(2)),
        "development_attestation": bool(re.search(r"^DEVELOPMENT ATTESTATION: NO HARDWARE CONFIDENTIALITY$", t, re.M)),
        "export": one(t, r"^(EXPORT PERMITTED): ", n).group(1),
        "peft_logit_diff": one(t, r"^PEFT vs Encompute\s+max logit difference (\S+)$", n).group(1),
        "attacks": len(re.findall(r"^ATTACK", t, re.M)),
        "attacks_result": one(t, r"^(ALL ATTACKS FAILED CLOSED)$", n).group(1),
        "rounds_complete": len(re.findall(r"^Round \d+/\d+\s+COMPLETE$", t, re.M)),
        "projected_epsilon": float(one(t, r"^Projected\s+epsilon ([\d.]+) of", n).group(1)),
        "affords_rounds": int(one(t, r"^Budget affords\s+(\d+) rounds$", n).group(1)),
        "preview_result": one(t, r"^RESULT\s+(WITHIN BUDGET)$", n).group(1),
        "finetune_checks": re.findall(
            r"^(Model protection|Dataset protection|Gradient protection|Privacy budget|Workload identity|Aggregation)\s+(SATISFIED|VERIFIED)$",
            t.split("CONFIDENTIAL FINE-TUNING", 1)[1].split("RESULT", 1)[0], re.M),
        "dataset_protection": one(t, r"^Dataset protection\s+ACTIVE \((.+)\)$", n).group(1),
        "trust_result": one(t, r"^RESULT\n(TRUST REQUIREMENTS SATISFIED)$", n).group(1),
    }


for name, fn in (("governance", governance), ("collaboration", collaboration)):
    facts = fn()
    (REC / f"{name}.json").write_text(json.dumps(facts, indent=2, ensure_ascii=False) + "\n")
    print(f"wrote {REC / (name + '.json')}")
