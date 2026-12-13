"""Capture the healthcare animation's facts: three synthetic hospitals.

The same supported API and synthetic data as examples/16_patient_private_lora
(the tiny classifier, the synthetic hospital generator, patient-level DP-SGD,
secure aggregation, development attestation), with three hospitals instead of
two. It also measures held-out accuracy after every round, so the animation
can show the model improving. Writes recordings/<version>/healthcare.json.

All data is synthetic. Attestation is the development mock: it protects
nothing, and the output says so.

    python capture_healthcare.py RECORDINGS_DIR
"""

import json
import re
import sys
import tempfile
from pathlib import Path

import torch

import encompute
import encompute.torch as et

OUT = Path(sys.argv[1])
PATIENTS, VISITS, ROUNDS = 1000, 2, 20
HOSPITALS = ["hospital-a", "hospital-b", "hospital-c"]


def hospital(seed: int, patients: int = PATIENTS, visits: int = VISITS):
    """examples/16's synthetic hospital: token sequences; label = mostly risk markers."""
    g = torch.Generator().manual_seed(seed)
    x = torch.randint(0, 64, (patients * visits, 8), generator=g)
    y = ((x < 32).float().mean(1) > 0.5).long()
    patient_ids = torch.arange(patients).repeat_interleave(visits) + 100_000 * seed
    return et.private_dataset(x, y, unit_ids=patient_ids, public_units=patients)


def main() -> None:
    project = encompute.Project("three-hospital-dp", parties=[*HOSPITALS, "modelco"],
                                purpose="disease-training")
    torch.manual_seed(0)
    base = et.wrap_model("encompute.torch.models:tiny_classifier", vocab=64, dim=16, classes=2)
    model = project.model("base-model", owner="modelco", policy="private-model", module=base)
    data = [project.data(f"patients-{h[-1]}", owner=h, dataset=hospital(i + 1))
            for i, h in enumerate(HOSPITALS)]
    x_test, y_test, _ = hospital(9, patients=500, visits=1)   # ModelCo's public evaluation set

    work = Path(tempfile.mkdtemp(prefix="healthcare-"))
    result = project.finetune(
        model=model, data=data,
        privacy=encompute.Privacy(unit="patient", level="strong-patient", per_example_clip=1.0),
        verification="required",
        config=et.LoRAConfig(rounds=ROUNDS, batch_size=32, learning_rate=2.0),
        allow_development=True, workdir=str(work))

    def acc(adapter=None) -> float:
        return float((result.infer(x_test, adapter=adapter).argmax(1) == y_test).float().mean())

    curve = [acc(f"adapter-{k}") for k in range(ROUNDS + 1)]
    lineage = result.lineage()
    print(lineage)
    eps = {m.group(1): (float(m.group(2)), float(m.group(3)))
           for m in re.finditer(r"^(gradient-patients-\w)\s+patient-level DP, ε used ([\d.]+) / ([\d.]+)",
                                lineage, re.M)}
    if len(eps) != 3:
        raise SystemExit(f"expected three privacy ledgers in the lineage, found {sorted(eps)}")
    facts = {
        "encompute_version": encompute.__version__,
        "synthetic": True,
        "development_attestation": True,
        "hospitals": [{"name": h, "patients": PATIENTS, "records": PATIENTS * VISITS} for h in HOSPITALS],
        "test_records": int(len(y_test)),
        "rounds": result.rounds,
        "satisfied": bool(result.satisfied),
        "accuracy_curve": curve,
        "accuracy_before": curve[0],
        "accuracy_after": curve[-1],
        "epsilon": {k: {"used": v[0], "budget": v[1]} for k, v in eps.items()},
        "lineage": lineage,
        "export": str(result.export),
    }
    for key in ("threshold", "minimum parties"):
        m = re.search(rf"^{key}\s+(\d+)", lineage, re.M)
        facts[key.replace(" ", "_")] = int(m.group(1)) if m else None
    m = re.search(r"^privacy unit\s+(.+)$", lineage, re.M)
    facts["privacy_unit"] = m.group(1) if m else None
    result.close()
    print(f"held-out accuracy {curve[0]:.3f} (base model) -> {curve[-1]:.3f} after {ROUNDS} rounds")
    print("per-round accuracy", " ".join(f"{a:.3f}" for a in curve))
    (OUT / "healthcare.json").write_text(json.dumps(facts, indent=2) + "\n")
    print(f"wrote recordings/{OUT.name}/healthcare.json")


if __name__ == "__main__":
    main()
