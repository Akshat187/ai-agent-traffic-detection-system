"""Real-trace collection status: how many labelled HUMAN / AGENTIC_AI /
TRADITIONAL_AUTOMATION traces exist in data/real/, against plan targets.

Read-only. Counts only traces with a ground_truth_label and
is_synthetic=False; synthetic traces are reported separately and never
count toward the real targets (see docs/COLLECTION_PLAN.md).

Usage: python scripts/collection_status.py [--json]
"""
import argparse
import json
import sys
from collections import Counter
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
REAL_DIR = BASE_DIR / "data" / "real"
CLASSES = ("HUMAN", "AGENTIC_AI", "TRADITIONAL_AUTOMATION")
# Minimum useful cohort per class (dev+test combined) before claiming a
# measured real-world false-positive / detection rate. See COLLECTION_PLAN.md.
TARGETS = {"HUMAN": 100, "AGENTIC_AI": 60, "TRADITIONAL_AUTOMATION": 60}


def count_real_traces(real_dir: Path = REAL_DIR) -> dict:
    counts = {split: Counter() for split in ("dev", "test", "raw")}
    synthetic_ignored = 0
    unlabeled = 0
    for split in counts:
        split_dir = real_dir / split
        if not split_dir.is_dir():
            continue
        for path in sorted(split_dir.rglob("*.json")):
            if path.name == "metadata.json":
                continue
            try:
                trace = json.loads(path.read_text())
            except (OSError, ValueError):
                unlabeled += 1
                continue
            if trace.get("is_synthetic"):
                synthetic_ignored += 1
                continue
            label = trace.get("ground_truth_label")
            if label in CLASSES:
                counts[split][label] += 1
            else:
                unlabeled += 1
    totals = {cls: sum(counts[s][cls] for s in counts) for cls in CLASSES}
    return {
        "counts": {s: dict(counts[s]) for s in counts},
        "totals": totals,
        "targets": TARGETS,
        "remaining": {cls: max(0, TARGETS[cls] - totals[cls]) for cls in CLASSES},
        "synthetic_ignored": synthetic_ignored,
        "unlabeled_or_unreadable": unlabeled,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    status = count_real_traces()
    if args.json:
        print(json.dumps(status, indent=2))
        return 0
    print("Real labelled traces in data/real/ (synthetic never counts):")
    for cls in CLASSES:
        print(f"  {cls:26s} {status['totals'][cls]:4d} / {status['targets'][cls]}"
              f"  (dev {status['counts']['dev'].get(cls, 0)},"
              f" test {status['counts']['test'].get(cls, 0)},"
              f" raw {status['counts']['raw'].get(cls, 0)};"
              f" remaining {status['remaining'][cls]})")
    if status["synthetic_ignored"]:
        print(f"  synthetic traces ignored: {status['synthetic_ignored']}")
    if status["unlabeled_or_unreadable"]:
        print(f"  unlabeled/unreadable files: {status['unlabeled_or_unreadable']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
