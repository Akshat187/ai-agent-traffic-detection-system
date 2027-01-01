"""Real-trace collection status: how many unique labelled HUMAN / AGENTIC_AI /
TRADITIONAL_AUTOMATION traces exist in data/real/, against plan targets.

Read-only. Counts only traces with a ground_truth_label and
is_synthetic=False; synthetic traces are reported separately and never
count toward the real targets (see docs/COLLECTION_PLAN.md).

Deduplicates across ``dev``, ``test``, and ``raw`` by ``session_id`` so files
copied between ``raw`` and split directories are never double-counted. Also
reports ``qualifying_totals`` separately for traces carrying
``REAL_TRAINING_ELIGIBLE_TRUST`` (``VERIFIED`` / ``REVIEWED``).

Usage: python scripts/collection_status.py [--json]
"""
import argparse
import json
import sys
from collections import Counter
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from packages.core.ground_truth import REAL_TRAINING_ELIGIBLE_TRUST

REAL_DIR = BASE_DIR / "data" / "real"
CLASSES = ("HUMAN", "AGENTIC_AI", "TRADITIONAL_AUTOMATION")
_SKIP_FILES = frozenset({"metadata.json", "FROZEN_MANIFEST.json", "manifest.json"})
# Minimum useful cohort per class (dev+test combined) before claiming a
# measured real-world false-positive / detection rate. See COLLECTION_PLAN.md.
TARGETS = {"HUMAN": 100, "AGENTIC_AI": 60, "TRADITIONAL_AUTOMATION": 60}


def count_real_traces(real_dir: Path = REAL_DIR) -> dict:
    counts = {split: Counter() for split in ("dev", "test", "raw")}
    unique_label_by_sid = {}
    unique_trust_by_sid = {}
    split_sids = {split: set() for split in ("dev", "test", "raw")}
    split_vids = {split: set() for split in ("dev", "test", "raw")}
    duplicate_files_across_splits = 0
    synthetic_ignored = 0
    unlabeled = 0
    for split in counts:
        split_dir = real_dir / split
        if not split_dir.is_dir():
            continue
        for path in sorted(split_dir.rglob("*.json")):
            if path.name in _SKIP_FILES:
                continue
            try:
                trace = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                unlabeled += 1
                continue
            if not isinstance(trace, dict):
                unlabeled += 1
                continue
            if trace.get("is_synthetic"):
                synthetic_ignored += 1
                continue
            label = trace.get("ground_truth_label")
            if label not in CLASSES:
                unlabeled += 1
                continue
            counts[split][label] += 1
            raw_sid = trace.get("session_id")
            sid = str(raw_sid).strip() if raw_sid is not None and str(raw_sid).strip() else f"{split}:{path.relative_to(split_dir).as_posix()}"
            raw_vid = trace.get("visitor_id")
            vid = str(raw_vid).strip() if raw_vid is not None and str(raw_vid).strip() else None
            split_sids[split].add(sid)
            if vid:
                split_vids[split].add(vid)
            if sid in unique_label_by_sid:
                duplicate_files_across_splits += 1
                # Upgrade trust only if the duplicate carries a qualifying trust marker
                existing_trust = unique_trust_by_sid[sid]
                new_trust = str(trace.get("label_trust") or "").strip().upper()
                if existing_trust not in REAL_TRAINING_ELIGIBLE_TRUST and new_trust in REAL_TRAINING_ELIGIBLE_TRUST:
                    unique_trust_by_sid[sid] = new_trust
            else:
                unique_label_by_sid[sid] = label
                unique_trust_by_sid[sid] = str(trace.get("label_trust") or "").strip().upper()

    totals = {cls: 0 for cls in CLASSES}
    qualifying_totals = {cls: 0 for cls in CLASSES}
    untrusted_label_count = 0
    for sid, label in unique_label_by_sid.items():
        totals[label] += 1
        if unique_trust_by_sid[sid] in REAL_TRAINING_ELIGIBLE_TRUST:
            qualifying_totals[label] += 1
        else:
            untrusted_label_count += 1

    dev_test_session_overlap = len(split_sids["dev"] & split_sids["test"])
    dev_test_visitor_overlap = len(split_vids["dev"] & split_vids["test"])

    return {
        "counts": {s: dict(counts[s]) for s in counts},
        "totals": totals,
        "unique_totals": dict(totals),
        "qualifying_totals": qualifying_totals,
        "qualifying_remaining": {cls: max(0, TARGETS[cls] - qualifying_totals[cls]) for cls in CLASSES},
        "untrusted_label_count": untrusted_label_count,
        "duplicate_files_across_splits": duplicate_files_across_splits,
        "dev_test_session_overlap": dev_test_session_overlap,
        "dev_test_visitor_overlap": dev_test_visitor_overlap,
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
    print("Real labelled traces in data/real/ (unique by session_id; synthetic never counts):")
    for cls in CLASSES:
        print(
            f"  {cls:26s} {status['totals'][cls]:4d} / {status['targets'][cls]}"
            f"  (qualifying {status['qualifying_totals'][cls]};"
            f" dev {status['counts']['dev'].get(cls, 0)},"
            f" test {status['counts']['test'].get(cls, 0)},"
            f" raw {status['counts']['raw'].get(cls, 0)};"
            f" remaining {status['remaining'][cls]})"
        )
    print(
        f"  duplicate files across splits (e.g. raw mirrors): {status['duplicate_files_across_splits']};"
        f" dev/test overlap: sessions={status['dev_test_session_overlap']}, visitors={status['dev_test_visitor_overlap']}"
    )
    if status["untrusted_label_count"]:
        print(f"  real traces without VERIFIED/REVIEWED label_trust: {status['untrusted_label_count']}")
    if status["synthetic_ignored"]:
        print(f"  synthetic traces ignored: {status['synthetic_ignored']}")
    if status["unlabeled_or_unreadable"]:
        print(f"  unlabeled/unreadable files: {status['unlabeled_or_unreadable']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
