"""
Split Benchmarks into Dev (tunable/gate) and Frozen Test (untouched holdout).

Creates:
  - data/dev/   (tunable dev set used for threshold tuning & retrain gating)
  - data/test/  (frozen test set with SHA-256 FROZEN_MANIFEST.json + read-only lock)

If data/test/FROZEN_MANIFEST.json already exists, this script verifies its integrity
and refuses to overwrite or modify data/test/.
"""

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from packages.detection.dataset_splits import (
    BENCHMARKS_DIR,
    DEV_DIR,
    TEST_DIR,
    FROZEN_MANIFEST_NAME,
    extract_subtype,
    freeze_test_directory,
    load_traces_from_dir,
    normalize_class_label,
    split_traces_by_visitor_stratified,
    verify_frozen_manifest,
)


def _write_split(split_dir: Path, traces: list, split_name: str, seed: int) -> None:
    split_dir.mkdir(parents=True, exist_ok=True)
    for cls_dir_name in ("human", "traditional_automation", "agentic_ai"):
        cls_dir = split_dir / cls_dir_name
        cls_dir.mkdir(parents=True, exist_ok=True)
        for old in cls_dir.glob("*.json"):
            old.unlink()

    manifest = {
        "dataset_name": f"SentinelTrace {split_name.upper()} Split",
        "split": split_name,
        "seed": seed,
        "total_traces": len(traces),
        "classes": {},
    }

    for idx, trace in enumerate(traces, start=1):
        cls = normalize_class_label(trace.get("ground_truth_label") or trace.get("label"))
        subtype = extract_subtype(trace)
        cls_dir = split_dir / cls.lower()
        cls_dir.mkdir(parents=True, exist_ok=True)
        filename = f"{cls.lower()}_{subtype}_{idx:03d}.json"
        out_path = cls_dir / filename
        with open(out_path, "w", encoding="utf-8") as fp:
            json.dump(trace, fp, indent=2)

        cls_entry = manifest["classes"].setdefault(cls, {"count": 0, "subtypes": set(), "files": []})
        cls_entry["count"] += 1
        cls_entry["subtypes"].add(subtype)
        cls_entry["files"].append(filename)

    for cls_entry in manifest["classes"].values():
        cls_entry["subtypes"] = sorted(cls_entry["subtypes"])

    with open(split_dir / "metadata.json", "w", encoding="utf-8") as fp:
        json.dump(manifest, fp, indent=2)


def main() -> None:
    parser = argparse.ArgumentParser(description="Split dataset into data/dev and frozen data/test.")
    parser.add_argument("--source", type=Path, default=BENCHMARKS_DIR, help="Source benchmark directory.")
    parser.add_argument("--dev-ratio", type=float, default=0.5, help="Fraction placed in dev split (default 0.5).")
    parser.add_argument("--seed", type=int, default=202610, help="Deterministic split seed.")
    args = parser.parse_args()

    frozen_manifest = TEST_DIR / FROZEN_MANIFEST_NAME
    if frozen_manifest.exists():
        status = verify_frozen_manifest(TEST_DIR)
        print(
            f"Frozen test set already exists and passed integrity check "
            f"({status['file_count']} files). Leaving data/test/ untouched."
        )
        return

    traces = load_traces_from_dir(args.source)
    if not traces:
        print(f"ERROR: No traces found in {args.source}")
        sys.exit(1)

    dev_traces, test_traces = split_traces_by_visitor_stratified(
        traces, dev_ratio=args.dev_ratio, seed=args.seed
    )

    # Assert zero visitor and session overlap
    dev_visitors = {str(t.get("visitor_id") or t.get("session_id")) for t in dev_traces}
    test_visitors = {str(t.get("visitor_id") or t.get("session_id")) for t in test_traces}
    assert not (dev_visitors & test_visitors), "Visitor leakage across dev/test split!"

    dev_sids = {t["session_id"] for t in dev_traces}
    test_sids = {t["session_id"] for t in test_traces}
    assert not (dev_sids & test_sids), "Session ID overlap across dev/test split!"

    _write_split(DEV_DIR, dev_traces, "dev", args.seed)
    _write_split(TEST_DIR, test_traces, "test", args.seed)
    manifest_path = freeze_test_directory(TEST_DIR)
    verify_frozen_manifest(TEST_DIR)

    dev_counts = Counter(normalize_class_label(t.get("ground_truth_label")) for t in dev_traces)
    test_counts = Counter(normalize_class_label(t.get("ground_truth_label")) for t in test_traces)

    print(f"Split {len(traces)} traces -> dev={len(dev_traces)} {dict(dev_counts)}, test={len(test_traces)} {dict(test_counts)}")
    print(f"Dev set written to : {DEV_DIR}")
    print(f"Frozen test set    : {TEST_DIR} (manifest: {manifest_path})")


if __name__ == "__main__":
    main()
