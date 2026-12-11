"""
Evaluate SentinelTrace on Collected Real Browser/Agent/Human Traces.

Reports accuracy, F1, confusion matrix, and per-runner/tool breakdown
(Playwright vanilla/stealth/humanizer, Selenium vanilla/stealth/humanizer,
undetected-chromedriver, browser-use, Stagehand, Claude Computer Use, and
consented humans) on data/real/raw/ or data/real/dev/ (or read-only frozen
data/real/test/ when --split test is explicitly requested).
"""

import argparse
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, List

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from packages.collectors.trace_store import REAL_RAW_DIR
from packages.core.features import extract_all_features
from packages.detection.dataset_splits import (
    CLASSES,
    FROZEN_MANIFEST_NAME,
    REAL_DEV_DIR,
    REAL_TEST_DIR,
    extract_subtype,
    load_traces_from_dir,
    normalize_class_label,
    verify_frozen_manifest,
    wilson_interval,
)
from packages.detection.engine import DecisionEngine
from packages.detection.replay import ReplayDetector


def evaluate_real_traces(split: str = "raw", output_json: Path = None) -> Dict[str, Any]:
    if split == "raw":
        traces = load_traces_from_dir(REAL_RAW_DIR)
    elif split == "dev":
        traces = load_traces_from_dir(REAL_DEV_DIR)
    elif split == "test":
        if (REAL_TEST_DIR / FROZEN_MANIFEST_NAME).exists():
            verify_frozen_manifest(REAL_TEST_DIR)
        traces = load_traces_from_dir(REAL_TEST_DIR)
    else:
        raise ValueError(f"Unknown split: {split}")

    if not traces:
        print(f"No real traces found for split={split}.")
        return {"split": split, "total": 0}

    engine = DecisionEngine()
    engine.replay = ReplayDetector(similarity_threshold=0.96)

    y_true: List[str] = []
    y_pred: List[str] = []
    by_subtype = defaultdict(list)

    for tr in traces:
        lbl = normalize_class_label(tr.get("ground_truth_label") or tr.get("label"))
        if lbl not in CLASSES:
            continue
        subtype = extract_subtype(tr)
        feats = extract_all_features(tr)
        verdict = engine.evaluate_session(
            session_id=tr["session_id"],
            task=tr.get("task", "general"),
            session_data=tr,
            features=feats,
            register_replay=True,
        )
        pred = verdict["final_verdict"]
        y_true.append(lbl)
        y_pred.append(pred)
        by_subtype[(lbl, subtype)].append({
            "session_id": tr["session_id"],
            "task": tr.get("task"),
            "pred": pred,
            "correct": pred == lbl,
            "confidence": verdict["confidence"],
            "risk_score": verdict["risk_score"],
            "l1_flags": verdict.get("l1_flags", []),
            "l2_ml_pred": verdict.get("l2_ml_pred"),
        })

    total = len(y_true)
    correct = sum(1 for yt, yp in zip(y_true, y_pred) if yt == yp)
    print("=" * 76)
    print(f"REAL COLLECTED TRACES EVALUATION — SPLIT: {split.upper()} (N={total})")
    print("=" * 76)
    lo, hi = wilson_interval(correct, total)
    print(f"Overall Accuracy: {correct / total * 100:.2f}% ({correct}/{total}) "
          f"[95% Wilson CI: {lo * 100:.1f}%-{hi * 100:.1f}%]")
    classes_present = sorted(set(y_true))
    if len(classes_present) < len(CLASSES):
        print(f"NOTE: this split contains only {classes_present}; it cannot "
              "measure false-positive rates for the missing classes.")

    print("\nBreakdown by (Ground Truth Class, Subtype / Runner):")
    subtype_summary = {}
    for (lbl, st), items in sorted(by_subtype.items()):
        c = sum(1 for x in items if x["correct"])
        preds = dict(Counter(x["pred"] for x in items))
        avg_risk = sum(x["risk_score"] for x in items) / len(items)
        print(
            f"  * [{lbl:22s}] {st:<34s}: {c}/{len(items)} ({c/len(items)*100:5.1f}%) "
            f"| avg_risk={avg_risk:4.1f} | preds={preds}"
        )
        subtype_summary[f"{lbl}:{st}"] = {
            "total": len(items),
            "correct": c,
            "accuracy": round(c / len(items), 4),
            "avg_risk_score": round(avg_risk, 2),
            "pred_distribution": preds,
        }

    report = {
        "split": split,
        "total": total,
        "correct": correct,
        "accuracy": round(correct / total, 4) if total else 0.0,
        "accuracy_wilson95": [round(x, 4) for x in wilson_interval(correct, total)],
        "classes_present": sorted(set(y_true)),
        "by_subtype": subtype_summary,
    }
    if output_json:
        output_json.parent.mkdir(parents=True, exist_ok=True)
        with open(output_json, "w", encoding="utf-8") as fp:
            json.dump(report, fp, indent=2)
        print(f"\nSaved real-trace report to: {output_json}")

    if split == "test" and (REAL_TEST_DIR / FROZEN_MANIFEST_NAME).exists():
        verify_frozen_manifest(REAL_TEST_DIR)

    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Evaluate SentinelTrace on collected real traces.")
    parser.add_argument("--split", choices=["raw", "dev", "test"], default="raw")
    parser.add_argument("--output", type=Path, default=None)
    args = parser.parse_args()
    evaluate_real_traces(split=args.split, output_json=args.output)
