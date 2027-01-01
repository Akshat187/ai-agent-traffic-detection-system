"""
SentinelTrace Multi-Layer Conflict Analysis Script (Bug #5 / Phase 5)

Logs and summarizes disagreements between Layer-2 ML predictions and
deterministic rules / anomaly / replay / context layers, tracking whether
each override HELPED, HURT, or left both wrong. Strictly uses dev splits
(never touches frozen data/test/ or data/real/test/).
"""

import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Dict, Any, List

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from packages.core.features import extract_all_features
from packages.detection.dataset_splits import (
    DEV_DIR,
    REAL_DEV_DIR,
    assert_not_frozen_test,
    load_traces_from_dir,
)
from packages.detection.engine import DecisionEngine


def analyze_split(engine: DecisionEngine, traces: List[Dict[str, Any]], split_name: str) -> Dict[str, Any]:
    """Evaluates traces and audits every ML vs final verdict override and inter-layer disagreement."""
    outcomes = Counter()
    conflicts: List[Dict[str, Any]] = []
    disagreements = 0
    ml_correct = 0
    eng_correct = 0

    for tr in traces:
        y = tr["ground_truth_label"]
        feats = extract_all_features(tr)
        verdict = engine.evaluate_session(
            tr["session_id"], tr.get("task", "general"), tr, feats, register_replay=True
        )
        ml_pred = verdict["l2_ml_pred"]
        final_pred = verdict["final_verdict"]
        if ml_pred == y:
            ml_correct += 1
        if final_pred == y:
            eng_correct += 1

        ca = verdict.get("conflict_analysis") or {}
        if ca.get("has_conflict"):
            disagreements += 1
        if ml_pred != final_pred:
            outcome = (
                "HELPED" if (final_pred == y and ml_pred != y)
                else ("HURT" if (ml_pred == y and final_pred != y) else "NEUTRAL")
            )
            outcomes[outcome] += 1
            conflicts.append({
                "session_id": tr["session_id"],
                "subtype": tr.get("subtype"),
                "ground_truth": y,
                "outcome": outcome,
                **ca,
            })

    total = max(1, len(traces))
    return {
        "split": split_name,
        "total": len(traces),
        "ml_accuracy": round(ml_correct / total, 4),
        "engine_accuracy": round(eng_correct / total, 4),
        "layer_disagreements": disagreements,
        "ml_overrides": sum(outcomes.values()),
        "override_outcomes": dict(outcomes),
        "overrides": conflicts,
    }


def main():
    parser = argparse.ArgumentParser(description="Analyze ML vs Rule/Anomaly/Replay/Context conflicts on dev splits.")
    parser.add_argument("--json-out", type=Path, default=BASE_DIR / "data" / "reports" / "conflict_analysis_dev.json")
    args = parser.parse_args()

    assert_not_frozen_test(DEV_DIR, action="analyze conflicts on")
    assert_not_frozen_test(REAL_DEV_DIR, action="analyze conflicts on")

    engine = DecisionEngine()
    reports = [
        analyze_split(engine, load_traces_from_dir(DEV_DIR), "dev_synthetic"),
        analyze_split(engine, load_traces_from_dir(REAL_DEV_DIR), "real_dev_bots"),
    ]

    for rep in reports:
        print(
            f"\n[{rep['split']}] N={rep['total']} | ML_Acc={rep['ml_accuracy']:.4f} | "
            f"Engine_Acc={rep['engine_accuracy']:.4f} | Disagreements={rep['layer_disagreements']} | "
            f"Overrides={rep['ml_overrides']} {rep['override_outcomes']}"
        )
        for ov in rep["overrides"][:25]:
            print(f"  [{ov['outcome']:<7s}] {ov.get('subtype', ''):<24s} {ov['formatted']} (reason={ov.get('override_reason')})")

    args.json_out.parent.mkdir(parents=True, exist_ok=True)
    with open(args.json_out, "w", encoding="utf-8") as fp:
        json.dump({"splits": reports}, fp, indent=2)
    print(f"\nSaved conflict analysis report to {args.json_out}")


if __name__ == "__main__":
    main()
