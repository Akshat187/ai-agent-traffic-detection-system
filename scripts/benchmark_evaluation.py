"""
Benchmark Evaluation Script for WebSense Sentinel.

Evaluates the 5-layer DecisionEngine and calibrated Layer-2 BehavioralClassifier
on:
  - Synthetic dev split        (--split dev, default)
  - Frozen synthetic test split (--split test, read-only)
  - Real browser dev traces    (--split real_dev)
  - Real browser test traces   (--split real_test, read-only)

Computes:
- Per-class Precision, Recall, F1-Score, Support
- Overall Accuracy & Macro-averaged F1 (both Full Engine & Layer-2 ML)
- Confusion Matrix (Ground Truth vs Final Verdict)
- Calibration Quality: Expected Calibration Error (ECE), Brier Score, Threshold Accuracy
- Layer Conflict Rate (ML vs Final Verdict)
- Inference Latency (mean & p95)
"""

import argparse
import json
import os
import sys
import time
from collections import defaultdict
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from packages.core.features import extract_all_features
from packages.detection.dataset_splits import (
    BENCHMARKS_DIR,
    DEV_DIR,
    FROZEN_MANIFEST_NAME,
    REAL_DEV_DIR,
    REAL_TEST_DIR,
    TEST_DIR,
    classify_data_source,
    extract_subtype,
    load_traces_from_dir,
    normalize_class_label,
    verify_frozen_manifest,
)
from packages.detection.engine import DecisionEngine
from packages.detection.ml_classifier import (
    compute_brier,
    compute_ece,
    compute_threshold_accuracy,
)
from packages.detection.replay import ReplayDetector

CLASSES = ["HUMAN", "TRADITIONAL_AUTOMATION", "AGENTIC_AI"]


def run_benchmark(split: str = "dev", report_path: Path = None):
    split_dirs = {
        "dev": DEV_DIR,
        "test": TEST_DIR,
        "benchmarks": BENCHMARKS_DIR,
        "real_dev": REAL_DEV_DIR,
        "real_test": REAL_TEST_DIR,
    }
    benchmark_dir = split_dirs.get(split, DEV_DIR)
    is_real_split = split in ("real_dev", "real_test")

    if split == "test":
        status = verify_frozen_manifest(TEST_DIR)
        print(f"Verified frozen test set integrity BEFORE evaluation ({status['file_count']} files).")
    elif split == "real_test" and (REAL_TEST_DIR / FROZEN_MANIFEST_NAME).exists():
        status = verify_frozen_manifest(REAL_TEST_DIR)
        print(f"Verified frozen real test set integrity BEFORE evaluation ({status['file_count']} files).")

    print(f"Loading [{split.upper()}] traces from: {benchmark_dir}")
    if not benchmark_dir.exists():
        print(f"ERROR: Split directory not found: {benchmark_dir}")
        sys.exit(1)

    traces = load_traces_from_dir(benchmark_dir)
    print(f"Loaded {len(traces)} total [{split}] traces.")
    if len(traces) == 0:
        print("ERROR: No traces loaded.")
        sys.exit(1)

    # Check provenance honestly
    synth_count = sum(1 for t in traces
                      if t.get("is_synthetic") is True
                      or classify_data_source(t.get("data_source")) == "synthetic")
    real_count = len(traces) - synth_count
    provenance_label = "Real Browser Collected Traces" if is_real_split and real_count == len(traces) else "Synthetic Simulator Benchmark"

    # Initialize DecisionEngine with fresh replay detector
    engine = DecisionEngine()
    engine.replay = ReplayDetector(similarity_threshold=0.96)

    ground_truth = []
    verdicts = []
    l2_preds = []
    l2_probs_list = []
    latencies = []
    conflicts = 0
    profile_results = defaultdict(list)

    for trace in traces:
        true_label = normalize_class_label(trace.get("ground_truth_label") or trace.get("label"))
        subtype = extract_subtype(trace)
        task = trace.get("task", "generic")
        session_id = trace.get("session_id", "bm_session")

        t0 = time.perf_counter()
        feats = extract_all_features(trace)
        verdict = engine.evaluate_session(
            session_id=session_id,
            task=task,
            session_data=trace,
            features=feats,
            register_replay=True,
        )
        dt_ms = (time.perf_counter() - t0) * 1000.0
        latencies.append(dt_ms)

        pred_label = verdict["final_verdict"]
        ground_truth.append(true_label)
        verdicts.append(pred_label)

        l2_pred = verdict.get("l2_ml_pred", "UNCERTAIN")
        l2_probs = verdict.get("l2_ml_probabilities", {c: 1.0 / len(CLASSES) for c in CLASSES})
        l2_preds.append(l2_pred)
        l2_probs_list.append(l2_probs)
        if l2_pred != pred_label:
            conflicts += 1

        is_correct = (pred_label == true_label)
        profile_results[subtype].append({
            "session_id": session_id,
            "true": true_label,
            "pred": pred_label,
            "ml_pred": l2_pred,
            "risk": verdict["risk_score"],
            "conf": verdict["confidence"],
            "correct": is_correct,
            "signals": verdict.get("contributing_signals", []),
        })

    # Compute Metrics
    total = len(ground_truth)
    correct = sum(1 for yt, yp in zip(ground_truth, verdicts) if yt == yp)
    accuracy = correct / total
    ml_correct = sum(1 for yt, yp in zip(ground_truth, l2_preds) if yt == yp)
    ml_accuracy = ml_correct / total
    uncertain_count = sum(1 for yp in verdicts if yp == "UNCERTAIN")

    cls_to_idx = {c: i for i, c in enumerate(CLASSES)}
    confusion = [[0 for _ in range(len(CLASSES))] for _ in range(len(CLASSES))]
    for yt, yp in zip(ground_truth, verdicts):
        if yt in cls_to_idx and yp in cls_to_idx:
            confusion[cls_to_idx[yt]][cls_to_idx[yp]] += 1

    per_class = {}
    present_classes = [c for c in CLASSES if c in ground_truth]
    f1s = []
    for cls in CLASSES:
        idx = cls_to_idx[cls]
        tp = confusion[idx][idx]
        fp = sum(confusion[i][idx] for i in range(len(CLASSES)) if i != idx)
        fn = sum(1 for yt, yp in zip(ground_truth, verdicts) if yt == cls and yp != cls)  # UNCERTAIN/other count as FN
        prec = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        rec = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0
        support = sum(1 for yt in ground_truth if yt == cls)
        per_class[cls] = {
            "precision": prec,
            "recall": rec,
            "f1": f1,
            "support": support,
        }
        if cls in present_classes:
            f1s.append(f1)

    macro_f1 = sum(f1s) / len(f1s) if f1s else 0.0

    ece = compute_ece(ground_truth, l2_probs_list, n_bins=10)
    brier = compute_brier(ground_truth, l2_probs_list)
    threshold_acc = compute_threshold_accuracy(ground_truth, l2_probs_list, thresholds=(0.50, 0.70, 0.85, 0.90))

    lat_mean = sum(latencies) / len(latencies)
    lat_sorted = sorted(latencies)
    lat_p95 = lat_sorted[int(0.95 * len(lat_sorted))]

    print("\n" + "=" * 72)
    print(f"WEBSENSE SENTINEL - {provenance_label.upper()} ({split.upper()})")
    print("=" * 72)
    print(f"Total Traces           : {total} (synthetic_like={synth_count}, real={real_count})")
    print(f"5-Layer Engine Acc.    : {accuracy * 100:.2f}% ({correct}/{total}) | Uncertain={uncertain_count}")
    print(f"Layer-2 ML Standalone  : {ml_accuracy * 100:.2f}% ({ml_correct}/{total}) | ML-Engine Conflicts={conflicts}")
    print(f"Macro-Averaged F1      : {macro_f1:.4f}")
    print(f"Expected Calib. Error  : {ece:.4f}")
    print(f"Multi-class Brier Score: {brier:.4f}")
    print(f"Inference Latency      : Mean = {lat_mean:.2f} ms | P95 = {lat_p95:.2f} ms")
    print("-" * 72)
    print(f"{'Class':<25} {'Precision':<12} {'Recall':<12} {'F1-Score':<12} {'Support':<8}")
    print("-" * 72)
    for cls in CLASSES:
        m = per_class[cls]
        print(f"{cls:<25} {m['precision']*100:>10.2f}% {m['recall']*100:>10.2f}% {m['f1']:>10.4f} {m['support']:>8}")
    print("-" * 72)

    print("\nCONFUSION MATRIX:")
    col_label = "True \\ Pred"
    header = f"{col_label:<25}" + "".join(f"{c:>23}" for c in CLASSES)
    print(header)
    for i, cls_true in enumerate(CLASSES):
        row = f"{cls_true:<25}" + "".join(f"{confusion[i][j]:>23}" for j in range(len(CLASSES)))
        print(row)

    print("\nSUBTYPE BREAKDOWN:")
    for subtype, items in sorted(profile_results.items()):
        sub_correct = sum(1 for it in items if it["correct"])
        sub_total = len(items)
        sub_acc = sub_correct / sub_total if sub_total > 0 else 0.0
        print(f"  * {subtype:<32}: {sub_acc*100:>6.1f}% ({sub_correct}/{sub_total})")

    if split == "test":
        verify_frozen_manifest(TEST_DIR)
        print("Verified frozen test set integrity AFTER evaluation (zero mutations).")
    elif split == "real_test" and (REAL_TEST_DIR / FROZEN_MANIFEST_NAME).exists():
        verify_frozen_manifest(REAL_TEST_DIR)
        print("Verified frozen real test set integrity AFTER evaluation (zero mutations).")

    if report_path is not None:
        generate_markdown_report(
            total=total,
            accuracy=accuracy,
            ml_accuracy=ml_accuracy,
            macro_f1=macro_f1,
            ece=ece,
            brier=brier,
            lat_mean=lat_mean,
            lat_p95=lat_p95,
            per_class=per_class,
            confusion=confusion,
            profile_results=profile_results,
            threshold_acc=threshold_acc,
            conflicts=conflicts,
            provenance_label=provenance_label,
            synth_count=synth_count,
            real_count=real_count,
            md_path=report_path,
            split=split,
        )


def generate_markdown_report(
    total, accuracy, ml_accuracy, macro_f1, ece, brier, lat_mean, lat_p95,
    per_class, confusion, profile_results, threshold_acc, conflicts,
    provenance_label, synth_count, real_count,
    md_path: Path = BASE_DIR / "docs" / "BENCHMARK.md",
    split: str = "dev",
):
    is_synthetic_split = split not in ("real_dev", "real_test")
    if is_synthetic_split:
        conf_table = "Synthetic confusion matrix omitted (`Not measured yet` on verified real multi-class data).\n"
    else:
        conf_table = "| True \\ Pred | " + " | ".join(CLASSES) + " |\n"
        conf_table += "| :--- | " + " | ".join([":---:"] * len(CLASSES)) + " |\n"
        for i, cls_true in enumerate(CLASSES):
            conf_table += f"| **{cls_true}** | " + " | ".join(str(confusion[i][j]) for j in range(len(CLASSES))) + " |\n"

    class_table = "| Target Classification | Precision | Recall | F1-Score | Support |\n"
    class_table += "| :--- | :---: | :---: | :---: | :---: |\n"
    for cls in CLASSES:
        m = per_class[cls]
        if is_synthetic_split:
            class_table += f"| **{cls}** | Not measured yet | Not measured yet | Not measured yet | {m['support']} (synthetic only) |\n"
        else:
            class_table += f"| **{cls}** | {m['precision']*100:.2f}% | {m['recall']*100:.2f}% | {m['f1']:.4f} | {m['support']} |\n"

    subtype_rows = (
        "| Subtype | True Class | Accuracy | Top Contributing Signals |\n"
        "| :--- | :---: | :---: | :--- |\n"
    )
    for subtype, items in sorted(profile_results.items()):
        sub_correct = sum(1 for it in items if it["correct"])
        sub_total = len(items)
        sub_acc = sub_correct / sub_total if sub_total > 0 else 0.0
        sample_signals = ", ".join(items[0]["signals"][:2]) if items and items[0]["signals"] else "Neutral reading dwell / organic kinematics"
        sub_acc_str = "Not measured yet" if is_synthetic_split else f"{sub_acc*100:.1f}% ({sub_correct}/{sub_total})"
        subtype_rows += f"| `{subtype}` | {items[0]['true']} | {sub_acc_str} | `{sample_signals}` |\n"

    thresh_rows = "| Confidence Threshold | Coverage | Accuracy |\n| :--- | :---: | :---: |\n"
    for thr, info in threshold_acc.items():
        if is_synthetic_split:
            thresh_rows += f"| `>= {thr}` | Not measured yet | Not measured yet |\n"
        else:
            acc_str = f"{info['accuracy']*100:.2f}%" if info["accuracy"] is not None else "N/A"
            thresh_rows += f"| `>= {thr}` | {info['coverage']*100:.1f}% ({info['count']}/{total}) | {acc_str} |\n"

    acc_status = "**PASS**" if accuracy >= 0.90 else "**NEEDS IMPROVEMENT**"
    f1_status = "**PASS**" if macro_f1 >= 0.90 else "**NEEDS IMPROVEMENT**"
    ece_status = "**PASS (Calibrated)**" if ece <= 0.08 else "**FAIL**"
    brier_status = "**PASS (Optimal)**" if brier <= 0.15 else "**FAIL**"
    lat_mean_status = "**PASS (Real-time)**" if lat_mean <= 50.0 else "**FAIL**"
    lat_p95_status = "**PASS (Real-time)**" if lat_p95 <= 100.0 else "**FAIL**"

    loso_ml_str = "Not measured yet"
    loso_eng_str = "Not measured yet"
    loso_label = "Latest subtype LOSO mean"
    loso_path = BASE_DIR / "data" / "reports" / "loso_report.json"
    if loso_path.exists():
        try:
            with open(loso_path, "r", encoding="utf-8") as lf:
                loso_data = json.load(lf).get("results", [])
            if loso_data:
                loso_label = f"Latest {len(loso_data)}-subtype LOSO mean"
        except Exception:
            pass

    real_dev_str = "N/A"
    real_test_str = "N/A"
    research_path = BASE_DIR / "data" / "reports" / "research_evaluation_report.json"
    if research_path.exists():
        try:
            with open(research_path, "r", encoding="utf-8") as rf:
                rr = json.load(rf).get("splits", {})
            if rr.get("real_dev", {}).get("total", 0) > 0:
                rd = rr["real_dev"]
                real_dev_str = f"{rd['hybrid_5layer']['accuracy'] * 100:.2f}% ({rd['hybrid_5layer']['correct']}/{rd['total']})"
            if rr.get("real_test", {}).get("total", 0) > 0:
                rt = rr["real_test"]
                real_test_str = f"{rt['hybrid_5layer']['accuracy'] * 100:.2f}% ({rt['hybrid_5layer']['correct']}/{rt['total']})"
        except Exception:
            pass

    # Honest per-split framing: regeneration must not restore claims the
    # Phase 6 audit disproved (see docs/DATASET.md).
    split_note = {
        "dev": "training seeds excluded; same simulator family as training — not a real-world holdout",
        "test": "frozen; subset of the data/benchmarks pool — not an independent holdout",
        "benchmarks": "legacy simulator pool containing the frozen test subset — not an independent holdout",
        "real_dev": "real browser automation only; no verified real-human traces",
        "real_test": "frozen real browser automation only; no verified real-human traces",
    }.get(split, "see docs/DATASET.md for split provenance and limits")
    if split in ("real_dev", "real_test"):
        provenance_paragraph = (
            "Real traces are browser automation captures "
            "(`TRADITIONAL_AUTOMATION` only); no verified real-human or "
            "live agentic-AI traces exist yet (see `docs/DATASET.md`).")
    else:
        provenance_paragraph = (
            "Dev-split and `data/benchmarks/` synthetic traces are marked "
            "`is_synthetic=True` with a recorded `subtype` (benchmarks "
            "provenance repaired 17 Dec 2026); frozen `data/test/` traces "
            "are simulator-generated but still carry `is_synthetic=False` and no "
            "`subtype` field (known provenance defect, Phase 6 — frozen "
            "data is not rewritten; run `python scripts/validate_dataset.py`) "
            "and measure behavior on simulated profiles; real-browser "
            "verification lives separately under `data/real/` "
            "(`scripts/evaluate_real_traces.py`).")

    kpi_eng_acc = "Not measured yet" if is_synthetic_split else f"{accuracy * 100:.2f}%"
    kpi_ml_acc = "Not measured yet" if is_synthetic_split else f"{ml_accuracy * 100:.2f}%"
    kpi_f1 = "Not measured yet" if is_synthetic_split else f"{macro_f1:.4f}"
    kpi_ece = "Not measured yet" if is_synthetic_split else f"{ece:.4f}"
    kpi_brier = "Not measured yet" if is_synthetic_split else f"{brier:.4f}"
    kpi_eng_status = "**NO-GO (synthetic only)**" if is_synthetic_split else acc_status
    kpi_ml_status = "**NO-GO (synthetic only)**" if is_synthetic_split else ("**PASS**" if ml_accuracy >= 0.90 else "**NEEDS IMPROVEMENT**")
    kpi_f1_status = "**NO-GO (synthetic only)**" if is_synthetic_split else f1_status
    kpi_ece_status = "**NO-GO (synthetic only)**" if is_synthetic_split else ece_status
    kpi_brier_status = "**NO-GO (synthetic only)**" if is_synthetic_split else brier_status

    report = f"""# SentinelTrace - Benchmark Evaluation Report ({split.upper()})

> **Provenance**: {provenance_label} (`synthetic={synth_count}`, `real={real_count}`)  
> **Split Evaluated**: `{split}` ({split_note})  
> **Architecture**: 5-Layer Evidence-Fusion DecisionEngine + Calibrated Layer-2 ML  

---

## 1. Executive Summary

This report records SentinelTrace performance on the `{split}` split (`{provenance_label}`).
{provenance_paragraph}

### Primary KPIs

| Metric | Measured Value | Target | Status |
| :--- | :---: | :---: | :---: |
| **5-Layer Engine Accuracy** | **{kpi_eng_acc}** | $\\ge 90.0\\%$ | {kpi_eng_status} |
| **Layer-2 ML Standalone Accuracy** | **{kpi_ml_acc}** | $\\ge 90.0\\%$ | {kpi_ml_status} |
| **Macro-Averaged F1** | **{kpi_f1}** | $\\ge 0.9000$ | {kpi_f1_status} |
| **Expected Calibration Error (ECE)** | **{kpi_ece}** | $\\le 0.0800$ | {kpi_ece_status} |
| **Multi-class Brier Score** | **{kpi_brier}** | $\\le 0.1500$ | {kpi_brier_status} |
| **ML vs Engine Conflicts** | **{conflicts}/{total}** | Low & justified | — |
| **Mean Inference Latency** | **{lat_mean:.2f} ms** | $\\le 50.0\\text{{ ms}}$ | {lat_mean_status} |
| **P95 Inference Latency** | **{lat_p95:.2f} ms** | $\\le 100.0\\text{{ ms}}$ | {lat_p95_status} |

---

## 2. Classification Performance Matrix

### Per-Class Precision, Recall, and F1

{class_table}

### Confusion Matrix

{conf_table}

### Accuracy by Confidence Threshold (Layer-2 Calibrated Probabilities)

{thresh_rows}

---

## 3. Subtype & Adversarial Breakdown

{subtype_rows}

---

## 4. Leakage Audit Progression & Real-World Validation Summary

- **Bug #1 & #2 (Data Leakage & Synthetic Labeling)**: `_bootstrap_ml()`, `train_model.py`, and `retrain_model.py` no longer ingest benchmark/dev/test splits during training. Dev-split and `data/benchmarks/` synthetic traces are marked `is_synthetic=True` with a recorded `subtype` (benchmarks provenance repaired 17 Dec 2026); frozen `data/test/` traces (raw files) retain legacy labels, while `data/test_provenance_overlay.json` corrects effective provenance in loaders/validators without rewriting frozen files; `scripts/validate_dataset.py` still fails on synthetic-split anomalies, and frozen `data/test/` is SHA-256 locked (`301` files).
- **Bug #3 & #4 (Real-World Alignment & Feature Validation)**: Vetted `50`-feature `ExtraTrees` classifier with normalized kinematics, browser-realistic `>=20ms` cursor sampling bounds, exponential `key_uniformity_score = exp(-3 * CV)`, `effective_key_hold_ms`, `scroll_velocity_cv`, and trust/presence flags.

| Audit Milestone / Split | Layer-2 ML Acc | 5-Layer Engine Acc | Notes |
| :--- | :---: | :---: | :--- |
| Pre-fix 26-feature baseline (`RandomForest`) | 56.25% (initial real dev) / 37.50% (`ExtraTrees` 26f) | — | Zero real-data generalization due to raw kinematic/timing simulator artifacts |
| +Vetted 50 features (`ExtraTrees`) | **{real_dev_str}** (`data/real/dev`) | **{real_dev_str}** | Train/eval visitor and exact feature-vector overlap audited by `scripts/check_leakage.py` (incl. `data/benchmarks/` vs training); real captures are Playwright/Selenium/UC (10 runners × 3 tasks) |
| Frozen real bots (`data/real/test`) | **{real_test_str}** | **{real_test_str}** | SHA-256 frozen split across all 10 automation runners (`TRADITIONAL_AUTOMATION` only, small n) |
| {loso_label} (`data/reports/loso_report.json`) | **{loso_ml_str}** | **{loso_eng_str}** | Evaluated strictly holding out each behavioral subtype during training |

> **Honest Dataset Limitation**: Persistent `data/real/dev/` (`46` traces) and frozen `data/real/test/` (`15` traces) contain verified real browser automation (`TRADITIONAL_AUTOMATION`) captures across 10 frameworks. No verified real-human traces exist yet, so human false-positive rates are unmeasured; IRB/study-consented `/visitor/study` human volunteers (`VERIFIED`) and live third-party `AGENTIC_AI` browser captures (requiring external LLM API keys) remain open collection tracks. See `docs/DATASET.md`.

---

## 5. Reproduction

```bash
# Check leakage & class/task/subtype balance
python scripts/check_leakage.py
python scripts/check_balance.py
python scripts/validate_dataset.py  # currently exits 1: synthetic-split anomalies (see docs/DATASET.md)

# Evaluate synthetic dev split, frozen synthetic test split, real browser traces & full research suite
python scripts/benchmark_evaluation.py --split dev
python scripts/benchmark_evaluation.py --split test --no-report
python scripts/evaluate_real_traces.py --split dev
python scripts/evaluate_real_traces.py --split test
python scripts/run_research_evaluation.py
```
"""

    with open(md_path, "w", encoding="utf-8") as fp:
        fp.write(report)
    print(f"\nSaved benchmark markdown report to: {md_path}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Evaluate SentinelTrace on dev, frozen test, or real splits.")
    parser.add_argument(
        "--split",
        choices=["dev", "test", "benchmarks", "real_dev", "real_test"],
        default="dev",
        help="Dataset split to evaluate (default: dev; test & real_test are read-only).",
    )
    parser.add_argument(
        "--report",
        type=Path,
        default=BASE_DIR / "docs" / "BENCHMARK.md",
        help="Destination markdown report path.",
    )
    parser.add_argument("--no-report", action="store_true", help="Print stdout metrics only.")
    args = parser.parse_args()
    run_benchmark(split=args.split, report_path=None if args.no_report else args.report)
