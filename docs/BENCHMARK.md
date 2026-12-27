# SentinelTrace - Benchmark Evaluation Report (DEV)

> **Provenance**: Synthetic Simulator Benchmark (`synthetic=360`, `real=0`)  
> **Split Evaluated**: `dev` (training seeds excluded; same simulator family as training — not a real-world holdout)  
> **Architecture**: 5-Layer Evidence-Fusion DecisionEngine + Calibrated Layer-2 ML  

---

## 1. Executive Summary

This report records SentinelTrace performance on the `dev` split (`Synthetic Simulator Benchmark`).
Dev-split and `data/benchmarks/` synthetic traces are marked `is_synthetic=True` with a recorded `subtype` (benchmarks provenance repaired 17 Dec 2026); frozen `data/test/` traces (raw files) still carry legacy `is_synthetic=False` and no `subtype` field, but loaders/validators apply the versioned `data/test_provenance_overlay.json` so effective provenance is `is_synthetic=True` with subtype derived from recorded `data_source`; frozen raw files/hashes are not rewritten (run `python scripts/validate_dataset.py`) and measure behavior on simulated profiles; real-browser verification lives separately under `data/real/` (`scripts/evaluate_real_traces.py`).

### Primary KPIs

| Metric | Measured Value | Target | Status |
| :--- | :---: | :---: | :---: |
| **5-Layer Engine Accuracy** | **100.00%** | $\ge 90.0\%$ | **PASS** |
| **Layer-2 ML Standalone Accuracy** | **97.78%** | $\ge 90.0\%$ | **PASS** |
| **Macro-Averaged F1** | **1.0000** | $\ge 0.9000$ | **PASS** |
| **Expected Calibration Error (ECE)** | **0.0170** | $\le 0.0800$ | **PASS (Calibrated)** |
| **Multi-class Brier Score** | **0.0321** | $\le 0.1500$ | **PASS (Optimal)** |
| **ML vs Engine Conflicts** | **8/360** | Low & justified | — |
| **Mean Inference Latency** | **18.17 ms** | $\le 50.0\text{ ms}$ | **PASS (Real-time)** |
| **P95 Inference Latency** | **28.57 ms** | $\le 100.0\text{ ms}$ | **PASS (Real-time)** |

---

## 2. Classification Performance Matrix

### Per-Class Precision, Recall, and F1

| Target Classification | Precision | Recall | F1-Score | Support |
| :--- | :---: | :---: | :---: | :---: |
| **HUMAN** | 100.00% | 100.00% | 1.0000 | 120 |
| **TRADITIONAL_AUTOMATION** | 100.00% | 100.00% | 1.0000 | 120 |
| **AGENTIC_AI** | 100.00% | 100.00% | 1.0000 | 120 |


### Confusion Matrix

| True \ Pred | HUMAN | TRADITIONAL_AUTOMATION | AGENTIC_AI |
| :--- | :---: | :---: | :---: |
| **HUMAN** | 120 | 0 | 0 |
| **TRADITIONAL_AUTOMATION** | 0 | 120 | 0 |
| **AGENTIC_AI** | 0 | 0 | 120 |


### Accuracy by Confidence Threshold (Layer-2 Calibrated Probabilities)

| Confidence Threshold | Coverage | Accuracy |
| :--- | :---: | :---: |
| `>= 0.50` | 100.0% (360/360) | 97.78% |
| `>= 0.70` | 98.9% (356/360) | 98.60% |
| `>= 0.85` | 98.6% (355/360) | 98.87% |
| `>= 0.90` | 98.3% (354/360) | 99.15% |


---

## 3. Subtype & Adversarial Breakdown

| Subtype | True Class | Accuracy | Top Contributing Signals |
| :--- | :---: | :---: | :--- |
| `browsing_human` | HUMAN | 100.0% (14/14) | `Neutral reading dwell / organic kinematics` |
| `copy_paste_filler` | HUMAN | 100.0% (13/13) | `Neutral reading dwell / organic kinematics` |
| `deterministic` | TRADITIONAL_AUTOMATION | 100.0% (24/24) | `Artificial coordinate jitter detected (target decel: 1.00, micro-corrections: 0) — evasive bot spoofing human tremor, Synthetic uniform typing cadence (CV: 0.035, hold: 14ms) — characteristic of automation` |
| `dom_agent` | AGENTIC_AI | 100.0% (30/30) | `Agentic behavior profile: autonomous goal-directed navigation, planning pause cadence, and context-dependent action selection, Goal-directed deliberation pauses (80% of session time, LLM gap ratio: 80%) — agentic planning signature` |
| `evasive` | TRADITIONAL_AUTOMATION | 100.0% (24/24) | `Artificial coordinate jitter detected (target decel: 0.51, micro-corrections: 2) — evasive bot spoofing human tremor, Deterministic scripted behavior signature: uniform timing, predictable sequence` |
| `fast_agent` | AGENTIC_AI | 100.0% (30/30) | `Abnormally linear mouse trajectory (straightness: 0.99) — consistent with scripted automation, Agentic behavior profile: autonomous goal-directed navigation, planning pause cadence, and context-dependent action selection` |
| `fast_power_user` | HUMAN | 100.0% (13/13) | `Behavioral anomaly: Sub-50ms reaction time beyond human perceptual limits` |
| `headless_dom` | TRADITIONAL_AUTOMATION | 100.0% (24/24) | `Behavioral anomaly: Abnormally straight trajectory (> 0.95) with zero tremor, Behavioral anomaly: Sub-50ms reaction time beyond human perceptual limits` |
| `hybrid_agent` | AGENTIC_AI | 100.0% (30/30) | `Abnormally linear mouse trajectory (straightness: 1.00) — consistent with scripted automation, Agentic behavior profile: autonomous goal-directed navigation, planning pause cadence, and context-dependent action selection` |
| `keyboard_focused` | HUMAN | 100.0% (14/14) | `Neutral reading dwell / organic kinematics` |
| `mobile_touch` | HUMAN | 100.0% (13/13) | `Neutral reading dwell / organic kinematics` |
| `organic_mouse` | HUMAN | 100.0% (14/14) | `Neutral reading dwell / organic kinematics` |
| `prompt_typing` | HUMAN | 100.0% (13/13) | `Neutral reading dwell / organic kinematics` |
| `randomized` | TRADITIONAL_AUTOMATION | 100.0% (24/24) | `Artificial coordinate jitter detected (target decel: 1.00, micro-corrections: 0) — evasive bot spoofing human tremor, Synthetic uniform typing cadence (CV: 0.066, hold: 19ms) — characteristic of automation` |
| `slow_network_lag` | HUMAN | 100.0% (13/13) | `Neutral reading dwell / organic kinematics` |
| `stealth_humanized_bot` | TRADITIONAL_AUTOMATION | 100.0% (24/24) | `Deterministic scripted behavior signature: uniform timing, predictable sequence` |
| `straight_mouse_human` | HUMAN | 100.0% (13/13) | `Abnormally linear mouse trajectory (straightness: 1.00) — consistent with scripted automation, Behavioral anomaly: Abnormally straight trajectory (> 0.95) with zero tremor` |
| `trajectory_agent` | AGENTIC_AI | 100.0% (30/30) | `Abnormally linear mouse trajectory (straightness: 0.95) — consistent with scripted automation, Agentic behavior profile: autonomous goal-directed navigation, planning pause cadence, and context-dependent action selection` |


---

## 4. Leakage Audit Progression & Real-World Validation Summary

- **Bug #1 & #2 (Data Leakage & Synthetic Labeling)**: `_bootstrap_ml()`, `train_model.py`, and `retrain_model.py` no longer ingest benchmark/dev/test splits during training. Dev-split and `data/benchmarks/` synthetic traces are marked `is_synthetic=True` with a recorded `subtype` (benchmarks provenance repaired 17 Dec 2026); frozen `data/test/` traces (raw files) retain legacy labels, while `data/test_provenance_overlay.json` corrects effective provenance in loaders/validators without rewriting frozen files; `scripts/validate_dataset.py` still fails on synthetic-split anomalies, and frozen `data/test/` is SHA-256 locked (`301` files).
- **Bug #3 & #4 (Real-World Alignment & Feature Validation)**: Vetted `50`-feature `ExtraTrees` classifier with normalized kinematics, browser-realistic `>=20ms` cursor sampling bounds, exponential `key_uniformity_score = exp(-3 * CV)`, `effective_key_hold_ms`, `scroll_velocity_cv`, and trust/presence flags.

| Audit Milestone / Split | Layer-2 ML Acc | 5-Layer Engine Acc | Notes |
| :--- | :---: | :---: | :--- |
| Pre-fix 26-feature baseline (`RandomForest`) | 56.25% (initial real dev) / 37.50% (`ExtraTrees` 26f) | — | Zero real-data generalization due to raw kinematic/timing simulator artifacts |
| +Vetted 50 features (`ExtraTrees`) milestone | **93.48% (43/46)** (`data/real/dev`) | **93.48% (43/46)** | Historical milestone before later stealth-humaniser fixes. Train/eval visitor and exact feature-vector overlap audited by `scripts/check_leakage.py` (incl. `data/benchmarks/` vs training); real captures are Playwright/Selenium/UC (10 runners × 3 tasks) |
| Later detection fixes (current README figure) | — | **97.83% (45/46)** (`data/real/dev`) | Current 5-layer result after diluted synthetic-input / ghost-cursor handling; still automation-only, not real-human accuracy. |
| Frozen real bots (`data/real/test`) | **93.33% (14/15)** | **93.33% (14/15)** | SHA-256 frozen split across all 10 automation runners (`TRADITIONAL_AUTOMATION` only, small n) |
| Latest 18-subtype LOSO mean (`data/loso_report.json`) | **89.14%** | **94.64%** | Evaluated strictly holding out each behavioral subtype during training |

> **Honest Dataset Limitation**: Persistent `data/real/dev/` (`46` traces) and frozen `data/real/test/` (`15` traces) contain verified real browser automation (`TRADITIONAL_AUTOMATION`) captures across 10 frameworks. No verified real-human traces exist yet, so human false-positive rates are unmeasured; IRB/study-consented `/visitor/study` human volunteers (`VERIFIED`) and live third-party `AGENTIC_AI` browser captures (requiring external LLM API keys) remain open collection tracks. See `DATASET.md`.

---

## 5. Reproduction

```bash
# Check leakage & class/task/subtype balance
python scripts/check_leakage.py
python scripts/check_balance.py
python scripts/validate_dataset.py  # currently exits 1: synthetic-split anomalies (see DATASET.md)

# Evaluate synthetic dev split, frozen synthetic test split, real browser traces & full research suite
python scripts/benchmark_evaluation.py --split dev
python scripts/benchmark_evaluation.py --split test --no-report
python scripts/evaluate_real_traces.py --split dev
python scripts/evaluate_real_traces.py --split test
python scripts/run_research_evaluation.py
```
