# SentinelTrace — Research-Grade Evaluation Report

> Generated directly by `scripts/run_research_evaluation.py` from real model runs with zero dev/test leakage.

## 1. Rule-Based (L1) vs ML Standalone (L2) vs Hybrid 5-Layer Engine

| Split | Total | Model | Accuracy | Macro-F1 | Human FPR | Agentic AI FNR | ECE | Brier |
| :--- | :---: | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Synthetic Dev (`data/dev`) | 360 | Layer-1 Rules | **60.83%** (219/360) | 0.5695 | 20.83% | 80.00% | — | — |
| Synthetic Dev (`data/dev`) | 360 | Layer-2 ML (Calibrated) | **97.78%** (352/360) | 0.9778 | 6.67% | 0.00% | 0.0170 | 0.0321 |
| Synthetic Dev (`data/dev`) | 360 | Hybrid 5-Layer Engine | **100.00%** (360/360) | 1.0000 | 0.00% | 0.00% | — | — |
| Frozen Synthetic Test (`data/test`) | 300 | Layer-1 Rules | **68.33%** (205/300) | 0.6492 | 15.00% | 75.00% | — | — |
| Frozen Synthetic Test (`data/test`) | 300 | Layer-2 ML (Calibrated) | **100.00%** (300/300) | 1.0000 | 0.00% | 0.00% | 0.0032 | 0.0002 |
| Frozen Synthetic Test (`data/test`) | 300 | Hybrid 5-Layer Engine | **100.00%** (300/300) | 1.0000 | 0.00% | 0.00% | — | — |
| Real Bot Dev (`data/real/dev`) | 46 | Layer-1 Rules | **78.26%** (36/46) | 0.8780 | N/A | N/A | — | — |
| Real Bot Dev (`data/real/dev`) | 46 | Layer-2 ML (Calibrated) | **93.48%** (43/46) | 0.9663 | N/A | N/A | 0.1376 | 0.1486 |
| Real Bot Dev (`data/real/dev`) | 46 | Hybrid 5-Layer Engine | **93.48%** (43/46) | 0.9663 | N/A | N/A | — | — |
| Frozen Real Bot Test (`data/real/test`) | 15 | Layer-1 Rules | **80.00%** (12/15) | 0.8889 | N/A | N/A | — | — |
| Frozen Real Bot Test (`data/real/test`) | 15 | Layer-2 ML (Calibrated) | **93.33%** (14/15) | 0.9655 | N/A | N/A | 0.1277 | 0.0990 |
| Frozen Real Bot Test (`data/real/test`) | 15 | Hybrid 5-Layer Engine | **93.33%** (14/15) | 0.9655 | N/A | N/A | — | — |

## 2. Unseen-Agent / Behavioral Subtype Generalization (LOSO on Dev)

- Subtypes evaluated: **18**
- Mean Layer-2 ML Accuracy: **89.14%**
- Mean Hybrid 5-Layer Accuracy: **94.64%**

| Held-Out Subtype | True Class | N | Layer-2 ML Acc | Hybrid 5-Layer Acc |
| :--- | :---: | :---: | :---: | :---: |
| `browsing_human` | HUMAN | 14 | 71.4% | 64.3% |
| `copy_paste_filler` | HUMAN | 13 | 100.0% | 100.0% |
| `deterministic` | TRADITIONAL_AUTOMATION | 24 | 100.0% | 100.0% |
| `dom_agent` | AGENTIC_AI | 30 | 70.0% | 100.0% |
| `evasive` | TRADITIONAL_AUTOMATION | 24 | 91.7% | 95.8% |
| `fast_agent` | AGENTIC_AI | 30 | 100.0% | 93.3% |
| `fast_power_user` | HUMAN | 13 | 100.0% | 100.0% |
| `headless_dom` | TRADITIONAL_AUTOMATION | 24 | 37.5% | 100.0% |
| `hybrid_agent` | AGENTIC_AI | 30 | 80.0% | 53.3% |
| `keyboard_focused` | HUMAN | 14 | 100.0% | 100.0% |
| `mobile_touch` | HUMAN | 13 | 53.8% | 100.0% |
| `organic_mouse` | HUMAN | 14 | 100.0% | 100.0% |
| `prompt_typing` | HUMAN | 13 | 100.0% | 100.0% |
| `randomized` | TRADITIONAL_AUTOMATION | 24 | 100.0% | 100.0% |
| `slow_network_lag` | HUMAN | 13 | 100.0% | 100.0% |
| `stealth_humanized_bot` | TRADITIONAL_AUTOMATION | 24 | 100.0% | 100.0% |
| `straight_mouse_human` | HUMAN | 13 | 100.0% | 100.0% |
| `trajectory_agent` | AGENTIC_AI | 30 | 100.0% | 96.7% |

## 3. Unseen-Website / Task Generalization (Leave-One-Task-Out)

- Mean Synthetic Held-Out Task Accuracy: L2 ML **98.06%** | Hybrid 5-Layer **100.00%**

| Held-Out Task | Synth L1 Acc | Synth L2 ML Acc | Synth Hybrid Acc | Real Dev Bot L2 Acc | Real Dev Bot Hybrid Acc |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `shopping` | 65.8% | 100.0% | 100.0% | 86.7% (N=15) | 86.7% (N=15) |
| `travel` | 65.0% | 100.0% | 100.0% | 100.0% (N=16) | 100.0% (N=16) |
| `forum` | 51.7% | 94.2% | 100.0% | 93.3% (N=15) | 86.7% (N=15) |

## 4. Semantic Feature-Group Ablation Study (Clean Visitor-Grouped Splits)

| Feature Group | Dim | Synth Dev Acc | Synth Macro-F1 | Human FPR | Agentic FNR | ECE | Real Bot Dev Acc |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `browser_only` | 1 | 51.9% | 0.4070 | 0.0% | 100.0% | 0.1122 | 41.3% |
| `mouse_only` | 19 | 83.9% | 0.8433 | 3.3% | 25.0% | 0.0358 | 78.3% |
| `keyboard_only` | 9 | 84.4% | 0.8447 | 34.2% | 0.0% | 0.0378 | 87.0% |
| `scroll_click_only` | 9 | 97.8% | 0.9776 | 5.8% | 0.0% | 0.0182 | 87.0% |
| `behavioral_all` | 49 | 97.8% | 0.9778 | 6.7% | 0.0% | 0.0181 | 95.7% |
| `combined_full` | 50 | 98.6% | 0.9861 | 4.2% | 0.0% | 0.0070 | 95.7% |

## 5. Honest Real-World Corpus Scope & Boundaries

- `data/real/dev/` (`46` traces) and frozen `data/real/test/` (`15` traces, SHA-256 locked via `FROZEN_MANIFEST.json`) verify real-world detection across `10` browser automation frameworks (`playwright_*`, `selenium_*`, `undetected_chromedriver*`) over `shopping`, `travel`, and `forum`.
- Clean non-webdriver `HUMAN` sessions captured earlier via Chrome Extension and SDK (`14` analyst-reviewed sessions excluding 1 `webdriver=True` record) remain audited in `sentineltrace.db` rather than mixed into `/visitor/study` consented records; IRB/study-consented human volunteers and live LLM agent captures (requiring external provider API keys) remain separate real-world expansion tracks.
