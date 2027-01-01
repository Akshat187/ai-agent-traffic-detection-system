# SentinelTrace — Research-Grade Evaluation Report

> Generated directly by `scripts/run_research_evaluation.py` from real model runs with zero dev/test leakage.

## 1. Rule-Based (L1) vs ML Standalone (L2) vs Hybrid 5-Layer Engine

| Split | Total | Model | Accuracy | Macro-F1 | Human FPR | Agentic AI FNR | ECE | Brier |
| :--- | :---: | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Synthetic Dev (`data/dev`) | 360 | Layer-1 Rules | Not measured yet | Not measured yet | Not measured yet | Not measured yet | — | — |
| Synthetic Dev (`data/dev`) | 360 | Layer-2 ML (Calibrated) | Not measured yet | Not measured yet | Not measured yet | Not measured yet | Not measured yet | Not measured yet |
| Synthetic Dev (`data/dev`) | 360 | Hybrid 5-Layer Engine | Not measured yet | Not measured yet | Not measured yet | Not measured yet | — | — |
| Frozen Synthetic Test (`data/test`) | 300 | Layer-1 Rules | Not measured yet | Not measured yet | Not measured yet | Not measured yet | — | — |
| Frozen Synthetic Test (`data/test`) | 300 | Layer-2 ML (Calibrated) | Not measured yet | Not measured yet | Not measured yet | Not measured yet | Not measured yet | Not measured yet |
| Frozen Synthetic Test (`data/test`) | 300 | Hybrid 5-Layer Engine | Not measured yet | Not measured yet | Not measured yet | Not measured yet | — | — |
| Real Bot Dev (`data/real/dev`) | 46 | Layer-1 Rules | **78.26%** (36/46) | 0.8780 | N/A | N/A | — | — |
| Real Bot Dev (`data/real/dev`) | 46 | Layer-2 ML (Calibrated) | **93.48%** (43/46) | 0.9663 | N/A | N/A | 0.1376 | 0.1486 |
| Real Bot Dev (`data/real/dev`) | 46 | Hybrid 5-Layer Engine | **93.48%** (43/46) | 0.9663 | N/A | N/A | — | — |
| Frozen Real Bot Test (`data/real/test`) | 15 | Layer-1 Rules | **80.00%** (12/15) | 0.8889 | N/A | N/A | — | — |
| Frozen Real Bot Test (`data/real/test`) | 15 | Layer-2 ML (Calibrated) | **93.33%** (14/15) | 0.9655 | N/A | N/A | 0.1277 | 0.0990 |
| Frozen Real Bot Test (`data/real/test`) | 15 | Hybrid 5-Layer Engine | **93.33%** (14/15) | 0.9655 | N/A | N/A | — | — |

## 2. Unseen-Agent / Behavioral Subtype Generalization (LOSO on Dev)

- Subtypes evaluated: **18**
- Mean Layer-2 ML Accuracy: **Not measured yet**
- Mean Hybrid 5-Layer Accuracy: **Not measured yet**

| Held-Out Subtype | True Class | N | Layer-2 ML Acc | Hybrid 5-Layer Acc |
| :--- | :---: | :---: | :---: | :---: |
| `browsing_human` | HUMAN | 14 | Not measured yet | Not measured yet |
| `copy_paste_filler` | HUMAN | 13 | Not measured yet | Not measured yet |
| `deterministic` | TRADITIONAL_AUTOMATION | 24 | Not measured yet | Not measured yet |
| `dom_agent` | AGENTIC_AI | 30 | Not measured yet | Not measured yet |
| `evasive` | TRADITIONAL_AUTOMATION | 24 | Not measured yet | Not measured yet |
| `fast_agent` | AGENTIC_AI | 30 | Not measured yet | Not measured yet |
| `fast_power_user` | HUMAN | 13 | Not measured yet | Not measured yet |
| `headless_dom` | TRADITIONAL_AUTOMATION | 24 | Not measured yet | Not measured yet |
| `hybrid_agent` | AGENTIC_AI | 30 | Not measured yet | Not measured yet |
| `keyboard_focused` | HUMAN | 14 | Not measured yet | Not measured yet |
| `mobile_touch` | HUMAN | 13 | Not measured yet | Not measured yet |
| `organic_mouse` | HUMAN | 14 | Not measured yet | Not measured yet |
| `prompt_typing` | HUMAN | 13 | Not measured yet | Not measured yet |
| `randomized` | TRADITIONAL_AUTOMATION | 24 | Not measured yet | Not measured yet |
| `slow_network_lag` | HUMAN | 13 | Not measured yet | Not measured yet |
| `stealth_humanized_bot` | TRADITIONAL_AUTOMATION | 24 | Not measured yet | Not measured yet |
| `straight_mouse_human` | HUMAN | 13 | Not measured yet | Not measured yet |
| `trajectory_agent` | AGENTIC_AI | 30 | Not measured yet | Not measured yet |

## 3. Unseen-Website / Task Generalization (Leave-One-Task-Out)

- Mean Synthetic Held-Out Task Accuracy: L2 ML **Not measured yet** | Hybrid 5-Layer **Not measured yet**

| Held-Out Task | Synth L1 Acc | Synth L2 ML Acc | Synth Hybrid Acc | Real Dev Bot L2 Acc | Real Dev Bot Hybrid Acc |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `shopping` | Not measured yet | Not measured yet | Not measured yet | 86.7% (N=15) | 86.7% (N=15) |
| `travel` | Not measured yet | Not measured yet | Not measured yet | 100.0% (N=16) | 100.0% (N=16) |
| `forum` | Not measured yet | Not measured yet | Not measured yet | 93.3% (N=15) | 86.7% (N=15) |

## 4. Semantic Feature-Group Ablation Study (Clean Visitor-Grouped Splits)

| Feature Group | Dim | Synth Dev Acc | Synth Macro-F1 | Human FPR | Agentic FNR | ECE | Real Bot Dev Acc |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `browser_only` | 1 | Not measured yet | Not measured yet | Not measured yet | Not measured yet | Not measured yet | 41.3% |
| `mouse_only` | 19 | Not measured yet | Not measured yet | Not measured yet | Not measured yet | Not measured yet | 78.3% |
| `keyboard_only` | 9 | Not measured yet | Not measured yet | Not measured yet | Not measured yet | Not measured yet | 87.0% |
| `scroll_click_only` | 9 | Not measured yet | Not measured yet | Not measured yet | Not measured yet | Not measured yet | 87.0% |
| `behavioral_all` | 49 | Not measured yet | Not measured yet | Not measured yet | Not measured yet | Not measured yet | 95.7% |
| `combined_full` | 50 | Not measured yet | Not measured yet | Not measured yet | Not measured yet | Not measured yet | 95.7% |

## 5. Honest Real-World Corpus Scope & Boundaries

- `data/real/dev/` (`46` traces) and frozen `data/real/test/` (`15` traces, SHA-256 locked via `FROZEN_MANIFEST.json`) verify real-world detection across `10` browser automation frameworks (`playwright_*`, `selenium_*`, `undetected_chromedriver*`) over `shopping`, `travel`, and `forum`.
- Clean non-webdriver `HUMAN` sessions captured earlier via Chrome Extension and SDK (`14` analyst-reviewed sessions excluding 1 `webdriver=True` record) remain audited in `sentineltrace.db` rather than mixed into `/visitor/study` consented records; IRB/study-consented human volunteers and live LLM agent captures (requiring external provider API keys) remain separate real-world expansion tracks.
