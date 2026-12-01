"""
Unit & Integrity Tests for scripts/run_research_evaluation.py (Phase 4 Suite).
"""

import pytest

from packages.core.features import extract_all_features
from packages.detection.dataset_splits import CLASSES, TEST_DIR, verify_frozen_manifest
from packages.detection.rules import RuleEngine
from packages.generators.seed_data import generate_synthetic_session
from scripts.run_research_evaluation import (
    ABLATION_FEATURE_SETS,
    classify_layer1_baseline,
    compute_research_metrics,
    evaluate_models_on_traces,
)


def test_compute_research_metrics_fpr_fnr_and_confusion():
    y_true = [
        "HUMAN", "HUMAN", "HUMAN", "HUMAN",
        "TRADITIONAL_AUTOMATION", "TRADITIONAL_AUTOMATION",
        "AGENTIC_AI", "AGENTIC_AI", "AGENTIC_AI", "AGENTIC_AI",
    ]
    y_pred = [
        "HUMAN", "HUMAN", "TRADITIONAL_AUTOMATION", "UNCERTAIN",
        "TRADITIONAL_AUTOMATION", "HUMAN",
        "AGENTIC_AI", "AGENTIC_AI", "HUMAN", "UNCERTAIN",
    ]
    probs = []
    for yp in y_pred:
        if yp == "HUMAN":
            probs.append({"HUMAN": 0.85, "TRADITIONAL_AUTOMATION": 0.10, "AGENTIC_AI": 0.05})
        elif yp == "TRADITIONAL_AUTOMATION":
            probs.append({"HUMAN": 0.10, "TRADITIONAL_AUTOMATION": 0.85, "AGENTIC_AI": 0.05})
        elif yp == "AGENTIC_AI":
            probs.append({"HUMAN": 0.05, "TRADITIONAL_AUTOMATION": 0.10, "AGENTIC_AI": 0.85})
        else:
            probs.append({"HUMAN": 0.34, "TRADITIONAL_AUTOMATION": 0.33, "AGENTIC_AI": 0.33})

    m = compute_research_metrics(y_true, y_pred, probs_list=probs)
    assert m["total"] == 10
    assert m["correct"] == 5
    assert m["uncertain_count"] == 2
    assert m["human_flagged_nonhuman_fpr"] == pytest.approx(0.25)
    assert m["human_not_human_rate"] == pytest.approx(0.50)
    assert m["agentic_missed_as_human_fnr"] == pytest.approx(0.25)
    assert m["agentic_overall_fnr"] == pytest.approx(0.50)
    assert 0.0 <= m["ece"] <= 1.0
    assert 0.0 <= m["brier"] <= 2.0
    assert m["confusion_labels_rows"] == list(CLASSES)
    assert m["confusion_labels_cols"] == list(CLASSES) + ["UNCERTAIN"]
    assert m["confusion_matrix"][0] == [2, 1, 0, 1]


def test_evaluate_models_on_traces_and_l1_baseline_zero_leakage():
    traces = [
        generate_synthetic_session("HUMAN", "shopping", index=1, subtype="organic_mouse", seed=9101),
        generate_synthetic_session("TRADITIONAL_AUTOMATION", "travel", index=2, subtype="deterministic", seed=9102),
        generate_synthetic_session("AGENTIC_AI", "forum", index=3, subtype="dom_agent", seed=9103),
    ]
    rule_engine = RuleEngine()
    for tr in traces:
        feats = extract_all_features(tr)
        l1_cls, _, _ = classify_layer1_baseline(feats, rule_engine)
        assert l1_cls in ("HUMAN", "TRADITIONAL_AUTOMATION", "AGENTIC_AI", "UNCERTAIN")

    summary = evaluate_models_on_traces(traces, register_replay=False)
    assert summary["total"] == 3
    for section in ("layer1_rules", "layer2_ml", "hybrid_5layer"):
        assert section in summary
        assert "macro_f1" in summary[section]
        assert "per_class" in summary[section]
    assert set(ABLATION_FEATURE_SETS.keys()) == {
        "browser_only",
        "mouse_only",
        "keyboard_only",
        "scroll_click_only",
        "behavioral_all",
        "combined_full",
    }
    assert "webdriver_flag" not in ABLATION_FEATURE_SETS["behavioral_all"]
    assert "webdriver_flag" in ABLATION_FEATURE_SETS["combined_full"]
    assert verify_frozen_manifest(TEST_DIR)["verified"] is True


def test_loto_training_generator_excludes_heldout_task():
    from scripts.run_research_evaluation import _generate_loto_train_samples

    samples = _generate_loto_train_samples(excluded_task="shopping")
    assert len(samples) > 0
    groups = [grp for _, _, grp in samples]
    labels = {lbl for _, lbl, _ in samples}
    assert labels == set(CLASSES)
    assert all("_shopping_" not in g for g in groups)
    assert any("_travel_" in g for g in groups)
    assert any("_forum_" in g for g in groups)
