"""
NO-GO Training Guard Regression Tests (NO real training, NO model promotion).

Verifies:
  1. ``retrain_with_regression_gate`` blocks training and promotion when
     qualifying ``HUMAN`` or ``AGENTIC_AI`` counts or visitor groups are below
     minimum (default minimums: HUMAN >= 100, AGENTIC_AI >= 60, >= 3 visitor
     groups per required class).
  2. ``REAL_FEEDBACK_WEIGHT == 1`` (8x oversampling removed; 2x calibration
     duplication removed).
  3. Train, calibration (``X_val``), and regression-gate holdout (``X_gate``)
     are strictly visitor-group-disjoint — gate test vectors NEVER appear in
     training or calibration inputs.
  4. When candidate scores worse than baseline, promotion is refused and no
     model artifact is written.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Tuple

from scripts import retrain_model


def _make_fb_samples(
    n_human: int,
    n_agent: int,
    *,
    human_groups: int | None = None,
    agent_groups: int | None = None,
) -> List[Tuple[List[float], str, str]]:
    """TEST ONLY: distinct feature vectors (unique index in slot 0) so overlap is detectable."""
    samples: List[Tuple[List[float], str, str]] = []
    hg = human_groups if human_groups is not None else max(1, n_human)
    ag = agent_groups if agent_groups is not None else max(1, n_agent)
    for i in range(n_human):
        samples.append(([float(1000 + i), 1.0], "HUMAN", f"fb_h_{i % hg}"))
    for i in range(n_agent):
        samples.append(([float(2000 + i), 2.0], "AGENTIC_AI", f"fb_a_{i % ag}"))
    return samples


class _StubClassifier:
    """Stub replacing BehavioralClassifier so ZERO real ML training executes."""

    def __init__(self, record: Dict[str, Any] | None = None):
        self.temperature = 1.0
        self.calibration_metrics: Dict[str, Any] = {}
        self._record = record

    def train(self, X_train, y_train, X_val=None, y_val=None):
        if self._record is not None:
            self._record["X_train"] = list(X_train)
            self._record["y_train"] = list(y_train)
            self._record["X_cal"] = list(X_val or [])
            self._record["y_cal"] = list(y_val or [])
            self._record["train_calls"] = self._record.get("train_calls", 0) + 1
        return {"stub": True}


def test_default_minimums_block_nogo_and_never_train_or_promote(tmp_path: Path, monkeypatch):
    model_path = tmp_path / "never_written.joblib"
    train_called = {"count": 0}
    save_called = {"count": 0}

    monkeypatch.setattr(retrain_model, "_load_feedback_samples", lambda _clf: [])
    monkeypatch.setattr(
        retrain_model,
        "load_labeled_dataset",
        lambda: (_ for _ in ()).throw(AssertionError("must not load dataset on NO-GO")),
    )
    monkeypatch.setattr(
        retrain_model,
        "_save_artifact",
        lambda *_a, **_kw: save_called.__setitem__("count", save_called["count"] + 1),
    )

    class _FailIfTrained(_StubClassifier):
        def train(self, *_a, **_kw):
            train_called["count"] += 1
            raise AssertionError("must not train on NO-GO")

    monkeypatch.setattr(retrain_model, "BehavioralClassifier", _FailIfTrained)

    # Current repo real feedback state: 0 HUMAN, 0 AGENTIC_AI -> NO-GO
    res_empty = retrain_model.retrain_with_regression_gate(model_path, return_details=True)
    assert res_empty["promoted"] is False
    assert res_empty["blocked"] is True
    assert res_empty["gate_mode"] == "blocked_insufficient_qualifying_real_data"
    assert "qualifying_human_below_minimum:0<100" in res_empty["reasons"]
    assert "qualifying_agent_below_minimum:0<60" in res_empty["reasons"]
    assert train_called["count"] == 0
    assert save_called["count"] == 0
    assert not model_path.exists()

    # 99 HUMAN + 60 AGENTIC_AI -> still NO-GO
    monkeypatch.setattr(retrain_model, "_load_feedback_samples", lambda _clf: _make_fb_samples(99, 60))
    res_h = retrain_model.retrain_with_regression_gate(model_path, return_details=True)
    assert res_h["promoted"] is False and res_h["blocked"] is True
    assert any("qualifying_human_below_minimum:99<100" == r for r in res_h["reasons"])

    # 100 HUMAN + 59 AGENTIC_AI -> still NO-GO
    monkeypatch.setattr(retrain_model, "_load_feedback_samples", lambda _clf: _make_fb_samples(100, 59))
    res_a = retrain_model.retrain_with_regression_gate(model_path, return_details=True)
    assert res_a["promoted"] is False and res_a["blocked"] is True
    assert any("qualifying_agent_below_minimum:59<60" == r for r in res_a["reasons"])

    # 100 HUMAN + 60 AGENTIC_AI from only 2 visitor groups per class -> still NO-GO
    monkeypatch.setattr(
        retrain_model,
        "_load_feedback_samples",
        lambda _clf: _make_fb_samples(100, 60, human_groups=2, agent_groups=2),
    )
    res_g = retrain_model.retrain_with_regression_gate(model_path, return_details=True)
    assert res_g["promoted"] is False and res_g["blocked"] is True
    assert "qualifying_human_groups_below_minimum:2<3" in res_g["reasons"]
    assert "qualifying_agentic_ai_groups_below_minimum:2<3" in res_g["reasons"]

    # Boolean return mode also returns False (never promotes)
    assert retrain_model.retrain_with_regression_gate(model_path, return_details=False) is False
    assert train_called["count"] == 0
    assert save_called["count"] == 0
    assert not model_path.exists()


def test_no_8x_oversample_and_strict_disjoint_calibration_vs_gate(tmp_path: Path, monkeypatch):
    assert retrain_model.REAL_FEEDBACK_WEIGHT == 1

    fb_samples = _make_fb_samples(10, 10)
    base_samples = [([float(i), 0.0], "HUMAN" if i % 2 == 0 else "AGENTIC_AI", f"base_{i}") for i in range(12)]
    captured: Dict[str, Any] = {}
    saved: List[Path] = []
    gate_eval_vectors: List[List[float]] = []

    monkeypatch.setattr(retrain_model, "_load_feedback_samples", lambda _clf: fb_samples)
    monkeypatch.setattr(retrain_model, "load_labeled_dataset", lambda: base_samples)
    monkeypatch.setattr(retrain_model, "load_external_empirical_dataset", lambda _clf: [])
    monkeypatch.setattr(retrain_model, "BehavioralClassifier", lambda: _StubClassifier(captured))
    monkeypatch.setattr(retrain_model, "_save_artifact", lambda _art, path: saved.append(path))

    def _fake_eval_vectors(_clf, X, _y):
        gate_eval_vectors.extend(X)
        # Force baseline/candidate regression failure -> no promotion
        return 0.40, 0.30

    monkeypatch.setattr(retrain_model, "_evaluate_classifier_on_vectors", _fake_eval_vectors)
    monkeypatch.setattr(retrain_model, "_evaluate_classifier_on_dev", lambda _clf: (0.40, 0.30))

    # Even with fake baseline file, stub returns worse F1 than current so nothing promotes
    fake_existing = tmp_path / "existing.joblib"
    fake_existing.write_bytes(b"stub")
    monkeypatch.setattr(retrain_model, "_load_artifact", lambda _p: {"classifier": _StubClassifier()})
    call_idx = {"n": 0}

    def _cand_worse_than_base(_clf, X, _y):
        call_idx["n"] += 1
        if call_idx["n"] == 1:
            gate_eval_vectors.extend(X)
            return 0.30, 0.40  # candidate
        return 0.90, 0.05  # baseline

    monkeypatch.setattr(retrain_model, "_evaluate_classifier_on_vectors", _cand_worse_than_base)

    res = retrain_model.retrain_with_regression_gate(
        fake_existing,
        return_details=True,
        min_qualifying_human=10,
        min_qualifying_agent=10,
        min_qualifying_groups_per_class=3,
    )
    assert res["blocked"] is False
    assert res["promoted"] is False
    assert res["gate_mode"] == "real_disjoint_gate_plus_dev_holdout"
    assert saved == []
    assert captured["train_calls"] == 1

    # Check ZERO oversampling / duplication (every feedback vector appears at most once across train + cal)
    fb_keys = {v[0] for v, _, _ in fb_samples}
    train_fb = [v[0] for v in captured["X_train"] if v[0] in fb_keys]
    cal_fb = [v[0] for v in captured["X_cal"] if v[0] in fb_keys]
    gate_fb = [v[0] for v in gate_eval_vectors if v[0] in fb_keys]

    assert len(train_fb) == len(set(train_fb)) > 0
    assert len(cal_fb) == len(set(cal_fb)) > 0
    assert len(gate_fb) == len(set(gate_fb)) > 0

    # Strict 3-way disjointness: gate test vectors NEVER enter train or calibration
    assert not (set(train_fb) & set(cal_fb))
    assert not (set(train_fb) & set(gate_fb))
    assert not (set(cal_fb) & set(gate_fb))
    assert set(train_fb) | set(cal_fb) | set(gate_fb) == fb_keys


def test_default_guard_still_blocks_small_cohort(tmp_path: Path, monkeypatch):
    """Confirms small cohort (10 HUMAN + 10 AGENTIC_AI) is blocked under default thresholds."""
    monkeypatch.setattr(retrain_model, "_load_feedback_samples", lambda _clf: _make_fb_samples(10, 10))
    res = retrain_model.retrain_with_regression_gate(tmp_path / "m.joblib", return_details=True)
    assert res["blocked"] is True
    assert res["promoted"] is False
    assert not (tmp_path / "m.joblib").exists()
