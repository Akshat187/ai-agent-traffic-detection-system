"""Regression tests for Gemini/Kimi/Z.ai consensus-review fixes."""

from __future__ import annotations

import secrets
from pathlib import Path

from packages.database.models import SessionRecord

ROOT = Path(__file__).resolve().parents[1]
HTML = (ROOT / "apps/web/templates/dashboard.html").read_text()
JS = (ROOT / "apps/web/public/dashboard.js").read_text()
BOOT = (ROOT / "apps/web/public/dashboard-boot.js").read_text()
CSS = (ROOT / "apps/web/public/dashboard.css").read_text()


def test_dashboard_has_no_fabricated_benchmark_or_simulator_defaults():
    for stale in (
        "90 sessions (30/class)",
        "5-Fold Stratified CV",
        "Exp B: Behavioral Only",
        "Exp D: Full 5-Layer",
        "Cross-Context",
        "MITIGATED: BOT",
        "No operational alerts recorded. System healthy.",
        "Waiting for real telemetry",
        "No incidents in current real telemetry",
    ):
        assert stale not in HTML
        assert stale not in JS
    assert "Best ML Ablation" in HTML
    assert "not the full 5-layer engine" in HTML
    assert "Visitor-grouped 75/25 outer split" in HTML
    assert 'id="adv-l1" class="font-bold text-slate-400 mt-1">—<' in HTML
    assert "No Run All results yet" in HTML


def test_synthetic_labelling_and_ws_provenance_are_wired():
    assert "renderSyntheticBadge" in JS
    assert JS.count("renderSyntheticBadge(") >= 5
    assert "explorer-synthetic-badge" in HTML
    assert "is_synthetic: msg.is_synthetic" in JS
    assert "label_trust: msg.label_trust" in JS
    sessions_py = (ROOT / "apps/api/routes/sessions.py").read_text()
    assert '"is_synthetic": bool(event_session.is_synthetic)' in sessions_py
    assert '"label_trust":' in sessions_py


def test_explorer_verify_health_topbar_and_settings_guards():
    assert 'id="trajectory-play-btn" disabled' in HTML
    assert 'id="trajectory-reset-btn" disabled' in HTML
    assert "showExplorerLoadError" in JS
    assert "Confirming UNCERTAIN does not count" in JS
    assert "Synthetic generator label fixed" in JS
    assert "cancelCorrectionPicker" in JS
    assert "body:not(.rbac-ready) [data-perm]" in CSS
    assert "group-focus-within:block" in HTML
    assert "All my sites" in JS
    assert "health-scope-notice" in HTML
    assert "Unavailable (scoped view)" in JS
    assert 'hasPerm("system.health.write")' in JS
    assert "Save Thresholds" in HTML
    assert "Retrain Classifiers" in HTML
    assert "Save &amp; Retrain Classifiers" not in HTML
    assert "saveDetectionThresholds" in JS
    assert "Unsaved threshold edits will NOT be saved" in BOOT


def test_simulator_and_benchmark_export_outcome_logic():
    assert "UNCERTAIN — not caught as expected class" in JS
    assert "adversarialLayers" in JS
    assert 'includes("TRIGGER") ? "L4"' in JS
    assert "d.final_verdict !== 'HUMAN'" not in BOOT
    assert "cross_context" not in BOOT
    assert "dataset_provenance" in BOOT
    assert "confusion_matrix_experiment" in BOOT
    assert "not validated real-human" in BOOT


def test_feedback_recomputes_correctness_and_preserves_synthetic_truth(
    client, admin_headers, db_session
):
    suffix = secrets.token_hex(4)
    synthetic_id = f"consensus_synth_{suffix}"
    live_id = f"consensus_live_{suffix}"
    db_session.add_all(
        [
            SessionRecord(
                session_id=synthetic_id,
                site_id=None,
                visitor_id=f"visitor_{suffix}",
                task="general",
                data_source="synthetic_demo",
                ground_truth_label="HUMAN",
                label_trust="SYNTHETIC",
                label_provenance="synthetic_generator",
                is_synthetic=True,
                predicted_label="HUMAN",
                confidence=90.0,
                risk_score=10.0,
            ),
            SessionRecord(
                session_id=live_id,
                site_id=None,
                visitor_id=f"visitor_live_{suffix}",
                task="general",
                data_source="realtime_sdk",
                ground_truth_label=None,
                label_trust="UNVERIFIED",
                label_provenance="unlabeled",
                is_synthetic=False,
                predicted_label="HUMAN",
                confidence=90.0,
                risk_score=10.0,
            ),
        ]
    )
    db_session.commit()

    synthetic = client.post(
        f"/api/v1/sessions/{synthetic_id}/feedback",
        json={"analyst_label": "AGENTIC_AI", "is_correct": True},
        headers=admin_headers,
    )
    assert synthetic.status_code == 201, synthetic.text
    assert synthetic.json()["is_correct"] is False
    db_session.expire_all()
    row = db_session.query(SessionRecord).filter_by(session_id=synthetic_id).one()
    assert row.ground_truth_label == "HUMAN"
    assert row.label_trust == "SYNTHETIC"

    live = client.post(
        f"/api/v1/sessions/{live_id}/feedback",
        json={"analyst_label": "AGENTIC_AI", "is_correct": True},
        headers=admin_headers,
    )
    assert live.status_code == 201, live.text
    assert live.json()["is_correct"] is False


def test_experiments_latest_empty_has_provenance_fields(client, admin_headers):
    response = client.get("/api/v1/experiments/latest", headers=admin_headers)
    assert response.status_code == 200, response.text
    data = response.json()
    assert "dataset_provenance" in data
    assert "confusion_matrix_experiment" in data
    assert "feature_importance_experiment" in data
    if not data["experiments"]:
        assert data["dataset_provenance"]["synthetic_sessions"] == 0
        assert data["confusion_matrix"] == []


def test_observability_summary_declares_scope(client, admin_headers):
    response = client.get("/api/v1/observability/summary", headers=admin_headers)
    assert response.status_code == 200, response.text
    data = response.json()
    assert data["scope"] in {"all_sites", "site_scoped"}
    assert isinstance(data["global_metrics_available"], bool)
    assert "scope_notice" in data
