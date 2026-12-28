"""Consensus fixes: provenance spoofing, model readyz, alert retry/data-loss,
landing copy honesty, backup retention with a corrupt newest backup."""
import time
import uuid
from pathlib import Path

from packages.core.ground_truth import resolve_ingest_ground_truth_metadata
from packages.database.models import SessionRecord


def test_public_ingest_cannot_set_synthetic_source_or_label(client, db_session):
    sid = f"spoof_{uuid.uuid4().hex[:10]}"
    now = time.time() * 1000
    res = client.post("/api/v1/sessions", json={
        "session_id": sid, "task": "general", "start_time": now,
        "end_time": now + 1000, "duration_ms": 1000,
        "is_synthetic": True, "data_source": "synthetic_demo",
        "ground_truth_label": "HUMAN",
    })
    assert res.status_code == 200
    rec = db_session.query(SessionRecord).filter_by(session_id=sid).one()
    assert rec.is_synthetic is False
    assert rec.data_source == "realtime_sdk"
    assert rec.ground_truth_label is None
    assert rec.label_trust == "UNVERIFIED"


def test_trusted_seeding_still_asserts_synthetic():
    meta = resolve_ingest_ground_truth_metadata(
        ground_truth_label="HUMAN", is_synthetic=True,
        data_source="synthetic_demo", trusted_source=True)
    assert meta["is_synthetic"] is True
    assert meta["label_trust"] == "SYNTHETIC"
    assert meta["ground_truth_label"] == "HUMAN"


def test_readyz_model_degraded_degrades_overall_and_alerts(client, monkeypatch):
    from apps.api.dependencies import detection_engine
    from apps.api.observability import alert_manager
    from tests.conftest import TEST_ADMIN_HEADERS
    alert_manager.reset(clear_db=True)
    monkeypatch.setattr(detection_engine, "ml_integrity_failure", True)
    monkeypatch.setattr(detection_engine, "ml_init_status",
                        "degraded_procedural_fallback")
    monkeypatch.setattr(detection_engine, "ml_init_error", "integrity failed")
    pub = client.get("/readyz")
    assert pub.json()["checks"]["model"] == "degraded"
    assert pub.json()["status"] == "degraded"
    assert pub.json()["condition"] == "degraded"
    keys = {a["alert_key"] for a in alert_manager.list_alerts(limit=20)
            if a["status"] == "active"}
    assert "model:health_degraded" in keys
    summary = client.get("/api/v1/observability/summary",
                         headers=TEST_ADMIN_HEADERS)
    assert summary.json()["condition"] == "degraded"


def test_failed_alert_delivery_retries_not_dedup_suppressed(monkeypatch):
    from apps.api.observability import OperationalAlertManager
    monkeypatch.setenv("OPERATIONAL_ALERT_WEBHOOK_URL", "https://example.invalid/hook")
    monkeypatch.setenv("OPERATIONAL_ALERT_WEBHOOK_SECRET", "test-secret")
    mgr = OperationalAlertManager()
    calls = {"n": 0}

    def flaky(record):
        calls["n"] += 1
        return ("failed", "boom") if calls["n"] == 1 else ("sent", None)

    monkeypatch.setattr(mgr, "_deliver_webhook_safe", flaky)
    kw = dict(alert_key=f"test:retry:{uuid.uuid4().hex[:8]}", severity="warning",
              component="model", event_type="model_health_degraded",
              message="degraded", dedup_window_seconds=3600)
    first = mgr.emit_alert(**kw)
    assert first["notification_status"] == "failed"
    assert first["last_notified_at"] is None
    second = mgr.emit_alert(**kw)
    assert calls["n"] == 2  # retried despite dedup window
    assert second["notification_status"] == "sent"
    assert second["last_notified_at"] is not None
    third = mgr.emit_alert(**kw)
    assert calls["n"] == 2  # sent -> dedup applies again
    assert third["deduplicated"] is True


def test_data_loss_alerts_do_not_self_resolve():
    from apps.api.observability import alert_manager, metrics_registry
    from tests.test_expo_alerts_readyz import snap
    alert_manager.reset(clear_db=True)
    metrics_registry._cumulative_alert_seen.clear()
    metrics_registry.evaluate_operational_conditions(snap(1, 1))
    metrics_registry.evaluate_operational_conditions(snap(2, 2))
    metrics_registry.evaluate_operational_conditions(snap(2, 2))
    active = {a["alert_key"] for a in alert_manager.list_alerts(limit=20)
              if a["status"] == "active"}
    assert {"worker:processing_failure", "spool:overflow"} <= active


def test_landing_copy_honest():
    html = Path("apps/web/templates/landing.html").read_text()
    assert "No typed characters" in html
    assert "No keystrokes" not in html
    assert ">blocked<" not in html
    assert "flagged for review" in html
    assert "confidence ≠ accuracy" in html
    assert "confidence 61%" not in html
    assert "Invite-only access" in html
    assert 'href="/signup">Create account' not in html
    assert "your own integration enforces it" in html


def test_prune_retention_not_blocked_by_corrupt_newest(tmp_path):
    import sqlite3
    from scripts.db_ops import backup_database, prune_backups
    src = tmp_path / "src.db"
    conn = sqlite3.connect(src)
    conn.execute("CREATE TABLE t (id INTEGER)")
    conn.execute("INSERT INTO t VALUES (1)")
    conn.commit(); conn.close()
    url = f"sqlite:///{src}"
    bdir = tmp_path / "backups"
    paths = []
    for i in range(4):
        p = bdir / f"b{i}.db"
        backup_database(url, p)
        paths.append(p)
    # Corrupt the newest backup's bytes (manifest sha now mismatches).
    paths[-1].write_bytes(b"corrupt")
    removed = prune_backups(bdir, keep=2)
    remaining = sorted(p.name for p in bdir.glob("*.db"))
    # 2 verified survivors + corrupt newest untouched; oldest verified pruned.
    assert "b3.db" in remaining
    assert len(remaining) == 3
    assert len(removed) == 1
