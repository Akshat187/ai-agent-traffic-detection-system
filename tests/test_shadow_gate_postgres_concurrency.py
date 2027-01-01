"""Live PostgreSQL concurrency proof for the shadow-gate token redeem.

The SQLite suite (``tests/test_shadow_gate.py``) proves exactly-one redeem
under threads, but SQLite locking is not PostgreSQL row locking. This test
runs only when ``TEST_POSTGRES_URL`` is configured (the CI
``postgres-redis-integration`` job, which sets ``REQUIRE_LIVE_INTEGRATION=1``
so a missing URL fails instead of silently skipping). It:

  1. Runs Alembic ``upgrade head`` on PostgreSQL and asserts migration
     ``0009_shadow_gate_decisions`` created ``shadow_gate_decisions``.
  2. Seeds one site/session/verdict, evaluates the shadow gate to issue a
     signed single-use token.
  3. Redeems the same token from 8 barrier-synchronized threads, each on
     its own PostgreSQL connection/session: exactly one succeeds, the rest
     get ``replayed_token``, and every outcome stays
     ``enforced=False, outcome_unchanged=True`` (shadow only).
"""

from __future__ import annotations

import os
import secrets
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
import sqlalchemy as sa
from alembic import command
from alembic.config import Config
from sqlalchemy.orm import sessionmaker

from packages.database.models import (
    DetectionVerdict,
    SessionRecord,
    ShadowGateDecision,
    SiteRecord,
)
from packages.gate.shadow import evaluate_and_record_shadow_gate, redeem_shadow_token

ROOT = Path(__file__).resolve().parent.parent
_THREADS = 8


@pytest.mark.integration
def test_live_postgres_concurrent_redeem_exactly_one(monkeypatch):
    pg_url = os.getenv("TEST_POSTGRES_URL", "").strip()
    if not pg_url:
        if os.getenv("REQUIRE_LIVE_INTEGRATION", "").strip() == "1":
            pytest.fail(
                "REQUIRE_LIVE_INTEGRATION=1 but TEST_POSTGRES_URL is not "
                "configured; refusing to silently skip the PostgreSQL "
                "shadow-gate concurrency proof."
            )
        pytest.skip("TEST_POSTGRES_URL not configured in this environment.")

    monkeypatch.setenv("SHADOW_GATE_ENABLED", "true")
    monkeypatch.setenv(
        "SHADOW_GATE_TOKEN_SECRET",
        "ci-only-shadow-gate-postgres-secret-0123456789abcdef",
    )

    # 1. Migration 0009 on real PostgreSQL (idempotent if CI already ran it).
    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "alembic"))
    cfg.set_main_option("sqlalchemy.url", pg_url.replace("%", "%%"))
    command.upgrade(cfg, "head")

    engine = sa.create_engine(
        pg_url, pool_size=_THREADS + 2, max_overflow=2, pool_pre_ping=True
    )
    factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    uniq = secrets.token_hex(6)
    site_id = f"site_pgconc_{uniq}"
    session_id = f"sess_pgconc_{uniq}"
    decision_id = None
    try:
        insp = sa.inspect(engine)
        assert "shadow_gate_decisions" in insp.get_table_names()
        with engine.connect() as conn:
            rev = conn.exec_driver_sql(
                "SELECT version_num FROM alembic_version"
            ).scalar_one()
        assert rev == "0009_shadow_gate_decisions"

        # 2. Seed tenant-scoped server verdict and issue a token.
        db = factory()
        try:
            site = SiteRecord(
                site_id=site_id,
                name=f"pgconc-{uniq}",
                allowed_origins="https://pgconc.example.com",
                risk_threshold=80,
                enforcement_mode="block",  # shadow must still never enforce
                is_active=True,
            )
            db.add(site)
            db.add(
                SessionRecord(
                    session_id=session_id,
                    site_id=site_id,
                    visitor_id=f"vis_{uniq}",
                    task="travel",
                    start_time=1700000000000.0,
                    end_time=1700000010000.0,
                    duration_ms=10000.0,
                    data_source="realtime_sdk",
                    ground_truth_label=None,
                    label_trust="UNVERIFIED",
                    predicted_label="HUMAN",
                    confidence=88.0,
                    risk_score=10.0,
                    model_version="test_model_v1",
                    is_synthetic=False,
                )
            )
            db.add(
                DetectionVerdict(
                    session_id=session_id,
                    final_verdict="HUMAN",
                    confidence=88.0,
                    risk_score=10.0,
                    l2_ml_pred="HUMAN",
                    l2_ml_confidence=88.0,
                    l2_ml_probabilities={
                        "HUMAN": 0.90,
                        "TRADITIONAL_AUTOMATION": 0.05,
                        "AGENTIC_AI": 0.05,
                    },
                    model_version="test_model_v1",
                )
            )
            db.commit()
            body = evaluate_and_record_shadow_gate(
                db,
                site=site,
                session_id=session_id,
                endpoint="/api/v1/checkout",
                protected_action="seat_hold",
            )
        finally:
            db.close()
        assert body["enforced"] is False
        assert body["outcome_unchanged"] is True
        assert body["decision_token"], body
        decision_id = body["decision_id"]
        token = body["decision_token"]

        # 3. Barrier-synchronized concurrent redeem, one connection each.
        barrier = threading.Barrier(_THREADS)

        def _redeem(_idx: int):
            session = factory()
            try:
                barrier.wait(timeout=10)
                return redeem_shadow_token(
                    session,
                    site_id=site_id,
                    token=token,
                    session_id=session_id,
                    endpoint="/api/v1/checkout",
                    protected_action="seat_hold",
                )
            finally:
                session.close()

        with ThreadPoolExecutor(max_workers=_THREADS) as ex:
            results = list(ex.map(_redeem, range(_THREADS)))

        assert sum(1 for r in results if r["valid"] is True and r["error"] is None) == 1
        assert (
            sum(
                1
                for r in results
                if r["valid"] is False and r["error"] == "replayed_token"
            )
            == _THREADS - 1
        )
        assert all(
            r["enforced"] is False and r["outcome_unchanged"] is True
            for r in results
        )

        # Persisted row shows exactly one redemption; a later replay fails.
        db = factory()
        try:
            row = (
                db.query(ShadowGateDecision)
                .filter_by(decision_id=decision_id)
                .one()
            )
            assert row.token_status == "redeemed"
            assert row.redeemed_at is not None
            replay = redeem_shadow_token(
                db,
                site_id=site_id,
                token=token,
                session_id=session_id,
                endpoint="/api/v1/checkout",
                protected_action="seat_hold",
            )
            assert replay["valid"] is False
            assert replay["error"] == "replayed_token"
            assert replay["enforced"] is False
            assert replay["outcome_unchanged"] is True
        finally:
            db.close()
    finally:
        # Clean up only this test's rows; never touch other CI data.
        db = factory()
        try:
            db.query(ShadowGateDecision).filter_by(site_id=site_id).delete()
            db.query(DetectionVerdict).filter_by(session_id=session_id).delete()
            db.query(SessionRecord).filter_by(session_id=session_id).delete()
            db.query(SiteRecord).filter_by(site_id=site_id).delete()
            db.commit()
        finally:
            db.close()
            engine.dispose()
