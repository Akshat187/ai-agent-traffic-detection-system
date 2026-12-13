"""PR #5 blockers 1-2 regressions.

1. Global (site_id IS NULL) operational alerts and platform-global summary
   aggregates must not leak to site-scoped ``system.health.read`` principals;
   own-site alerts stay visible and all-sites principals still see global.
2. Alert acknowledgement is a mutation gated by ``system.health.write``;
   a read-only monitoring role cannot ack (403), a write holder can.
"""

from __future__ import annotations

import uuid

from fastapi.testclient import TestClient

import packages.database.db as db_module
from apps.api.main import app
from apps.api.observability import alert_manager, metrics_registry
from packages.database.models import (
    PermissionRecord,
    RolePermissionRecord,
    RoleRecord,
    SiteRecord,
)
from packages.database.rbac_seed import (
    ALL_PERMISSION_IDS,
    DEFAULT_ROLE_GRANTS,
    ROLE_ADMIN,
    ROLE_ANALYST,
    ROLE_IDS,
    ROLE_SUPER_ADMIN,
    ROLE_VIEWER,
    ensure_default_rbac_seeded,
)
from tests.conftest import TEST_ADMIN_HEADERS
from tests.test_pr6_observability_security import (
    _cleanup_user,
    _create_site_in_db,
    _create_user_and_cookie,
)

client = TestClient(app)


def _make_role(db, label: str, permission_ids: tuple[str, ...]) -> tuple[str, str]:
    role_id = f"role_pr5_{label}_{uuid.uuid4().hex[:8]}"
    role_name = f"pr5_{label}_{uuid.uuid4().hex[:8]}"
    db.add(
        RoleRecord(
            id=role_id,
            name=role_name,
            display_name=f"PR5 {label}",
            description=f"PR5 regression role {label}",
            hierarchy_rank=60,
            is_system=False,
        )
    )
    db.flush()
    for perm_id in permission_ids:
        db.add(
            RolePermissionRecord(
                role_id=role_id, permission_id=perm_id, granted=True
            )
        )
    db.commit()
    return role_id, role_name


def _drop_role(db, role_id: str) -> None:
    db.query(RolePermissionRecord).filter(
        RolePermissionRecord.role_id == role_id
    ).delete(synchronize_session=False)
    db.query(RoleRecord).filter(RoleRecord.id == role_id).delete(
        synchronize_session=False
    )
    db.commit()


def _emit(db, key: str, site_id, severity: str = "warning"):
    return alert_manager.emit_alert(
        alert_key=key,
        severity=severity,
        component="webhooks",
        event_type="pr5_isolation_probe",
        message=f"probe {key}",
        site_id=site_id,
        notify=False,
        db=db,
    )


def test_global_alerts_and_aggregates_hidden_from_site_scoped_principal():
    metrics_registry.reset_shared()
    db = db_module.SessionLocal()
    suffix = uuid.uuid4().hex[:8]
    site_a, site_b = f"site_pr5_a_{suffix}", f"site_pr5_b_{suffix}"
    created_users: list[str] = []
    role_ids: list[str] = []
    try:
        _create_site_in_db(db, site_a, "PR5 Tenant A")
        _create_site_in_db(db, site_b, "PR5 Tenant B")
        ensure_default_rbac_seeded(db)
        role_id, role_name = _make_role(db, "reader", ("system.health.read",))
        role_ids.append(role_id)

        own = _emit(db, f"pr5:own:{suffix}", site_a)
        foreign = _emit(db, f"pr5:foreign:{suffix}", site_b)
        glob = _emit(db, f"pr5:global:{suffix}", None, severity="critical")

        # Manager-level: list + summary counts exclude global and foreign.
        scoped = alert_manager.list_alerts(
            allowed_site_ids={site_a}, all_sites=False, db=db
        )
        scoped_ids = {a["id"] for a in scoped}
        assert own["id"] in scoped_ids
        assert glob["id"] not in scoped_ids
        assert foreign["id"] not in scoped_ids
        scoped_summary = alert_manager.get_summary(
            allowed_site_ids={site_a}, all_sites=False
        )
        assert scoped_summary["active_total"] == 1
        assert scoped_summary["active_by_severity"]["critical"] == 0

        scoped_user, scoped_cookies = _create_user_and_cookie(
            db, role_name=role_name, site_ids=[site_a], all_sites_access=False
        )
        created_users.append(scoped_user.id)
        c_scoped = TestClient(app, cookies=scoped_cookies)

        r_list = c_scoped.get("/api/v1/observability/alerts")
        assert r_list.status_code == 200
        list_ids = {a["id"] for a in r_list.json()["alerts"]}
        assert own["id"] in list_ids
        assert glob["id"] not in list_ids
        assert foreign["id"] not in list_ids
        assert r_list.json()["summary"]["active_total"] == 1

        # Generate platform-global traffic so unscoped aggregates are nonzero
        # for an all-sites caller, then verify the scoped view zeroes them.
        metrics_registry.record_http("GET", 500, duration_ms=12.0)
        metrics_registry.record_auth_failure("pr5_probe")

        r_sum = c_scoped.get("/api/v1/observability/summary")
        assert r_sum.status_code == 200
        body = r_sum.json()
        recent_ids = {a["id"] for a in body["recent_alerts"]}
        assert own["id"] in recent_ids
        assert glob["id"] not in recent_ids
        assert foreign["id"] not in recent_ids
        assert body["alerts_summary"]["active_total"] == 1
        assert body["alerts_summary"]["active_by_severity"]["critical"] == 0
        # Platform-global aggregates are zeroed/nulled, shape preserved.
        assert body["workers"] == []
        assert body["workers_active"] == 0
        assert body["workers_stale"] == 0
        assert body["worker_restarts_total"] == 0
        assert body["worker_processing_failures_total"] == 0
        assert body["http"]["requests_total"] == 0
        assert body["http"]["errors_total"] == 0
        assert body["auth"]["failures_total"] == 0
        assert body["detection"]["total_classified"] == 0
        assert body["detection"]["classifications"] == {}
        assert body["replay_cache"]["count"] == 0
        comps = body["components"]
        assert comps["database"]["schema_version"] is None
        assert comps["database"]["latency_ms"] is None
        assert comps["redis"]["error_count"] == 0
        assert comps["realtime"]["queue_depth"] == 0
        assert comps["realtime"]["pending_acks"] == 0
        assert comps["realtime"]["spool_last_error"] is None
        assert comps["webhooks"]["deliveries_failed"] == 0
        assert comps["webhooks"]["retries_total"] == 0
        assert comps["ml_engine"]["model_version"] is None

        # /metrics is a platform-global read path: scoped RBAC creds denied.
        assert c_scoped.get("/metrics").status_code == 403

        # All-sites (non-super-admin) principal still sees the global alert.
        all_user, all_cookies = _create_user_and_cookie(
            db, role_name=role_name, site_ids=[], all_sites_access=True
        )
        created_users.append(all_user.id)
        c_all = TestClient(app, cookies=all_cookies)
        r_all = c_all.get("/api/v1/observability/alerts")
        assert r_all.status_code == 200
        all_ids = {a["id"] for a in r_all.json()["alerts"]}
        assert {own["id"], foreign["id"], glob["id"]} <= all_ids
        r_all_sum = c_all.get("/api/v1/observability/summary")
        assert r_all_sum.status_code == 200
        assert glob["id"] in {a["id"] for a in r_all_sum.json()["recent_alerts"]}
        assert r_all_sum.json()["http"]["requests_total"] >= 1
        assert c_all.get("/metrics").status_code == 200
    finally:
        for uid in created_users:
            _cleanup_user(db, uid)
        for rid in role_ids:
            _drop_role(db, rid)
        db.query(SiteRecord).filter(
            SiteRecord.site_id.in_([site_a, site_b])
        ).delete(synchronize_session=False)
        db.commit()
        db.close()
        metrics_registry.reset_shared()


def test_ack_requires_system_health_write():
    # Catalog + built-in grants: super admin only (admin/analyst/viewer keep
    # their existing no-health-access posture; custom roles opt in explicitly).
    assert "system.health.write" in ALL_PERMISSION_IDS
    assert "system.health.write" in DEFAULT_ROLE_GRANTS[ROLE_SUPER_ADMIN]
    for role in (ROLE_ADMIN, ROLE_ANALYST, ROLE_VIEWER):
        assert "system.health.write" not in DEFAULT_ROLE_GRANTS[role]
        assert "system.health.read" not in DEFAULT_ROLE_GRANTS[role]

    metrics_registry.reset_shared()
    db = db_module.SessionLocal()
    suffix = uuid.uuid4().hex[:8]
    site_a, site_b = f"site_pr5w_a_{suffix}", f"site_pr5w_b_{suffix}"
    created_users: list[str] = []
    role_ids: list[str] = []
    try:
        _create_site_in_db(db, site_a, "PR5 Write Tenant A")
        _create_site_in_db(db, site_b, "PR5 Write Tenant B")
        ensure_default_rbac_seeded(db)

        # Existing-DB upgrade: simulate a pre-write-permission database, then
        # re-seed (startup path) and verify the permission + super-admin grant
        # are created idempotently without granting built-in admin.
        db.query(RolePermissionRecord).filter(
            RolePermissionRecord.permission_id == "system.health.write"
        ).delete(synchronize_session=False)
        db.query(PermissionRecord).filter(
            PermissionRecord.id == "system.health.write"
        ).delete(synchronize_session=False)
        db.commit()
        ensure_default_rbac_seeded(db)
        db.commit()
        assert (
            db.query(PermissionRecord)
            .filter(PermissionRecord.id == "system.health.write")
            .first()
            is not None
        )
        grants = {
            rp.role_id: rp.granted
            for rp in db.query(RolePermissionRecord)
            .filter(RolePermissionRecord.permission_id == "system.health.write")
            .all()
        }
        assert grants[ROLE_IDS[ROLE_SUPER_ADMIN]] is True
        assert grants[ROLE_IDS[ROLE_ADMIN]] is False

        reader_id, reader_name = _make_role(db, "ro", ("system.health.read",))
        writer_id, writer_name = _make_role(
            db, "rw", ("system.health.read", "system.health.write")
        )
        role_ids.extend([reader_id, writer_id])

        own = _emit(db, f"pr5w:own:{suffix}", site_a)
        foreign = _emit(db, f"pr5w:foreign:{suffix}", site_b)
        glob = _emit(db, f"pr5w:global:{suffix}", None, severity="critical")

        reader, reader_cookies = _create_user_and_cookie(
            db, role_name=reader_name, site_ids=[site_a], all_sites_access=False
        )
        writer, writer_cookies = _create_user_and_cookie(
            db, role_name=writer_name, site_ids=[site_a], all_sites_access=False
        )
        created_users.extend([reader.id, writer.id])
        c_reader = TestClient(app, cookies=reader_cookies)
        c_writer = TestClient(app, cookies=writer_cookies)

        # Read-only monitoring role cannot ack even its own site's alert,
        # and the alert stays active.
        r_ro = c_reader.post(
            f"/api/v1/observability/alerts/{own['id']}/acknowledge"
        )
        assert r_ro.status_code == 403
        assert "system.health.write" in r_ro.json()["detail"]
        still = alert_manager.list_alerts(
            allowed_site_ids={site_a}, all_sites=False, db=db
        )
        assert next(a for a in still if a["id"] == own["id"])["status"] == "active"

        # Write holder acks own-site; foreign/global remain indistinguishable 404.
        r_own = c_writer.post(
            f"/api/v1/observability/alerts/{own['id']}/acknowledge"
        )
        assert r_own.status_code == 200
        assert r_own.json()["alert"]["status"] == "acknowledged"
        assert (
            c_writer.post(
                f"/api/v1/observability/alerts/{foreign['id']}/acknowledge"
            ).status_code
            == 404
        )
        assert (
            c_writer.post(
                f"/api/v1/observability/alerts/{glob['id']}/acknowledge"
            ).status_code
            == 404
        )

        # Super admin (existing admin flow) still acks global alerts.
        r_global = client.post(
            f"/api/v1/observability/alerts/{glob['id']}/acknowledge",
            headers=TEST_ADMIN_HEADERS,
        )
        assert r_global.status_code == 200
        assert r_global.json()["alert"]["status"] == "acknowledged"
    finally:
        for uid in created_users:
            _cleanup_user(db, uid)
        for rid in role_ids:
            _drop_role(db, rid)
        db.query(SiteRecord).filter(
            SiteRecord.site_id.in_([site_a, site_b])
        ).delete(synchronize_session=False)
        db.commit()
        db.close()
        metrics_registry.reset_shared()
