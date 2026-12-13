"""
Default RBAC Roles, Permissions Matrix, and Idempotent Seeding Helpers.

Single authoritative source shared by:
  - Alembic migration 0004_multi_user_rbac
  - Startup init_db() / lifespan bootstrap
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Dict, FrozenSet, Tuple

from sqlalchemy.orm import Session

from packages.database.models import (
    PermissionRecord,
    RolePermissionRecord,
    RoleRecord,
)

ROLE_SUPER_ADMIN = "super_admin"
ROLE_ADMIN = "admin"
ROLE_ANALYST = "analyst"
ROLE_VIEWER = "viewer"

ROLE_IDS: Dict[str, str] = {
    ROLE_SUPER_ADMIN: "role_super_admin",
    ROLE_ADMIN: "role_admin",
    ROLE_ANALYST: "role_analyst",
    ROLE_VIEWER: "role_viewer",
}

DEFAULT_ROLES: Tuple[Dict[str, object], ...] = (
    {
        "id": ROLE_IDS[ROLE_SUPER_ADMIN],
        "name": ROLE_SUPER_ADMIN,
        "display_name": "Super Admin",
        "description": "Full platform access: manage users, roles, website access, and global security settings.",
        "hierarchy_rank": 100,
        "is_system": True,
    },
    {
        "id": ROLE_IDS[ROLE_ADMIN],
        "name": ROLE_ADMIN,
        "display_name": "Admin",
        "description": "Manage assigned websites, SDK configuration, alerts, webhooks, and optionally invite permitted users.",
        "hierarchy_rank": 75,
        "is_system": True,
    },
    {
        "id": ROLE_IDS[ROLE_ANALYST],
        "name": ROLE_ANALYST,
        "display_name": "Analyst",
        "description": "Investigate traffic, detections, sessions, forensics, and submit verdict verification feedback.",
        "hierarchy_rank": 50,
        "is_system": True,
    },
    {
        "id": ROLE_IDS[ROLE_VIEWER],
        "name": ROLE_VIEWER,
        "display_name": "Viewer",
        "description": "Read-only access to permitted dashboard analytics, sites, and session telemetry.",
        "hierarchy_rank": 25,
        "is_system": True,
    },
)

DEFAULT_PERMISSIONS: Tuple[Tuple[str, str, str, str], ...] = (
    (
        "users.read",
        "users",
        "View team members",
        "View user directory and invitation status.",
    ),
    (
        "users.invite",
        "users",
        "Invite users",
        "Send email invitations for permitted roles and sites.",
    ),
    (
        "users.manage",
        "users",
        "Manage users",
        "Edit member roles, site access, and deactivate users.",
    ),
    (
        "roles.manage",
        "users",
        "Manage roles & permissions",
        "Configure role permission toggles.",
    ),
    (
        "sites.read",
        "sites",
        "View websites",
        "View assigned websites and dashboard metrics.",
    ),
    (
        "sites.create",
        "sites",
        "Register websites",
        "Create new customer websites and embed snippets.",
    ),
    (
        "sites.update",
        "sites",
        "Update website settings",
        "Edit allowed origins, enforcement policy, and risk threshold.",
    ),
    (
        "sites.delete",
        "sites",
        "Delete websites",
        "Delete non-default registered websites.",
    ),
    (
        "sites.keys.rotate",
        "sites",
        "Rotate site API keys",
        "Rotate server-to-server website API keys.",
    ),
    (
        "webhooks.manage",
        "sites",
        "Manage webhooks & alerts",
        "View webhook deliveries, test alerts, and retry failures.",
    ),
    (
        "sessions.read",
        "sessions",
        "View sessions & forensics",
        "Inspect session lists, timelines, and 2D trajectory replay.",
    ),
    (
        "sessions.feedback",
        "sessions",
        "Submit analyst feedback",
        "Confirm or override session classifications.",
    ),
    (
        "experiments.read",
        "detection",
        "View benchmark reports",
        "Read benchmark experiment results and history.",
    ),
    (
        "experiments.run",
        "detection",
        "Run benchmark experiments",
        "Execute ablation benchmarks on permitted sessions.",
    ),
    (
        "adversarial.run",
        "detection",
        "Run attack simulations",
        "Execute adversarial evasion scenarios.",
    ),
    (
        "model.configure",
        "platform",
        "Configure detection thresholds",
        "Modify global detection engine thresholds.",
    ),
    (
        "model.retrain",
        "platform",
        "Retrain ML models",
        "Trigger regression-gated model retraining.",
    ),
    (
        "seed.demo",
        "platform",
        "Seed synthetic demo data",
        "Generate synthetic demonstration sessions.",
    ),
    (
        "audit.read",
        "platform",
        "View audit logs",
        "Inspect immutable security and account audit trails.",
    ),
    (
        "system.health.read",
        "platform",
        "View system health",
        "Inspect cluster worker, Redis, and DB telemetry.",
    ),
    (
        "system.health.write",
        "platform",
        "Manage system health alerts",
        "Acknowledge operational alerts within the caller's authorized site scope.",
    ),
)

ALL_PERMISSION_IDS: FrozenSet[str] = frozenset(p[0] for p in DEFAULT_PERMISSIONS)

# Permissions that cannot be revoked from Super Admin
LOCKED_SUPER_ADMIN_PERMISSIONS: FrozenSet[str] = ALL_PERMISSION_IDS

# system.health.read/write are super-admin-only among built-in roles (admin,
# analyst, and viewer intentionally have no health access). Custom ops roles
# must be granted read and/or write explicitly; a read-only monitoring role
# cannot acknowledge alerts. ensure_default_rbac_seeded() inserts any missing
# permission/role-permission rows on startup, so existing databases gain the
# new permission (super-admin granted, other built-ins ungranted) without a
# migration, and custom roles stay ungranted until an admin toggles it on.
DEFAULT_ROLE_GRANTS: Dict[str, FrozenSet[str]] = {
    ROLE_SUPER_ADMIN: ALL_PERMISSION_IDS,
    ROLE_ADMIN: frozenset(
        {
            "users.invite",
            "sites.read",
            "sites.update",
            "sites.keys.rotate",
            "webhooks.manage",
            "sessions.read",
            "sessions.feedback",
            "experiments.read",
            "experiments.run",
            "adversarial.run",
            "audit.read",
        }
    ),
    ROLE_ANALYST: frozenset(
        {
            "sites.read",
            "sessions.read",
            "sessions.feedback",
            "experiments.read",
            "experiments.run",
            "adversarial.run",
        }
    ),
    ROLE_VIEWER: frozenset(
        {
            "sites.read",
            "sessions.read",
            "experiments.read",
        }
    ),
}


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def ensure_default_rbac_seeded(db: Session) -> None:
    """Idempotently creates built-in roles, permissions, and default role-permission mappings."""
    now = _utcnow()

    existing_roles: Dict[str, RoleRecord] = {
        r.id: r for r in db.query(RoleRecord).all()
    }
    for spec in DEFAULT_ROLES:
        rid = str(spec["id"])
        if rid not in existing_roles:
            rec = RoleRecord(
                id=rid,
                name=str(spec["name"]),
                display_name=str(spec["display_name"]),
                description=str(spec["description"]),
                hierarchy_rank=int(spec["hierarchy_rank"]),
                is_system=bool(spec["is_system"]),
                created_at=now,
            )
            db.add(rec)
            existing_roles[rid] = rec
    db.flush()

    existing_perms: Dict[str, PermissionRecord] = {
        p.id: p for p in db.query(PermissionRecord).all()
    }
    for pid, cat, dname, desc in DEFAULT_PERMISSIONS:
        if pid not in existing_perms:
            prec = PermissionRecord(
                id=pid,
                category=cat,
                display_name=dname,
                description=desc,
            )
            db.add(prec)
            existing_perms[pid] = prec
        else:
            existing_perms[pid].category = cat
            existing_perms[pid].display_name = dname
            existing_perms[pid].description = desc
    db.flush()

    existing_rp = {
        (rp.role_id, rp.permission_id): rp
        for rp in db.query(RolePermissionRecord).all()
    }
    for role_name, role_id in ROLE_IDS.items():
        granted_set = DEFAULT_ROLE_GRANTS.get(role_name, frozenset())
        for pid in ALL_PERMISSION_IDS:
            key = (role_id, pid)
            if key not in existing_rp:
                db.add(
                    RolePermissionRecord(
                        role_id=role_id,
                        permission_id=pid,
                        granted=(pid in granted_set),
                        updated_at=now,
                    )
                )
            elif role_name == ROLE_SUPER_ADMIN and not existing_rp[key].granted:
                existing_rp[key].granted = True
                existing_rp[key].updated_at = now
    db.flush()
