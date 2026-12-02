"""Multi-user authentication, RBAC roles/permissions, invitations, sessions, and audit extensions.

Revision ID: 0004_multi_user_rbac
Revises: 0003_realtime_and_observability
Create Date: 2026-12-02
"""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.orm import Session

revision = "0004_multi_user_rbac"
down_revision = "0003_realtime_and_observability"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    existing = set(insp.get_table_names())

    if "sites" in existing:
        site_cols = {c["name"] for c in insp.get_columns("sites")}
        site_idx = {i["name"] for i in insp.get_indexes("sites")}
        if "created_by_user_id" not in site_cols:
            op.add_column(
                "sites",
                sa.Column("created_by_user_id", sa.String(length=64), nullable=True),
            )
        if "ix_sites_created_by_user_id" not in site_idx:
            op.create_index(
                "ix_sites_created_by_user_id", "sites", ["created_by_user_id"]
            )

    if "admin_audit_logs" in existing:
        audit_cols = {c["name"] for c in insp.get_columns("admin_audit_logs")}
        audit_idx = {i["name"] for i in insp.get_indexes("admin_audit_logs")}
        if "actor_user_id" not in audit_cols:
            op.add_column(
                "admin_audit_logs",
                sa.Column("actor_user_id", sa.String(length=64), nullable=True),
            )
        if "target_user_id" not in audit_cols:
            op.add_column(
                "admin_audit_logs",
                sa.Column("target_user_id", sa.String(length=64), nullable=True),
            )
        if "status" not in audit_cols:
            op.add_column(
                "admin_audit_logs",
                sa.Column(
                    "status",
                    sa.String(length=16),
                    nullable=False,
                    server_default="success",
                ),
            )
        if "user_agent" not in audit_cols:
            op.add_column(
                "admin_audit_logs",
                sa.Column("user_agent", sa.String(length=256), nullable=True),
            )
        if "ix_admin_audit_logs_actor_user_id" not in audit_idx:
            op.create_index(
                "ix_admin_audit_logs_actor_user_id",
                "admin_audit_logs",
                ["actor_user_id"],
            )
        if "ix_admin_audit_logs_target_user_id" not in audit_idx:
            op.create_index(
                "ix_admin_audit_logs_target_user_id",
                "admin_audit_logs",
                ["target_user_id"],
            )

    if "roles" not in existing:
        op.create_table(
            "roles",
            sa.Column("id", sa.String(length=32), nullable=False),
            sa.Column("name", sa.String(length=32), nullable=False),
            sa.Column("display_name", sa.String(length=64), nullable=False),
            sa.Column("description", sa.Text(), nullable=False, server_default=""),
            sa.Column(
                "hierarchy_rank", sa.Integer(), nullable=False, server_default="25"
            ),
            sa.Column(
                "is_system", sa.Boolean(), nullable=False, server_default=sa.true()
            ),
            sa.Column("created_at", sa.DateTime(), nullable=False),
            sa.PrimaryKeyConstraint("id"),
        )
        op.create_index("ix_roles_name", "roles", ["name"], unique=True)

    if "permissions" not in existing:
        op.create_table(
            "permissions",
            sa.Column("id", sa.String(length=64), nullable=False),
            sa.Column("category", sa.String(length=32), nullable=False),
            sa.Column("display_name", sa.String(length=96), nullable=False),
            sa.Column("description", sa.Text(), nullable=False, server_default=""),
            sa.PrimaryKeyConstraint("id"),
        )
        op.create_index("ix_permissions_category", "permissions", ["category"])

    if "role_permissions" not in existing:
        op.create_table(
            "role_permissions",
            sa.Column("role_id", sa.String(length=32), nullable=False),
            sa.Column("permission_id", sa.String(length=64), nullable=False),
            sa.Column(
                "granted", sa.Boolean(), nullable=False, server_default=sa.true()
            ),
            sa.Column("updated_at", sa.DateTime(), nullable=False),
            sa.ForeignKeyConstraint(["role_id"], ["roles.id"], ondelete="CASCADE"),
            sa.ForeignKeyConstraint(
                ["permission_id"], ["permissions.id"], ondelete="CASCADE"
            ),
            sa.PrimaryKeyConstraint(
                "role_id", "permission_id", name="pk_role_permissions"
            ),
        )

    if "users" not in existing:
        op.create_table(
            "users",
            sa.Column("id", sa.String(length=64), nullable=False),
            sa.Column("email", sa.String(length=255), nullable=False),
            sa.Column("username", sa.String(length=128), nullable=True),
            sa.Column(
                "full_name", sa.String(length=128), nullable=False, server_default=""
            ),
            sa.Column("password_hash", sa.Text(), nullable=False),
            sa.Column("role_id", sa.String(length=32), nullable=False),
            sa.Column(
                "status", sa.String(length=24), nullable=False, server_default="active"
            ),
            sa.Column(
                "all_sites_access",
                sa.Boolean(),
                nullable=False,
                server_default=sa.false(),
            ),
            sa.Column(
                "can_invite_users",
                sa.Boolean(),
                nullable=False,
                server_default=sa.false(),
            ),
            sa.Column(
                "is_system_owner",
                sa.Boolean(),
                nullable=False,
                server_default=sa.false(),
            ),
            sa.Column(
                "is_env_bootstrapped",
                sa.Boolean(),
                nullable=False,
                server_default=sa.false(),
            ),
            sa.Column(
                "mfa_enabled", sa.Boolean(), nullable=False, server_default=sa.false()
            ),
            sa.Column(
                "mfa_required", sa.Boolean(), nullable=False, server_default=sa.false()
            ),
            sa.Column("mfa_secret_encrypted", sa.Text(), nullable=True),
            sa.Column("mfa_recovery_codes_hash", sa.JSON(), nullable=True),
            sa.Column("mfa_last_used_step", sa.Integer(), nullable=True),
            sa.Column(
                "token_version", sa.Integer(), nullable=False, server_default="1"
            ),
            sa.Column("last_login_at", sa.DateTime(), nullable=True),
            sa.Column("last_login_ip", sa.String(length=64), nullable=True),
            sa.Column("password_changed_at", sa.DateTime(), nullable=True),
            sa.Column("invited_by_user_id", sa.String(length=64), nullable=True),
            sa.Column("created_at", sa.DateTime(), nullable=False),
            sa.Column("updated_at", sa.DateTime(), nullable=False),
            sa.ForeignKeyConstraint(["role_id"], ["roles.id"]),
            sa.PrimaryKeyConstraint("id"),
        )
        op.create_index("ix_users_id", "users", ["id"])
        op.create_index("ix_users_email", "users", ["email"], unique=True)
        op.create_index("ix_users_username", "users", ["username"], unique=True)
        op.create_index("ix_users_role_id", "users", ["role_id"])
        op.create_index("ix_users_status", "users", ["status"])

    if "user_site_access" not in existing:
        op.create_table(
            "user_site_access",
            sa.Column("user_id", sa.String(length=64), nullable=False),
            sa.Column("site_id", sa.String(length=64), nullable=False),
            sa.Column("granted_by_user_id", sa.String(length=64), nullable=True),
            sa.Column("created_at", sa.DateTime(), nullable=False),
            sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
            sa.ForeignKeyConstraint(["site_id"], ["sites.site_id"], ondelete="CASCADE"),
            sa.ForeignKeyConstraint(
                ["granted_by_user_id"], ["users.id"], ondelete="SET NULL"
            ),
            sa.PrimaryKeyConstraint("user_id", "site_id", name="pk_user_site_access"),
        )
        op.create_index("ix_user_site_access_user_id", "user_site_access", ["user_id"])
        op.create_index("ix_user_site_access_site_id", "user_site_access", ["site_id"])

    if "user_invitations" not in existing:
        op.create_table(
            "user_invitations",
            sa.Column("id", sa.String(length=64), nullable=False),
            sa.Column("email", sa.String(length=255), nullable=False),
            sa.Column(
                "full_name", sa.String(length=128), nullable=False, server_default=""
            ),
            sa.Column("role_id", sa.String(length=32), nullable=False),
            sa.Column("site_ids", sa.JSON(), nullable=False),
            sa.Column(
                "all_sites_access",
                sa.Boolean(),
                nullable=False,
                server_default=sa.false(),
            ),
            sa.Column(
                "can_invite_users",
                sa.Boolean(),
                nullable=False,
                server_default=sa.false(),
            ),
            sa.Column("token_hash", sa.String(length=128), nullable=False),
            sa.Column("invited_by_user_id", sa.String(length=64), nullable=True),
            sa.Column(
                "status", sa.String(length=24), nullable=False, server_default="pending"
            ),
            sa.Column("expires_at", sa.DateTime(), nullable=False),
            sa.Column("accepted_at", sa.DateTime(), nullable=True),
            sa.Column("accepted_user_id", sa.String(length=64), nullable=True),
            sa.Column("created_at", sa.DateTime(), nullable=False),
            sa.ForeignKeyConstraint(["role_id"], ["roles.id"]),
            sa.ForeignKeyConstraint(
                ["invited_by_user_id"], ["users.id"], ondelete="SET NULL"
            ),
            sa.ForeignKeyConstraint(
                ["accepted_user_id"], ["users.id"], ondelete="SET NULL"
            ),
            sa.PrimaryKeyConstraint("id"),
        )
        op.create_index("ix_user_invitations_email", "user_invitations", ["email"])
        op.create_index(
            "ix_user_invitations_token_hash",
            "user_invitations",
            ["token_hash"],
            unique=True,
        )
        op.create_index("ix_user_invitations_status", "user_invitations", ["status"])
        op.create_index(
            "ix_user_invitations_expires_at", "user_invitations", ["expires_at"]
        )

    if "password_reset_tokens" not in existing:
        op.create_table(
            "password_reset_tokens",
            sa.Column("id", sa.String(length=64), nullable=False),
            sa.Column("user_id", sa.String(length=64), nullable=False),
            sa.Column("token_hash", sa.String(length=128), nullable=False),
            sa.Column("expires_at", sa.DateTime(), nullable=False),
            sa.Column("used_at", sa.DateTime(), nullable=True),
            sa.Column("requested_ip", sa.String(length=64), nullable=True),
            sa.Column("created_at", sa.DateTime(), nullable=False),
            sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
            sa.PrimaryKeyConstraint("id"),
        )
        op.create_index(
            "ix_password_reset_tokens_user_id", "password_reset_tokens", ["user_id"]
        )
        op.create_index(
            "ix_password_reset_tokens_token_hash",
            "password_reset_tokens",
            ["token_hash"],
            unique=True,
        )
        op.create_index(
            "ix_password_reset_tokens_expires_at",
            "password_reset_tokens",
            ["expires_at"],
        )

    if "user_sessions" not in existing:
        op.create_table(
            "user_sessions",
            sa.Column("session_id", sa.String(length=64), nullable=False),
            sa.Column("user_id", sa.String(length=64), nullable=False),
            sa.Column("token_nonce", sa.String(length=64), nullable=False),
            sa.Column(
                "token_version", sa.Integer(), nullable=False, server_default="1"
            ),
            sa.Column(
                "mfa_verified", sa.Boolean(), nullable=False, server_default=sa.false()
            ),
            sa.Column(
                "is_mfa_pending",
                sa.Boolean(),
                nullable=False,
                server_default=sa.false(),
            ),
            sa.Column(
                "device_label",
                sa.String(length=128),
                nullable=False,
                server_default="Unknown Device",
            ),
            sa.Column("user_agent", sa.String(length=512), nullable=True),
            sa.Column("ip_address", sa.String(length=64), nullable=True),
            sa.Column("created_at", sa.DateTime(), nullable=False),
            sa.Column("last_seen_at", sa.DateTime(), nullable=False),
            sa.Column("expires_at", sa.DateTime(), nullable=False),
            sa.Column("revoked_at", sa.DateTime(), nullable=True),
            sa.Column("revoked_reason", sa.String(length=64), nullable=True),
            sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
            sa.PrimaryKeyConstraint("session_id"),
        )
        op.create_index("ix_user_sessions_user_id", "user_sessions", ["user_id"])
        op.create_index(
            "ix_user_sessions_token_nonce", "user_sessions", ["token_nonce"]
        )
        op.create_index("ix_user_sessions_expires_at", "user_sessions", ["expires_at"])
        op.create_index("ix_user_sessions_revoked_at", "user_sessions", ["revoked_at"])
        op.create_index(
            "ix_user_sessions_user_active",
            "user_sessions",
            ["user_id", "revoked_at", "expires_at"],
        )

    from packages.database.rbac_seed import ensure_default_rbac_seeded

    sess = Session(bind=bind)
    try:
        ensure_default_rbac_seeded(sess)
        sess.commit()
    except Exception:
        sess.rollback()
        raise
    finally:
        sess.close()


def downgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    existing = set(insp.get_table_names())

    for table_name in (
        "user_sessions",
        "password_reset_tokens",
        "user_invitations",
        "user_site_access",
        "users",
        "role_permissions",
        "permissions",
        "roles",
    ):
        if table_name in existing:
            op.drop_table(table_name)

    if "admin_audit_logs" in existing:
        audit_cols = {c["name"] for c in insp.get_columns("admin_audit_logs")}
        audit_idx = {i["name"] for i in insp.get_indexes("admin_audit_logs")}
        with op.batch_alter_table("admin_audit_logs") as batch_op:
            if "ix_admin_audit_logs_actor_user_id" in audit_idx:
                batch_op.drop_index("ix_admin_audit_logs_actor_user_id")
            if "ix_admin_audit_logs_target_user_id" in audit_idx:
                batch_op.drop_index("ix_admin_audit_logs_target_user_id")
            for col_name in ("user_agent", "status", "target_user_id", "actor_user_id"):
                if col_name in audit_cols:
                    batch_op.drop_column(col_name)

    if "sites" in existing:
        site_cols = {c["name"] for c in insp.get_columns("sites")}
        site_idx = {i["name"] for i in insp.get_indexes("sites")}
        with op.batch_alter_table("sites") as batch_op:
            if "ix_sites_created_by_user_id" in site_idx:
                batch_op.drop_index("ix_sites_created_by_user_id")
            if "created_by_user_id" in site_cols:
                batch_op.drop_column("created_by_user_id")
