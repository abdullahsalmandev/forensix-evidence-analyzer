"""Add refresh history, temporary password state and login throttling."""

import sqlalchemy as sa
from alembic import op

revision = "0002_authentication"
down_revision = "0001_domain_schema"

PREVIOUS_EVENTS = (
    "LOGIN_SUCCEEDED",
    "LOGIN_FAILED",
    "SESSION_REVOKED",
    "USER_CREATED",
    "USER_DEACTIVATED",
    "ROLE_CHANGED",
    "AUTHORIZATION_DENIED",
    "CASE_ACCESS_GRANTED",
    "CASE_ACCESS_REVOKED",
)
NEW_EVENTS = (
    "INITIAL_ADMIN_CREATED",
    "LOGIN_THROTTLED",
    "SESSION_CREATED",
    "REFRESH_TOKEN_REUSE_DETECTED",
    "LOGOUT",
    "LOGOUT_ALL",
    "PASSWORD_CHANGED",
    "PASSWORD_RESET",
    "USER_UPDATED",
    "USER_ACTIVATED",
)


def event_constraint(events):
    op.drop_constraint(
        "ck_security_audit_events_event_type", "security_audit_events", schema="forensix"
    )
    op.create_check_constraint(
        op.f("ck_security_audit_events_event_type"),
        "security_audit_events",
        f"event_type IN {events}",
        schema="forensix",
    )


def upgrade():
    op.add_column(
        "users",
        sa.Column("must_change_password", sa.Boolean(), server_default=sa.false(), nullable=False),
        schema="forensix",
    )
    op.create_table(
        "refresh_history",
        sa.Column("digest", sa.String(64), nullable=False),
        sa.Column("session_id", sa.Uuid(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("digest", name=op.f("pk_refresh_history")),
        sa.ForeignKeyConstraint(
            ["session_id"],
            ["forensix.auth_sessions.id"],
            name=op.f("fk_refresh_history_session_id_auth_sessions"),
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "digest ~ '^[0-9a-f]{64}$'", name=op.f("ck_refresh_history_digest_format")
        ),
        schema="forensix",
    )
    op.create_index(
        "ix_refresh_history_session_id", "refresh_history", ["session_id"], schema="forensix"
    )
    op.create_index(
        "ix_refresh_history_expires_at", "refresh_history", ["expires_at"], schema="forensix"
    )
    op.create_table(
        "login_throttle",
        sa.Column("key", sa.String(64), nullable=False),
        sa.Column("window_started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("attempts", sa.Integer(), nullable=False),
        sa.PrimaryKeyConstraint("key", name=op.f("pk_login_throttle")),
        sa.CheckConstraint("attempts > 0", name=op.f("ck_login_throttle_positive_attempts")),
        schema="forensix",
    )
    op.create_index(
        "ix_login_throttle_window", "login_throttle", ["window_started_at"], schema="forensix"
    )
    op.execute("GRANT UPDATE (must_change_password) ON forensix.users TO forensix_api")
    op.execute("GRANT UPDATE (refresh_token_hash) ON forensix.auth_sessions TO forensix_api")
    op.execute("GRANT SELECT, INSERT, DELETE ON forensix.refresh_history TO forensix_api")
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON forensix.login_throttle TO forensix_api")
    event_constraint(PREVIOUS_EVENTS + NEW_EVENTS)


def downgrade():
    # The original audit constraint intentionally prevents downgrading after new events exist.
    event_constraint(PREVIOUS_EVENTS)
    op.drop_table("login_throttle", schema="forensix")
    op.drop_table("refresh_history", schema="forensix")
    op.execute("REVOKE UPDATE (refresh_token_hash) ON forensix.auth_sessions FROM forensix_api")
    op.drop_column("users", "must_change_password", schema="forensix")
