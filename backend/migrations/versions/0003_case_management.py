"""Add attributed case activity and immutable note revisions."""

import sqlalchemy as sa
from alembic import op

revision = "0003_case_management"
down_revision = "0002_authentication"

SCHEMA = "forensix"
STATUSES = ("OPEN", "UNDER_ANALYSIS", "UNDER_REVIEW", "CLOSED", "ARCHIVED")
EVENTS = (
    "CASE_CREATED",
    "CASE_UPDATED",
    "CASE_MEMBER_ASSIGNED",
    "CASE_MEMBER_REVOKED",
    "CASE_LEAD_CHANGED",
    "CASE_STATUS_CHANGED",
    "CASE_RETURNED_FOR_ANALYSIS",
    "CASE_CLOSED",
    "CASE_REOPENED",
    "CASE_ARCHIVED",
    "CASE_NOTE_CREATED",
    "CASE_NOTE_UPDATED",
)
OLD_AUDITS = (
    "LOGIN_SUCCEEDED",
    "LOGIN_FAILED",
    "SESSION_REVOKED",
    "USER_CREATED",
    "USER_DEACTIVATED",
    "ROLE_CHANGED",
    "AUTHORIZATION_DENIED",
    "CASE_ACCESS_GRANTED",
    "CASE_ACCESS_REVOKED",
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


def audit_constraint(events):
    op.drop_constraint(
        op.f("ck_security_audit_events_event_type"), "security_audit_events", schema=SCHEMA
    )
    op.create_check_constraint(
        op.f("ck_security_audit_events_event_type"),
        "security_audit_events",
        f"event_type IN {events}",
        schema=SCHEMA,
    )


def reference(table, column, target, *, nullable=False):
    return sa.Column(
        column,
        sa.Uuid(),
        sa.ForeignKey(
            f"{SCHEMA}.{target}.id", ondelete="RESTRICT", name=op.f(f"fk_{table}_{column}_{target}")
        ),
        nullable=nullable,
    )


def upgrade():
    for table, column in (("cases", "version"), ("case_notes", "revision")):
        op.add_column(
            table,
            sa.Column(column, sa.Integer(), server_default="1", nullable=False),
            schema=SCHEMA,
        )
        op.create_check_constraint(
            op.f(f"ck_{table}_positive_{column}"), table, f"{column} >= 1", schema=SCHEMA
        )

    activity = "case_activity_events"
    op.create_table(
        activity,
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        reference(activity, "case_id", "cases"),
        reference(activity, "actor_id", "users"),
        reference(activity, "target_user_id", "users", nullable=True),
        sa.Column("event_type", sa.String(40), nullable=False),
        sa.Column("from_status", sa.String(16)),
        sa.Column("to_status", sa.String(16)),
        sa.Column("reason", sa.String(1000)),
        sa.Column(
            "occurred_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_case_activity_events")),
        sa.CheckConstraint(
            f"event_type IN {EVENTS}", name=op.f("ck_case_activity_events_event_type")
        ),
        sa.CheckConstraint(
            f"from_status IN {STATUSES}", name=op.f("ck_case_activity_events_from_status")
        ),
        sa.CheckConstraint(
            f"to_status IN {STATUSES}", name=op.f("ck_case_activity_events_to_status")
        ),
        sa.CheckConstraint(
            "(from_status IS NULL) = (to_status IS NULL)",
            name=op.f("ck_case_activity_events_status_pair"),
        ),
        schema=SCHEMA,
    )
    op.create_index(
        "ix_case_activity_case_time", activity, ["case_id", "occurred_at", "id"], schema=SCHEMA
    )

    notes = "case_note_revisions"
    op.create_table(
        notes,
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        reference(notes, "note_id", "case_notes"),
        reference(notes, "changed_by", "users"),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("content", sa.Text(), nullable=False),
        sa.Column("saved_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("replaced_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_case_note_revisions")),
        sa.UniqueConstraint("note_id", "revision", name="uq_case_note_revisions_note_version"),
        sa.CheckConstraint("revision >= 1", name=op.f("ck_case_note_revisions_positive_revision")),
        schema=SCHEMA,
    )
    op.execute("GRANT UPDATE (version) ON forensix.cases TO forensix_api")
    op.execute(
        "GRANT UPDATE (content, updated_at, revision) ON forensix.case_notes TO forensix_api"
    )
    op.execute("GRANT SELECT, INSERT ON forensix.case_note_revisions TO forensix_api")
    op.execute("GRANT SELECT, INSERT ON forensix.case_activity_events TO forensix_api")
    audit_constraint(OLD_AUDITS + ("CASE_CREATED", "CASE_UPDATED", "CASE_STATUS_CHANGED"))


def downgrade():
    audit_constraint(OLD_AUDITS)
    op.execute(
        "REVOKE UPDATE (content, updated_at, revision) ON forensix.case_notes FROM forensix_api"
    )
    op.drop_table("case_note_revisions", schema=SCHEMA)
    op.drop_table("case_activity_events", schema=SCHEMA)
    op.drop_column("case_notes", "revision", schema=SCHEMA)
    op.drop_column("cases", "version", schema=SCHEMA)
