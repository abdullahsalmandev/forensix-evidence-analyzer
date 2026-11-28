"""Create initial investigation domain

Revision ID: 0001_domain_schema
Revises:
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0001_domain_schema"
down_revision: str | Sequence[str] | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "users",
        sa.Column("username", sa.String(length=64), nullable=False),
        sa.Column("email", sa.String(length=254), nullable=False),
        sa.Column("display_name", sa.String(length=160), nullable=False),
        sa.Column("password_hash", sa.String(length=512), nullable=False),
        sa.Column("role", sa.String(length=16), nullable=False),
        sa.Column("is_active", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        sa.Column("last_login_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("password_changed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "display_name ~ '[^[:space:]]'", name=op.f("ck_users_display_name_nonblank")
        ),
        sa.CheckConstraint(
            "email ~ '^[!-~]+@[!-~]+$' AND email !~ '@.*@'", name=op.f("ck_users_email_format")
        ),
        sa.CheckConstraint(
            "password_hash ~ '^[$]argon2id[$]v=19[$]m=[0-9]+,t=[0-9]+,p=[0-9]+"
            "[$][A-Za-z0-9+/]{16,}[$][A-Za-z0-9+/]{32,}$'",
            name=op.f("ck_users_password_hash_format"),
        ),
        sa.CheckConstraint(
            "role IN ('ADMINISTRATOR', 'INVESTIGATOR', 'REVIEWER')", name=op.f("ck_users_role")
        ),
        sa.CheckConstraint(
            "username ~ '^[A-Za-z0-9._-]{3,64}$'", name=op.f("ck_users_username_format")
        ),
        sa.CheckConstraint(
            "last_login_at >= created_at", name=op.f("ck_users_login_after_creation")
        ),
        sa.CheckConstraint(
            "password_changed_at >= created_at", name=op.f("ck_users_password_after_creation")
        ),
        sa.CheckConstraint(
            "updated_at >= created_at", name=op.f("ck_users_updated_after_creation")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_users")),
        schema="forensix",
    )
    op.create_index(
        "ix_users_role_active", "users", ["role", "is_active"], unique=False, schema="forensix"
    )
    op.create_index(
        "uq_users_email_normalized",
        "users",
        [sa.literal_column('lower(email COLLATE "C")')],
        unique=True,
        schema="forensix",
    )
    op.create_index(
        "uq_users_username_normalized",
        "users",
        [sa.literal_column('lower(username COLLATE "C")')],
        unique=True,
        schema="forensix",
    )
    op.create_table(
        "auth_sessions",
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("refresh_token_hash", sa.String(length=64), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revocation_reason", sa.String(length=120), nullable=True),
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.CheckConstraint(
            "refresh_token_hash ~ '^[0-9a-f]{64}$'",
            name=op.f("ck_auth_sessions_refresh_digest_format"),
        ),
        sa.CheckConstraint(
            "expires_at > created_at", name=op.f("ck_auth_sessions_expiration_after_creation")
        ),
        sa.CheckConstraint(
            "last_used_at BETWEEN created_at AND expires_at",
            name=op.f("ck_auth_sessions_last_use_in_session"),
        ),
        sa.CheckConstraint(
            "revocation_reason IS NULL OR revoked_at IS NOT NULL",
            name=op.f("ck_auth_sessions_reason_after_revocation"),
        ),
        sa.CheckConstraint(
            "revoked_at >= created_at", name=op.f("ck_auth_sessions_revocation_after_creation")
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["forensix.users.id"],
            name=op.f("fk_auth_sessions_user_id_users"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_auth_sessions")),
        sa.UniqueConstraint("refresh_token_hash", name=op.f("uq_auth_sessions_refresh_token_hash")),
        schema="forensix",
    )
    op.create_index(
        "ix_auth_sessions_active_user_expiry",
        "auth_sessions",
        ["user_id", "expires_at"],
        unique=False,
        schema="forensix",
        postgresql_where=sa.text("revoked_at IS NULL"),
    )
    op.create_index(
        "ix_auth_sessions_expires_at",
        "auth_sessions",
        ["expires_at"],
        unique=False,
        schema="forensix",
    )
    op.create_index(
        "ix_auth_sessions_user_id", "auth_sessions", ["user_id"], unique=False, schema="forensix"
    )
    op.create_table(
        "cases",
        sa.Column("case_number", sa.String(length=40), nullable=False),
        sa.Column("title", sa.String(length=240), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("status", sa.String(length=16), server_default="OPEN", nullable=False),
        sa.Column("priority", sa.String(length=8), server_default="MEDIUM", nullable=False),
        sa.Column(
            "classification", sa.String(length=16), server_default="INTERNAL", nullable=False
        ),
        sa.Column("created_by", sa.Uuid(), nullable=False),
        sa.Column("lead_investigator_id", sa.Uuid(), nullable=True),
        sa.Column("closed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("archived_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "(status = 'ARCHIVED') = (archived_at IS NOT NULL)",
            name=op.f("ck_cases_archived_status"),
        ),
        sa.CheckConstraint(
            "(status IN ('CLOSED', 'ARCHIVED')) = (closed_at IS NOT NULL)",
            name=op.f("ck_cases_closed_status"),
        ),
        sa.CheckConstraint(
            "case_number ~ '^FX-[0-9]{4}-[0-9]{4,}$'", name=op.f("ck_cases_number_format")
        ),
        sa.CheckConstraint(
            "classification IN ('INTERNAL', 'CONFIDENTIAL', 'RESTRICTED')",
            name=op.f("ck_cases_classification"),
        ),
        sa.CheckConstraint(
            "priority IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')", name=op.f("ck_cases_priority")
        ),
        sa.CheckConstraint(
            "status IN ('OPEN', 'UNDER_ANALYSIS', 'UNDER_REVIEW', 'CLOSED', 'ARCHIVED')",
            name=op.f("ck_cases_status"),
        ),
        sa.CheckConstraint("title ~ '[^[:space:]]'", name=op.f("ck_cases_title_nonblank")),
        sa.CheckConstraint("archived_at >= closed_at", name=op.f("ck_cases_archived_after_close")),
        sa.CheckConstraint("closed_at >= created_at", name=op.f("ck_cases_closed_after_creation")),
        sa.CheckConstraint(
            "updated_at >= created_at", name=op.f("ck_cases_updated_after_creation")
        ),
        sa.ForeignKeyConstraint(
            ["created_by"],
            ["forensix.users.id"],
            name=op.f("fk_cases_created_by_users"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["lead_investigator_id"],
            ["forensix.users.id"],
            name=op.f("fk_cases_lead_investigator_id_users"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_cases")),
        sa.UniqueConstraint("case_number", name=op.f("uq_cases_case_number")),
        schema="forensix",
    )
    op.create_index("ix_cases_created_at", "cases", ["created_at"], unique=False, schema="forensix")
    op.create_index("ix_cases_created_by", "cases", ["created_by"], unique=False, schema="forensix")
    op.create_index(
        "ix_cases_lead_investigator_id",
        "cases",
        ["lead_investigator_id"],
        unique=False,
        schema="forensix",
    )
    op.create_index(
        "ix_cases_status_created_at",
        "cases",
        ["status", "created_at"],
        unique=False,
        schema="forensix",
    )
    op.create_table(
        "security_audit_events",
        sa.Column("actor_id", sa.Uuid(), nullable=True),
        sa.Column("event_type", sa.String(length=64), nullable=False),
        sa.Column("outcome", sa.String(length=8), nullable=False),
        sa.Column("target_type", sa.String(length=32), nullable=True),
        sa.Column("target_id", sa.Uuid(), nullable=True),
        sa.Column("request_id", sa.Uuid(), nullable=True),
        sa.Column(
            "details",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column(
            "occurred_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.CheckConstraint(
            """CASE WHEN jsonb_typeof(details) = 'object' THEN
                details - ARRAY['reason_code', 'previous_role', 'new_role'] = '{}'::jsonb
                AND (NOT details ? 'reason_code' OR COALESCE(details->>'reason_code' IN (
                    'INVALID_CREDENTIALS', 'ACCOUNT_INACTIVE', 'SESSION_EXPIRED', 'SIGNED_OUT',
                    'SESSION_REUSE', 'ROLE_REQUIRED', 'MEMBERSHIP_REQUIRED',
                    'ADMIN_ACTION'
                ), false))
                AND (NOT details ? 'previous_role' OR COALESCE(details->>'previous_role' IN (
                    'ADMINISTRATOR', 'INVESTIGATOR', 'REVIEWER'
                ), false))
                AND (NOT details ? 'new_role' OR COALESCE(details->>'new_role' IN (
                    'ADMINISTRATOR', 'INVESTIGATOR', 'REVIEWER'
                ), false))
            ELSE false END""",
            name=op.f("ck_security_audit_events_sanitized_details"),
        ),
        sa.CheckConstraint(
            "event_type IN ('LOGIN_SUCCEEDED', 'LOGIN_FAILED', 'SESSION_REVOKED', "
            "'USER_CREATED', 'USER_DEACTIVATED', 'ROLE_CHANGED', 'AUTHORIZATION_DENIED', "
            "'CASE_ACCESS_GRANTED', 'CASE_ACCESS_REVOKED')",
            name=op.f("ck_security_audit_events_event_type"),
        ),
        sa.CheckConstraint(
            "outcome IN ('SUCCESS', 'FAILURE', 'DENIED')",
            name=op.f("ck_security_audit_events_outcome"),
        ),
        sa.CheckConstraint(
            "target_type IN ('USER', 'AUTH_SESSION', 'CASE', 'CASE_MEMBER')",
            name=op.f("ck_security_audit_events_target_type"),
        ),
        sa.CheckConstraint(
            "target_id IS NULL OR target_type IS NOT NULL",
            name=op.f("ck_security_audit_events_target_pair"),
        ),
        sa.ForeignKeyConstraint(
            ["actor_id"],
            ["forensix.users.id"],
            name=op.f("fk_security_audit_events_actor_id_users"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_security_audit_events")),
        schema="forensix",
    )
    op.create_index(
        "ix_security_audit_events_actor_occurred",
        "security_audit_events",
        ["actor_id", "occurred_at"],
        unique=False,
        schema="forensix",
    )
    op.create_index(
        "ix_security_audit_events_occurred_at",
        "security_audit_events",
        ["occurred_at"],
        unique=False,
        schema="forensix",
    )
    op.create_index(
        "ix_security_audit_events_type_occurred",
        "security_audit_events",
        ["event_type", "occurred_at"],
        unique=False,
        schema="forensix",
    )
    op.create_table(
        "case_members",
        sa.Column("case_id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("assigned_by", sa.Uuid(), nullable=False),
        sa.Column(
            "assigned_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_by", sa.Uuid(), nullable=True),
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.CheckConstraint(
            "(revoked_at IS NULL) = (revoked_by IS NULL)",
            name=op.f("ck_case_members_revocation_actor_required"),
        ),
        sa.CheckConstraint(
            "revoked_at >= assigned_at", name=op.f("ck_case_members_revoked_after_assignment")
        ),
        sa.ForeignKeyConstraint(
            ["assigned_by"],
            ["forensix.users.id"],
            name=op.f("fk_case_members_assigned_by_users"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["case_id"],
            ["forensix.cases.id"],
            name=op.f("fk_case_members_case_id_cases"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["revoked_by"],
            ["forensix.users.id"],
            name=op.f("fk_case_members_revoked_by_users"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["forensix.users.id"],
            name=op.f("fk_case_members_user_id_users"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_case_members")),
        schema="forensix",
    )
    op.create_index(
        "ix_case_members_active_user_case",
        "case_members",
        ["user_id", "case_id"],
        unique=False,
        schema="forensix",
        postgresql_where=sa.text("revoked_at IS NULL"),
    )
    op.create_index(
        "ix_case_members_assigned_by",
        "case_members",
        ["assigned_by"],
        unique=False,
        schema="forensix",
    )
    op.create_index(
        "ix_case_members_case_id", "case_members", ["case_id"], unique=False, schema="forensix"
    )
    op.create_index(
        "ix_case_members_revoked_by",
        "case_members",
        ["revoked_by"],
        unique=False,
        schema="forensix",
    )
    op.create_index(
        "ix_case_members_user_id", "case_members", ["user_id"], unique=False, schema="forensix"
    )
    op.create_index(
        "uq_case_members_active_case_user",
        "case_members",
        ["case_id", "user_id"],
        unique=True,
        schema="forensix",
        postgresql_where=sa.text("revoked_at IS NULL"),
    )
    op.create_table(
        "case_notes",
        sa.Column("case_id", sa.Uuid(), nullable=False),
        sa.Column("author_id", sa.Uuid(), nullable=False),
        sa.Column("content", sa.Text(), nullable=False),
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint("content ~ '[^[:space:]]'", name=op.f("ck_case_notes_content_nonblank")),
        sa.CheckConstraint(
            "updated_at >= created_at", name=op.f("ck_case_notes_updated_after_creation")
        ),
        sa.ForeignKeyConstraint(
            ["author_id"],
            ["forensix.users.id"],
            name=op.f("fk_case_notes_author_id_users"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["case_id"],
            ["forensix.cases.id"],
            name=op.f("fk_case_notes_case_id_cases"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_case_notes")),
        schema="forensix",
    )
    op.create_index(
        "ix_case_notes_author_id", "case_notes", ["author_id"], unique=False, schema="forensix"
    )
    op.create_index(
        "ix_case_notes_case_created_at",
        "case_notes",
        ["case_id", "created_at"],
        unique=False,
        schema="forensix",
    )

    # Standalone sequence and PostgreSQL ACLs are managed explicitly.
    op.execute("CREATE SEQUENCE forensix.case_number_seq AS bigint")
    op.execute("GRANT USAGE ON SEQUENCE forensix.case_number_seq TO forensix_api")
    op.execute(
        "GRANT SELECT, INSERT ON forensix.users, forensix.auth_sessions, "
        "forensix.cases, forensix.case_members, forensix.case_notes TO forensix_api"
    )
    op.execute(
        "GRANT UPDATE (username, email, display_name, password_hash, role, is_active, "
        "updated_at, last_login_at, password_changed_at) ON forensix.users TO forensix_api"
    )
    op.execute(
        "GRANT UPDATE (last_used_at, revoked_at, revocation_reason) "
        "ON forensix.auth_sessions TO forensix_api"
    )
    op.execute(
        "GRANT UPDATE (title, description, status, priority, classification, lead_investigator_id, "
        "updated_at, closed_at, archived_at) ON forensix.cases TO forensix_api"
    )
    op.execute("GRANT UPDATE (revoked_at, revoked_by) ON forensix.case_members TO forensix_api")
    op.execute(
        "GRANT INSERT (actor_id, event_type, outcome, target_type, target_id, request_id, details) "
        "ON forensix.security_audit_events TO forensix_api"
    )
    op.execute(
        """
        CREATE FUNCTION forensix.protect_membership_revocation() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
        BEGIN
            IF OLD.revoked_at IS NOT NULL THEN
                RAISE EXCEPTION 'Revoked case membership is historical'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$
        """
    )
    op.execute("REVOKE ALL ON FUNCTION forensix.protect_membership_revocation() FROM PUBLIC")
    op.execute(
        "CREATE TRIGGER protect_membership_revocation "
        "BEFORE UPDATE OF revoked_at, revoked_by ON forensix.case_members "
        "FOR EACH ROW EXECUTE FUNCTION forensix.protect_membership_revocation()"
    )


def downgrade() -> None:
    for table in (
        "case_notes",
        "case_members",
        "security_audit_events",
        "cases",
        "auth_sessions",
        "users",
    ):
        op.drop_table(table, schema="forensix")
    op.execute("DROP FUNCTION forensix.protect_membership_revocation()")
    op.execute("DROP SEQUENCE forensix.case_number_seq")
