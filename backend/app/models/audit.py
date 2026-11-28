from datetime import datetime
from uuid import UUID

from sqlalchemy import CheckConstraint, DateTime, Enum, ForeignKey, Index, String, Uuid, func, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base
from app.db.names import APP_SCHEMA
from app.models.common import AuditOutcome, UUIDKey, allowed_values
from app.models.identity import User

AUDIT_EVENT_TYPES = (
    "LOGIN_SUCCEEDED",
    "LOGIN_FAILED",
    "SESSION_REVOKED",
    "USER_CREATED",
    "USER_DEACTIVATED",
    "ROLE_CHANGED",
    "AUTHORIZATION_DENIED",
    "CASE_ACCESS_GRANTED",
    "CASE_ACCESS_REVOKED",
    "CASE_CREATED",
    "CASE_UPDATED",
    "CASE_STATUS_CHANGED",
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


class SecurityAuditEvent(UUIDKey, Base):
    __tablename__ = "security_audit_events"
    __table_args__ = (
        allowed_values("outcome", AuditOutcome),
        CheckConstraint(
            f"event_type IN {AUDIT_EVENT_TYPES}",
            name="event_type",
        ),
        CheckConstraint(
            "target_type IN ('USER', 'AUTH_SESSION', 'CASE', 'CASE_MEMBER')",
            name="target_type",
        ),
        CheckConstraint("target_id IS NULL OR target_type IS NOT NULL", name="target_pair"),
        CheckConstraint(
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
            name="sanitized_details",
        ),
        Index("ix_security_audit_events_type_occurred", "event_type", "occurred_at"),
        Index("ix_security_audit_events_actor_occurred", "actor_id", "occurred_at"),
        Index("ix_security_audit_events_occurred_at", "occurred_at"),
        {"implicit_returning": False},
    )

    actor_id: Mapped[UUID | None] = mapped_column(
        ForeignKey(f"{APP_SCHEMA}.users.id", ondelete="RESTRICT"), nullable=True
    )
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    outcome: Mapped[AuditOutcome] = mapped_column(Enum(AuditOutcome, native_enum=False, length=8))
    target_type: Mapped[str | None] = mapped_column(String(32), nullable=True)
    target_id: Mapped[UUID | None] = mapped_column(Uuid, nullable=True)
    request_id: Mapped[UUID | None] = mapped_column(Uuid, nullable=True)
    details: Mapped[dict[str, str]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    actor: Mapped[User | None] = relationship()
