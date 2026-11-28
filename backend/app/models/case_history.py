from datetime import datetime
from enum import StrEnum
from uuid import UUID

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base
from app.models.common import CaseStatus, UUIDKey, allowed_values


class CaseEvent(StrEnum):
    CREATED = "CASE_CREATED"
    UPDATED = "CASE_UPDATED"
    ASSIGNED = "CASE_MEMBER_ASSIGNED"
    REVOKED = "CASE_MEMBER_REVOKED"
    LEAD = "CASE_LEAD_CHANGED"
    STATUS = "CASE_STATUS_CHANGED"
    RETURNED = "CASE_RETURNED_FOR_ANALYSIS"
    CLOSED = "CASE_CLOSED"
    REOPENED = "CASE_REOPENED"
    ARCHIVED = "CASE_ARCHIVED"
    NOTE_CREATED = "CASE_NOTE_CREATED"
    NOTE_UPDATED = "CASE_NOTE_UPDATED"


class CaseActivity(UUIDKey, Base):
    __tablename__ = "case_activity_events"
    __table_args__ = (
        allowed_values("event_type", CaseEvent),
        allowed_values("from_status", CaseStatus),
        allowed_values("to_status", CaseStatus),
        CheckConstraint("(from_status IS NULL) = (to_status IS NULL)", name="status_pair"),
        Index("ix_case_activity_case_time", "case_id", "occurred_at", "id"),
    )
    case_id: Mapped[UUID] = mapped_column(ForeignKey("forensix.cases.id", ondelete="RESTRICT"))
    actor_id: Mapped[UUID] = mapped_column(ForeignKey("forensix.users.id", ondelete="RESTRICT"))
    target_user_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("forensix.users.id", ondelete="RESTRICT")
    )
    event_type: Mapped[str] = mapped_column(String(40))
    from_status: Mapped[str | None] = mapped_column(String(16))
    to_status: Mapped[str | None] = mapped_column(String(16))
    reason: Mapped[str | None] = mapped_column(String(1000))
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )


class NoteRevision(UUIDKey, Base):
    __tablename__ = "case_note_revisions"
    __table_args__ = (
        UniqueConstraint("note_id", "revision", name="uq_case_note_revisions_note_version"),
        CheckConstraint("revision >= 1", name="positive_revision"),
    )
    note_id: Mapped[UUID] = mapped_column(ForeignKey("forensix.case_notes.id", ondelete="RESTRICT"))
    changed_by: Mapped[UUID] = mapped_column(ForeignKey("forensix.users.id", ondelete="RESTRICT"))
    revision: Mapped[int] = mapped_column(Integer)
    content: Mapped[str] = mapped_column(Text)
    saved_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    replaced_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
