from datetime import datetime
from uuid import UUID

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    Enum,
    ForeignKey,
    Index,
    Integer,
    Sequence,
    String,
    Text,
    func,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base
from app.db.names import APP_SCHEMA
from app.models.common import (
    CaseStatus,
    Classification,
    Priority,
    Timestamps,
    UUIDKey,
    allowed_values,
)
from app.models.identity import User

case_number_sequence = Sequence("case_number_seq", schema=APP_SCHEMA, metadata=Base.metadata)


class Case(UUIDKey, Timestamps, Base):
    __tablename__ = "cases"
    __table_args__ = (
        CheckConstraint("version >= 1", name="positive_version"),
        allowed_values("status", CaseStatus),
        allowed_values("priority", Priority),
        allowed_values("classification", Classification),
        CheckConstraint("case_number ~ '^FX-[0-9]{4}-[0-9]{4,}$'", name="number_format"),
        CheckConstraint("title ~ '[^[:space:]]'", name="title_nonblank"),
        CheckConstraint("updated_at >= created_at", name="updated_after_creation"),
        CheckConstraint(
            "(status IN ('CLOSED', 'ARCHIVED')) = (closed_at IS NOT NULL)", name="closed_status"
        ),
        CheckConstraint(
            "(status = 'ARCHIVED') = (archived_at IS NOT NULL)", name="archived_status"
        ),
        CheckConstraint("closed_at >= created_at", name="closed_after_creation"),
        CheckConstraint("archived_at >= closed_at", name="archived_after_close"),
        Index("ix_cases_status_created_at", "status", "created_at"),
        Index("ix_cases_created_at", "created_at"),
        Index("ix_cases_created_by", "created_by"),
        Index("ix_cases_lead_investigator_id", "lead_investigator_id"),
    )

    version: Mapped[int] = mapped_column(Integer, server_default=text("1"))
    case_number: Mapped[str] = mapped_column(String(40), nullable=False, unique=True)
    title: Mapped[str] = mapped_column(String(240), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[CaseStatus] = mapped_column(
        Enum(CaseStatus, native_enum=False, length=16), server_default="OPEN"
    )
    priority: Mapped[Priority] = mapped_column(
        Enum(Priority, native_enum=False, length=8), server_default="MEDIUM"
    )
    classification: Mapped[Classification] = mapped_column(
        Enum(Classification, native_enum=False, length=16), server_default="INTERNAL"
    )
    created_by: Mapped[UUID] = mapped_column(
        ForeignKey(f"{APP_SCHEMA}.users.id", ondelete="RESTRICT"), nullable=False
    )
    lead_investigator_id: Mapped[UUID | None] = mapped_column(
        ForeignKey(f"{APP_SCHEMA}.users.id", ondelete="RESTRICT"), nullable=True
    )
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    archived_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    creator: Mapped[User] = relationship(foreign_keys=[created_by])
    lead_investigator: Mapped[User | None] = relationship(foreign_keys=[lead_investigator_id])


class CaseMember(UUIDKey, Base):
    __tablename__ = "case_members"
    __table_args__ = (
        CheckConstraint(
            "(revoked_at IS NULL) = (revoked_by IS NULL)", name="revocation_actor_required"
        ),
        CheckConstraint("revoked_at >= assigned_at", name="revoked_after_assignment"),
        Index(
            "uq_case_members_active_case_user",
            "case_id",
            "user_id",
            unique=True,
            postgresql_where=text("revoked_at IS NULL"),
        ),
        Index("ix_case_members_case_id", "case_id"),
        Index("ix_case_members_user_id", "user_id"),
        Index(
            "ix_case_members_active_user_case",
            "user_id",
            "case_id",
            postgresql_where=text("revoked_at IS NULL"),
        ),
        Index("ix_case_members_assigned_by", "assigned_by"),
        Index("ix_case_members_revoked_by", "revoked_by"),
    )

    case_id: Mapped[UUID] = mapped_column(
        ForeignKey(f"{APP_SCHEMA}.cases.id", ondelete="RESTRICT"), nullable=False
    )
    user_id: Mapped[UUID] = mapped_column(
        ForeignKey(f"{APP_SCHEMA}.users.id", ondelete="RESTRICT"), nullable=False
    )
    assigned_by: Mapped[UUID] = mapped_column(
        ForeignKey(f"{APP_SCHEMA}.users.id", ondelete="RESTRICT"), nullable=False
    )
    assigned_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_by: Mapped[UUID | None] = mapped_column(
        ForeignKey(f"{APP_SCHEMA}.users.id", ondelete="RESTRICT"), nullable=True
    )

    case: Mapped[Case] = relationship()
    member: Mapped[User] = relationship(foreign_keys=[user_id])
    assigner: Mapped[User] = relationship(foreign_keys=[assigned_by])
    revoker: Mapped[User | None] = relationship(foreign_keys=[revoked_by])


class CaseNote(UUIDKey, Timestamps, Base):
    __tablename__ = "case_notes"
    __table_args__ = (
        CheckConstraint("revision >= 1", name="positive_revision"),
        CheckConstraint("content ~ '[^[:space:]]'", name="content_nonblank"),
        CheckConstraint("updated_at >= created_at", name="updated_after_creation"),
        Index("ix_case_notes_case_created_at", "case_id", "created_at"),
        Index("ix_case_notes_author_id", "author_id"),
    )

    case_id: Mapped[UUID] = mapped_column(
        ForeignKey(f"{APP_SCHEMA}.cases.id", ondelete="RESTRICT"), nullable=False
    )
    author_id: Mapped[UUID] = mapped_column(
        ForeignKey(f"{APP_SCHEMA}.users.id", ondelete="RESTRICT"), nullable=False
    )
    revision: Mapped[int] = mapped_column(Integer, server_default=text("1"))
    content: Mapped[str] = mapped_column(Text, nullable=False)

    case: Mapped[Case] = relationship()
    author: Mapped[User] = relationship()
