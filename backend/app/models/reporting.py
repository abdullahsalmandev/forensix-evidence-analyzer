from datetime import datetime
from uuid import UUID

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Index, String, Text, UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base
from app.models.common import UUIDKey

CASE = "forensix.cases.id"
USER = "forensix.users.id"


class Finding(UUIDKey, Base):
    __tablename__ = "findings"
    __table_args__ = (
        CheckConstraint(
            "severity IN ('INFORMATIONAL','LOW','MEDIUM','HIGH','CRITICAL')",
            name="severity",
        ),
        CheckConstraint("status IN ('OPEN','UNDER_REVIEW','CONFIRMED','DISMISSED')", name="status"),
        CheckConstraint("revision >= 1", name="revision"),
        Index("ix_findings_case_updated", "case_id", "updated_at", "id"),
    )
    case_id: Mapped[UUID] = mapped_column(ForeignKey(CASE))
    author_id: Mapped[UUID] = mapped_column(ForeignKey(USER))
    title: Mapped[str] = mapped_column(String(200))
    observation: Mapped[str] = mapped_column(Text)
    interpretation: Mapped[str] = mapped_column(Text)
    severity: Mapped[str] = mapped_column(String(16))
    status: Mapped[str] = mapped_column(String(16))
    references: Mapped[list[dict]] = mapped_column(JSONB)
    revision: Mapped[int]
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class FindingRevision(Base):
    __tablename__ = "finding_revisions"
    finding_id: Mapped[UUID] = mapped_column(ForeignKey("forensix.findings.id"), primary_key=True)
    revision: Mapped[int] = mapped_column(primary_key=True)
    actor_id: Mapped[UUID] = mapped_column(ForeignKey(USER))
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    action: Mapped[str] = mapped_column(String(32))
    comment: Mapped[str | None] = mapped_column(Text)
    snapshot: Mapped[dict] = mapped_column(JSONB)


class Report(UUIDKey, Base):
    __tablename__ = "examination_reports"
    __table_args__ = (UniqueConstraint("case_id", "version"),)
    case_id: Mapped[UUID] = mapped_column(ForeignKey(CASE))
    version: Mapped[int]
    job_id: Mapped[UUID] = mapped_column(ForeignKey("forensix.analysis_jobs.id"), unique=True)
    actor_id: Mapped[UUID] = mapped_column(ForeignKey(USER))
    requested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    mode: Mapped[str] = mapped_column(String(16))
    title: Mapped[str] = mapped_column(String(200))
    template: Mapped[str] = mapped_column(String(24))
    input: Mapped[dict] = mapped_column(JSONB)
    input_digest: Mapped[str] = mapped_column(String(64))
    custody_digest: Mapped[str] = mapped_column(String(64))
    custody_sequence: Mapped[int]


class ReportOutput(Base):
    __tablename__ = "report_outputs"
    report_id: Mapped[UUID] = mapped_column(
        ForeignKey("forensix.examination_reports.id"),
        primary_key=True,
    )
    attempt: Mapped[int]
    generated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    snapshot: Mapped[dict] = mapped_column(JSONB)
    snapshot_digest: Mapped[str] = mapped_column(String(64))
    html_digest: Mapped[str] = mapped_column(String(64))
    pdf_digest: Mapped[str] = mapped_column(String(64))
    verified: Mapped[bool]
