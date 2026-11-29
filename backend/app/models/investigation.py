from datetime import datetime
from uuid import UUID

from sqlalchemy import DateTime, ForeignKey, ForeignKeyConstraint, Index, String, Text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base
from app.models.common import UUIDKey


class InvestigationRecord(UUIDKey, Base):
    __tablename__ = "investigation_records"
    __table_args__ = (
        ForeignKeyConstraint(
            ["case_id", "evidence_id"],
            ["forensix.evidence.case_id", "forensix.evidence.id"],
        ),
        Index("ix_investigation_records_case_date", "case_id", "occurred_at", "id"),
        Index("ix_investigation_records_job", "job_id", "attempt", "category", "id"),
    )

    case_id: Mapped[UUID]
    evidence_id: Mapped[UUID]
    job_id: Mapped[UUID] = mapped_column(ForeignKey("forensix.analysis_jobs.id"))
    attempt: Mapped[int]
    file_id: Mapped[UUID | None] = mapped_column(ForeignKey("forensix.indexed_files.id"))
    volume_id: Mapped[UUID | None] = mapped_column(ForeignKey("forensix.indexed_volumes.id"))
    derivative_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("forensix.examination_results.id")
    )
    category: Mapped[str] = mapped_column(String(20))
    subtype: Mapped[str] = mapped_column(String(32))
    application: Mapped[str] = mapped_column(String(40))
    parser_version: Mapped[str] = mapped_column(String(40))
    source_ref: Mapped[str] = mapped_column(String(500))
    description: Mapped[str] = mapped_column(Text)
    raw_time: Mapped[str | None] = mapped_column(String(120))
    occurred_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    interpretation: Mapped[str] = mapped_column(String(32))
    precision: Mapped[str | None] = mapped_column(String(20))
    status: Mapped[str] = mapped_column(String(16))
    values: Mapped[dict] = mapped_column(JSONB)
    warnings: Mapped[list[str]] = mapped_column(JSONB)
