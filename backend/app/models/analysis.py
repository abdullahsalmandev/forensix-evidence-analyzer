from datetime import datetime
from uuid import UUID

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    LargeBinary,
    String,
    Text,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base
from app.models.common import UUIDKey

JOB = "forensix.analysis_jobs.id"


class AnalysisJob(UUIDKey, Base):
    __tablename__ = "analysis_jobs"
    __table_args__ = (
        ForeignKeyConstraint(
            ["case_id", "evidence_id"], ["forensix.evidence.case_id", "forensix.evidence.id"]
        ),
        CheckConstraint(
            "state IN ('QUEUED','RUNNING','COMPLETED','PARTIAL','FAILED','CANCELLED')", name="state"
        ),
        Index("ix_analysis_jobs_claim", "state", "created_at"),
        Index("ix_analysis_jobs_case_evidence", "case_id", "evidence_id", "created_at"),
        Index(
            "uq_analysis_jobs_active_evidence",
            "evidence_id",
            unique=True,
            postgresql_where=text("state IN ('QUEUED','RUNNING')"),
        ),
    )
    case_id: Mapped[UUID]
    evidence_id: Mapped[UUID]
    actor_id: Mapped[UUID] = mapped_column(ForeignKey("forensix.users.id"))
    retry_of: Mapped[UUID | None] = mapped_column(ForeignKey(JOB))
    kind: Mapped[str] = mapped_column(String(30))
    state: Mapped[str] = mapped_column(String(12))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    lease_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    claim_token: Mapped[UUID | None]
    attempts: Mapped[int]
    cancel_requested: Mapped[bool]
    processed: Mapped[int]
    total: Mapped[int | None]
    config: Mapped[dict] = mapped_column(JSONB)
    versions: Mapped[dict[str, str]] = mapped_column(JSONB)
    error: Mapped[str | None] = mapped_column(String(40))
    pre_verification: Mapped[UUID | None] = mapped_column(
        ForeignKey("forensix.evidence_verifications.id")
    )
    post_verification: Mapped[UUID | None] = mapped_column(
        ForeignKey("forensix.evidence_verifications.id")
    )


class IndexedVolume(UUIDKey, Base):
    __tablename__ = "indexed_volumes"
    __table_args__ = (Index("ix_indexed_volumes_job", "job_id", "ordinal"),)
    job_id: Mapped[UUID] = mapped_column(ForeignKey(JOB))
    ordinal: Mapped[int]
    offset: Mapped[int] = mapped_column(BigInteger)
    size: Mapped[int] = mapped_column(BigInteger)
    sector_size: Mapped[int | None]
    start_sector: Mapped[int | None] = mapped_column(BigInteger)
    sector_count: Mapped[int | None] = mapped_column(BigInteger)
    label: Mapped[str | None] = mapped_column(String(255))
    filesystem: Mapped[str | None] = mapped_column(String(40))
    partition_table: Mapped[str | None] = mapped_column(String(20))


class IndexedFile(UUIDKey, Base):
    __tablename__ = "indexed_files"
    __table_args__ = (Index("ix_indexed_files_directory", "volume_id", "parent_id", "name", "id"),)
    volume_id: Mapped[UUID] = mapped_column(ForeignKey("forensix.indexed_volumes.id"))
    parent_id: Mapped[UUID | None] = mapped_column(ForeignKey("forensix.indexed_files.id"))
    name: Mapped[str] = mapped_column(String(255))
    path: Mapped[str] = mapped_column(Text)
    inode: Mapped[int | None] = mapped_column(BigInteger)
    source_sequence: Mapped[int | None]
    component: Mapped[int | None]
    source_name_hex: Mapped[str | None] = mapped_column(Text)
    kind: Mapped[str] = mapped_column(String(16))
    allocation: Mapped[str] = mapped_column(String(12))
    size: Mapped[int | None] = mapped_column(BigInteger)
    created: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    modified: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    accessed: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    changed: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    preview: Mapped[bytes | None] = mapped_column(LargeBinary, deferred=True)
