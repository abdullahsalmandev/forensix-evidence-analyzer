from datetime import datetime
from uuid import UUID

from sqlalchemy import BigInteger, DateTime, ForeignKey, Index, String, Text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base
from app.models.common import UUIDKey

SET = "forensix.detection_sets.id"


class DetectionSet(UUIDKey, Base):
    __tablename__ = "detection_sets"
    kind: Mapped[str] = mapped_column(String(16))
    name: Mapped[str] = mapped_column(String(120))
    version: Mapped[str] = mapped_column(String(60))
    source: Mapped[str] = mapped_column(String(300))
    digest: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    actor_id: Mapped[UUID] = mapped_column(ForeignKey("forensix.users.id"))
    count: Mapped[int]
    rules: Mapped[str | None] = mapped_column(Text)


class KnownDigest(Base):
    __tablename__ = "known_digests"
    __table_args__ = (Index("ix_known_digests_lookup", "algorithm", "digest"),)
    set_id: Mapped[UUID] = mapped_column(ForeignKey(SET), primary_key=True)
    algorithm: Mapped[str] = mapped_column(String(8), primary_key=True)
    digest: Mapped[str] = mapped_column(String(64), primary_key=True)


class ExaminationResult(UUIDKey, Base):
    __tablename__ = "examination_results"
    __table_args__ = (Index("ix_examination_results_job", "job_id", "status", "id"),)
    job_id: Mapped[UUID] = mapped_column(ForeignKey("forensix.analysis_jobs.id"))
    file_id: Mapped[UUID | None] = mapped_column(ForeignKey("forensix.indexed_files.id"))
    volume_id: Mapped[UUID | None] = mapped_column(ForeignKey("forensix.indexed_volumes.id"))
    name: Mapped[str] = mapped_column(String(255))
    status: Mapped[str] = mapped_column(String(24))
    details: Mapped[dict] = mapped_column(JSONB)
    size: Mapped[int | None] = mapped_column(BigInteger)
    md5: Mapped[str | None] = mapped_column(String(32))
    sha256: Mapped[str | None] = mapped_column(String(64))
    stored: Mapped[bool]
    attempt: Mapped[int]
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
