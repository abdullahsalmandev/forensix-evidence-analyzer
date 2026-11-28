from datetime import datetime
from uuid import UUID

from sqlalchemy import (
    BigInteger,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    String,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base
from app.models.common import UUIDKey

CASE = "forensix.cases.id"
USER = "forensix.users.id"


class Evidence(UUIDKey, Base):
    __tablename__ = "evidence"
    __table_args__ = (
        UniqueConstraint("case_id", "number", name="uq_evidence_case_number"),
        UniqueConstraint("case_id", "id", name="uq_evidence_case_identity"),
    )
    case_id: Mapped[UUID] = mapped_column(ForeignKey(CASE))
    number: Mapped[int]
    name: Mapped[str] = mapped_column(String(255))
    kind: Mapped[str] = mapped_column(String(12))
    description: Mapped[str] = mapped_column(String(2000))
    source: Mapped[str] = mapped_column(String(1000))
    size: Mapped[int] = mapped_column(BigInteger)
    storage_id: Mapped[UUID] = mapped_column(unique=True)
    md5: Mapped[str] = mapped_column(String(32))
    sha256: Mapped[str] = mapped_column(String(64))
    media_md5: Mapped[str | None] = mapped_column(String(32))
    media_sha256: Mapped[str | None] = mapped_column(String(64))
    media_status: Mapped[str] = mapped_column(String(20))
    ingested_by: Mapped[UUID] = mapped_column(ForeignKey(USER))
    ingested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    preservation: Mapped[str] = mapped_column(String(16))
    integrity: Mapped[str] = mapped_column(String(16))
    analysis: Mapped[str] = mapped_column(String(16))


class EvidenceComponent(Base):
    __tablename__ = "evidence_components"
    evidence_id: Mapped[UUID] = mapped_column(ForeignKey("forensix.evidence.id"), primary_key=True)
    position: Mapped[int] = mapped_column(primary_key=True)
    path: Mapped[str] = mapped_column(String(500))
    size: Mapped[int] = mapped_column(BigInteger)
    md5: Mapped[str] = mapped_column(String(32))
    sha256: Mapped[str] = mapped_column(String(64))


class EvidenceVerification(UUIDKey, Base):
    __tablename__ = "evidence_verifications"
    evidence_id: Mapped[UUID] = mapped_column(ForeignKey("forensix.evidence.id"), index=True)
    actor_id: Mapped[UUID] = mapped_column(ForeignKey(USER))
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expected_md5: Mapped[str] = mapped_column(String(32))
    expected_sha256: Mapped[str] = mapped_column(String(64))
    calculated_md5: Mapped[str | None] = mapped_column(String(32))
    calculated_sha256: Mapped[str | None] = mapped_column(String(64))
    result: Mapped[str] = mapped_column(String(16))
    reason: Mapped[str | None] = mapped_column(String(40))


class CustodyEntry(Base):
    __tablename__ = "custody_entries"
    __table_args__ = (
        ForeignKeyConstraint(
            ["case_id", "evidence_id"], ["forensix.evidence.case_id", "forensix.evidence.id"]
        ),
    )
    case_id: Mapped[UUID] = mapped_column(ForeignKey(CASE), primary_key=True)
    sequence: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    actor_id: Mapped[UUID | None] = mapped_column(ForeignKey(USER))
    system_actor: Mapped[str | None] = mapped_column(String(40))
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    action: Mapped[str] = mapped_column(String(48))
    evidence_id: Mapped[UUID | None]
    details: Mapped[dict[str, str | int | None]] = mapped_column(JSONB)
    previous_hash: Mapped[str] = mapped_column(String(64))
    entry_hash: Mapped[str] = mapped_column(String(64))
    version: Mapped[int]


class CustodyCheckpoint(UUIDKey, Base):
    __tablename__ = "custody_checkpoints"
    __table_args__ = (
        ForeignKeyConstraint(
            ["case_id", "sequence"],
            ["forensix.custody_entries.case_id", "forensix.custody_entries.sequence"],
        ),
    )
    case_id: Mapped[UUID] = mapped_column(index=True)
    sequence: Mapped[int] = mapped_column(BigInteger)
    head_hash: Mapped[str] = mapped_column(String(64))
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    key_id: Mapped[str] = mapped_column(String(64))
    version: Mapped[int]
    signature: Mapped[str] = mapped_column(String(128))
