import os
from collections.abc import Callable
from pathlib import Path
from uuid import UUID, uuid4

from fastapi import HTTPException
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.forensic.intake.storage import (
    Digests,
    InvalidIntake,
    Part,
    baseline,
    directory,
    flush_directory,
    read_parts,
)
from app.models import Case, User
from app.models.common import CaseStatus, UserRole
from app.models.evidence import Evidence, EvidenceComponent, EvidenceVerification
from app.repositories.evidence import components, inventory, lock_chain
from app.schemas.evidence import EvidenceDetail, EvidenceView, IntakeManifest, Verification
from app.security.cases import authorized_case, guard_case_session
from app.security.dependencies import Principal
from app.services.authentication import now_utc
from app.services.custody import append

INTAKE_STATES = (CaseStatus.OPEN, CaseStatus.UNDER_ANALYSIS)


def investigation(
    db: Session,
    principal: Principal,
    case_id: UUID,
    *,
    write: bool,
    intake: bool = False,
) -> tuple[User, Case]:
    actor = guard_case_session(db, principal, write=write)
    case = authorized_case(db, actor, case_id, content=True)
    if actor.role != UserRole.INVESTIGATOR:
        raise HTTPException(403)
    if intake and case.status not in INTAKE_STATES:
        raise HTTPException(409)
    return actor, case


def lookup(db: Session, case_id: UUID, evidence_id: UUID) -> Evidence:
    record = db.scalar(inventory(case_id).where(Evidence.id == evidence_id))
    if record is None:
        raise HTTPException(404)
    return record


def details(db: Session, record: Evidence) -> EvidenceDetail:
    from app.schemas.evidence import Component

    return EvidenceDetail(
        **EvidenceView.model_validate(record).model_dump(),
        components=[Component.model_validate(row) for row in db.scalars(components(record.id))],
    )


def register(
    db: Session,
    principal: Principal,
    case_id: UUID,
    storage_id: UUID,
    manifest: IntakeManifest,
    parts: list[Part],
    media_status: str,
    media: Digests | None,
    request_id: UUID,
) -> UUID:
    actor, _ = investigation(db, principal, case_id, write=True, intake=True)
    lock_chain(db, case_id)
    number = db.scalar(select(func.max(Evidence.number)).where(Evidence.case_id == case_id)) or 0
    hashes = baseline(manifest.kind, parts)
    record = Evidence(
        id=uuid4(),
        case_id=case_id,
        number=number + 1,
        storage_id=storage_id,
        name=manifest.name,
        kind=manifest.kind,
        source=manifest.source,
        description=manifest.description,
        size=hashes.size,
        md5=hashes.md5,
        sha256=hashes.sha256,
        media_md5=media.md5 if media else None,
        media_sha256=media.sha256 if media else None,
        media_status=media_status,
        ingested_by=actor.id,
        ingested_at=now_utc(),
        preservation="PENDING",
        integrity="PENDING",
        analysis="UNAVAILABLE",
    )
    db.add(record)
    db.flush()
    db.add_all(
        [
            EvidenceComponent(
                evidence_id=record.id,
                position=position,
                path=part.path,
                size=part.size,
                md5=part.md5,
                sha256=part.sha256,
            )
            for position, part in enumerate(parts)
        ]
    )
    append(
        db,
        case_id,
        actor.id,
        "EVIDENCE_REGISTERED",
        {
            "request_id": str(request_id),
            "sha256": record.sha256,
            "media_sha256": record.media_sha256,
        },
        evidence_id=record.id,
    )
    db.commit()
    return record.id


def expected_parts(db: Session, record: Evidence) -> list[Part]:
    return [
        Part(row.size, row.md5, row.sha256, row.path) for row in db.scalars(components(record.id))
    ]


def compare(
    record: Evidence,
    expected: list[Part],
    folder: Path,
    check: Callable[[], None] | None = None,
) -> tuple[str, str | None, Digests | None]:
    try:
        actual = read_parts(folder, expected, record.kind, check=check)
    except OSError:
        return "UNAVAILABLE", "STORAGE_ERROR", None
    except InvalidIntake:
        return "FAILED", "COMPONENT_LAYOUT_OR_SIZE", None
    hashes = baseline(record.kind, actual)
    if actual != expected or (hashes.sha256, hashes.md5, hashes.size) != (
        record.sha256,
        record.md5,
        record.size,
    ):
        return "FAILED", "HASH_MISMATCH", hashes
    return "VERIFIED", None, hashes


def publish(
    db: Session,
    principal: Principal,
    case_id: UUID,
    evidence_id: UUID,
    root: Path,
    request_id: UUID,
    *,
    recovery: bool = False,
) -> EvidenceView:
    # Pending evidence may be reconciled across a lifecycle transition without reopening the case.
    actor, _ = investigation(db, principal, case_id, write=False)
    record = lookup(db, case_id, evidence_id)
    if record.preservation != "PENDING":
        return EvidenceView.model_validate(record)
    expected = expected_parts(db, record) if recovery else []
    folder = directory(root, record.storage_id)
    staging = directory(root, record.storage_id, staging=True)
    db.commit()
    if recovery:
        result, reason, _ = compare(record, expected, folder if folder.exists() else staging)
        if result != "VERIFIED":
            # Keep both baseline and pending state for operator investigation and retries.
            raise HTTPException(409 if reason != "STORAGE_ERROR" else 503)
    actor, _ = investigation(db, principal, case_id, write=True)
    record = lookup(db, case_id, evidence_id)
    if record.preservation != "PENDING":
        return EvidenceView.model_validate(record)
    if folder.exists() and not recovery:
        raise HTTPException(409)
    if not folder.exists():
        # Publishers serialize on the case guard and identifiers are unique in PostgreSQL.
        if not staging.is_dir():
            raise HTTPException(503)
        os.rename(staging, folder)
    flush_directory(root)
    record.preservation = "PRESERVED"
    record.integrity = "VERIFIED"
    append(
        db,
        case_id,
        actor.id,
        "EVIDENCE_PRESERVED",
        {
            "request_id": str(request_id),
            "sha256": record.sha256,
            "media_sha256": record.media_sha256,
        },
        evidence_id=record.id,
    )
    db.commit()
    return EvidenceView.model_validate(record)


def verify(
    db: Session,
    principal: Principal,
    case_id: UUID,
    evidence_id: UUID,
    root: Path,
    request_id: UUID,
) -> Verification:
    investigation(db, principal, case_id, write=False)
    record = lookup(db, case_id, evidence_id)
    if record.preservation != "PRESERVED":
        raise HTTPException(409)
    expected = expected_parts(db, record)
    db.commit()
    try:
        result, reason, hashes = compare(record, expected, directory(root, record.storage_id))
    except InvalidIntake:
        result, reason, hashes = "FAILED", "UNSAFE_STORAGE_PATH", None
    except OSError:
        result, reason, hashes = "UNAVAILABLE", "STORAGE_ERROR", None
    actor, _ = investigation(db, principal, case_id, write=True)
    db.refresh(record)
    verification = EvidenceVerification(
        evidence_id=evidence_id,
        actor_id=actor.id,
        occurred_at=now_utc(),
        expected_md5=record.md5,
        expected_sha256=record.sha256,
        calculated_md5=hashes.md5 if hashes else None,
        calculated_sha256=hashes.sha256 if hashes else None,
        result=result,
        reason=reason,
    )
    db.add(verification)
    db.flush()
    if record.integrity != "FAILED":
        record.integrity = result
    append(
        db,
        case_id,
        actor.id,
        "EVIDENCE_INTEGRITY_CHECKED",
        {
            "request_id": str(request_id),
            "result": result,
            "reason": reason,
            "verification_id": str(verification.id),
            "expected_sha256": record.sha256,
            "calculated_sha256": hashes.sha256 if hashes else None,
        },
        evidence_id=record.id,
    )
    db.commit()
    return Verification.model_validate(verification)


def require_analysis_integrity(record: Evidence) -> None:
    if record.preservation != "PRESERVED" or record.integrity != "VERIFIED":
        raise HTTPException(409)
