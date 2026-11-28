from uuid import UUID

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.models.evidence import CustodyCheckpoint, CustodyEntry, Evidence, EvidenceComponent


def lock_chain(db: Session, case_id: UUID) -> None:
    db.execute(
        text("SELECT pg_advisory_xact_lock(189472032, hashtext(CAST(:case_id AS text)))"),
        {"case_id": str(case_id)},
    )


def entries(case_id: UUID):
    return select(CustodyEntry).where(CustodyEntry.case_id == case_id)


def checkpoints(case_id: UUID):
    return select(CustodyCheckpoint).where(CustodyCheckpoint.case_id == case_id)


def inventory(case_id: UUID):
    return select(Evidence).where(Evidence.case_id == case_id)


def components(evidence_id: UUID):
    return (
        select(EvidenceComponent)
        .where(EvidenceComponent.evidence_id == evidence_id)
        .order_by(EvidenceComponent.position)
    )
