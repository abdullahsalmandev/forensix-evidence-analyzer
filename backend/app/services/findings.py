from uuid import UUID

from fastapi import HTTPException
from sqlalchemy.orm import Session

from app.models import Case, User
from app.models.analysis import AnalysisJob
from app.models.common import UserRole
from app.models.evidence import Evidence
from app.models.reporting import Finding, FindingRevision
from app.repositories.findings import findings, reference_query
from app.repositories.investigation import timeline_rows
from app.schemas.findings import (
    FindingInput,
    FindingView,
    ReferenceInput,
    ReferenceView,
    ReviewInput,
)
from app.security.cases import EDITABLE, can_edit_case
from app.services.authentication import now_utc
from app.services.custody import append
from app.services.evidence import lookup

REVIEW_ACTIONS = {
    "CONFIRM": "CONFIRMED",
    "DISMISS": "DISMISSED",
    "RETURN": "OPEN",
    "COMMENT": "UNDER_REVIEW",
}


def validate_text(*values: str) -> None:
    if any("\x00" in value for value in values):
        raise HTTPException(422)


def get_finding(db: Session, case_id: UUID, identity: UUID) -> Finding:
    row = db.scalar(findings(case_id).where(Finding.id == identity))
    if row is None:
        raise HTTPException(404)
    return row


def evidence_warning(evidence: Evidence) -> str | None:
    if evidence.integrity != "VERIFIED" or evidence.preservation != "PRESERVED":
        return "EVIDENCE_INTEGRITY_UNVERIFIED"
    return None


def resolve(db: Session, case_id: UUID, request: ReferenceInput) -> ReferenceView:
    source = request.source
    info = request.model_dump()
    if source == "TIMELINE":
        if not request.event_type:
            raise HTTPException(422)
        from sqlalchemy import select

        for view in ("HISTORICAL", "UNCERTAIN", "INVESTIGATION"):
            rows = timeline_rows(case_id, view)
            row = (
                db.execute(
                    select(rows)
                    .where(
                        rows.c.source_id == request.id,
                        rows.c.event_type == request.event_type,
                    )
                    .limit(1)
                )
                .mappings()
                .one_or_none()
            )
            if row is not None:
                job = db.get(AnalysisJob, row["job_id"])
                evidence = lookup(db, case_id, row["evidence_id"])
                return ReferenceView(
                    **info,
                    label=f"{row['event_type']} · {row['description']}"[:300],
                    evidence_id=evidence.id,
                    job_id=job.id,
                    volume_id=row["volume_id"],
                    attempt=job.attempts,
                    category=row["category"],
                    warning=evidence_warning(evidence)
                    or ("PARTIAL_ANALYSIS" if job.state == "PARTIAL" else None),
                )
        raise HTTPException(404)
    if request.event_type is not None:
        raise HTTPException(422)
    if source == "EVIDENCE":
        evidence = lookup(db, case_id, request.id)
        return ReferenceView(
            **info,
            label=evidence.name,
            evidence_id=evidence.id,
            warning=evidence_warning(evidence),
        )
    record = db.execute(reference_query(case_id, source, request.id)).one_or_none()
    if record is None:
        raise HTTPException(404)
    row, job = record
    evidence = lookup(db, case_id, job.evidence_id)
    return ReferenceView(
        **info,
        label=(row.description if source == "ARTIFACT" else row.name)[:300],
        evidence_id=evidence.id,
        job_id=job.id,
        volume_id=row.volume_id,
        attempt=job.attempts,
        category=job.kind,
        warning=evidence_warning(evidence)
        or ("PARTIAL_ANALYSIS" if job.state == "PARTIAL" else None),
    )


def view(db: Session, finding: Finding) -> FindingView:
    result = FindingView.model_validate(finding)
    for ref in result.references:
        evidence = db.get(Evidence, ref.evidence_id)
        if evidence is None or evidence.case_id != finding.case_id:
            ref.warning = "SOURCE_UNAVAILABLE"
        elif warning := evidence_warning(evidence):
            ref.warning = warning
        elif ref.job_id:
            job = db.get(AnalysisJob, ref.job_id)
            if job is None or job.case_id != finding.case_id or job.attempts != ref.attempt:
                ref.warning = "SOURCE_VERSION_UNAVAILABLE"
    return result


def record_revision(
    db: Session,
    row: Finding,
    actor: User,
    action: str,
    comment: str | None = None,
) -> FindingView:
    db.flush()
    result = FindingView.model_validate(row)
    db.add(
        FindingRevision(
            finding_id=row.id,
            revision=row.revision,
            actor_id=actor.id,
            occurred_at=row.updated_at,
            action=action,
            comment=comment,
            snapshot=result.model_dump(mode="json"),
        )
    )
    append(
        db,
        row.case_id,
        actor.id,
        f"FINDING_{action}",
        {
            "finding_id": str(row.id),
            "revision": row.revision,
            "status": row.status,
        },
    )
    current = view(db, row)
    db.commit()
    return current


def allow_edit(case: Case, actor: User, row: Finding | None = None) -> None:
    if actor.role != UserRole.INVESTIGATOR or row is not None and row.author_id != actor.id:
        raise HTTPException(403)
    if not can_edit_case(actor, case) or row is not None and row.status != "OPEN":
        raise HTTPException(409)


def edit(
    db: Session,
    case: Case,
    actor: User,
    payload: FindingInput,
    row: Finding | None = None,
) -> FindingView:
    allow_edit(case, actor, row)
    validate_text(payload.title, payload.observation, payload.interpretation)
    if len({(ref.source, ref.id, ref.event_type) for ref in payload.references}) != len(
        payload.references
    ):
        raise HTTPException(422)
    existing = {
        (item["source"], item["id"], item.get("event_type")): item
        for item in (row.references if row is not None else [])
    }
    facts = []
    for ref in payload.references:
        retained = existing.get((ref.source, str(ref.id), ref.event_type))
        facts.append(retained if retained else resolve(db, case.id, ref).model_dump(mode="json"))
    stamp = now_utc()
    action = "CREATED" if row is None else "EDITED"
    if row is None:
        row = Finding(
            case_id=case.id, author_id=actor.id, status="OPEN", created_at=stamp, revision=0
        )
        db.add(row)
    row.title, row.observation, row.interpretation = (
        payload.title,
        payload.observation,
        payload.interpretation,
    )
    row.severity = payload.severity
    row.references = facts
    row.revision += 1
    row.updated_at = stamp
    return record_revision(db, row, actor, action)


def attach(
    db: Session,
    case: Case,
    actor: User,
    row: Finding,
    source: ReferenceInput,
) -> FindingView:
    allow_edit(case, actor, row)
    fact = resolve(db, case.id, source)
    if len(row.references) >= 24 or any(
        item["source"] == source.source
        and item["id"] == str(source.id)
        and item.get("event_type") == source.event_type
        for item in row.references
    ):
        raise HTTPException(409)
    row.references = [*row.references, fact.model_dump(mode="json")]
    row.revision += 1
    row.updated_at = now_utc()
    return record_revision(db, row, actor, "SOURCE_ATTACHED")


def review(
    db: Session,
    case: Case,
    actor: User,
    row: Finding,
    request: ReviewInput,
) -> FindingView:
    validate_text(request.comment or "")
    if request.action == "SUBMIT":
        allow_edit(case, actor, row)
        row.status = "UNDER_REVIEW"
    else:
        if actor.role != UserRole.REVIEWER:
            raise HTTPException(403)
        if case.status not in EDITABLE or row.status != "UNDER_REVIEW":
            raise HTTPException(409)
        if not request.comment:
            raise HTTPException(422)
        row.status = REVIEW_ACTIONS[request.action]
    row.revision += 1
    row.updated_at = now_utc()
    return record_revision(db, row, actor, request.action, request.comment)
