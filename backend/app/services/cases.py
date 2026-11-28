from uuid import UUID

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Case, CaseActivity, CaseMember, User
from app.models.case_history import CaseEvent
from app.models.common import CaseStatus, UserRole
from app.schemas.cases import CaseDetail, CaseMetadata, CaseSummary, Person
from app.security.cases import ASSIGNABLE, EDITABLE, TRANSITIONS, can_edit_case
from app.services.authentication import audit, now_utc
from app.services.custody import append


def member_lookup(case_id: UUID, user_id: UUID):
    return select(CaseMember).where(
        CaseMember.case_id == case_id,
        CaseMember.user_id == user_id,
        CaseMember.revoked_at.is_(None),
    )


def eligible_people(case: Case, role: UserRole):
    return (
        select(User)
        .join(CaseMember, CaseMember.user_id == User.id)
        .where(
            CaseMember.case_id == case.id,
            CaseMember.revoked_at.is_(None),
            User.is_active.is_(True),
            User.role == role,
        )
    )


def lead_for(db: Session, case: Case) -> User | None:
    if case.lead_investigator_id is None:
        return None
    return db.scalar(
        eligible_people(case, UserRole.INVESTIGATOR).where(User.id == case.lead_investigator_id)
    )


def summary(db: Session, case: Case) -> CaseSummary:
    lead = lead_for(db, case)
    return CaseSummary(
        id=case.id,
        case_number=case.case_number,
        title=case.title,
        status=case.status,
        priority=case.priority,
        classification=case.classification,
        created_at=case.created_at,
        updated_at=case.updated_at,
        lead_investigator=Person.model_validate(lead) if lead else None,
    )


def available_transitions(db: Session, actor: User, case: Case) -> list[CaseStatus]:
    allowed = TRANSITIONS.get((actor.role, case.status), ())
    if actor.role == UserRole.ADMINISTRATOR or not allowed:
        return list(allowed)
    if lead_for(db, case) is None:
        return [CaseStatus.UNDER_ANALYSIS] if case.status == CaseStatus.UNDER_REVIEW else []
    if (
        case.status == CaseStatus.UNDER_ANALYSIS
        and db.scalar(eligible_people(case, UserRole.REVIEWER).limit(1)) is None
    ):
        return []
    return list(allowed)


def detail(db: Session, actor: User, case: Case) -> CaseMetadata | CaseDetail:
    fields = dict(
        **summary(db, case).model_dump(),
        version=case.version,
        closed_at=case.closed_at,
        archived_at=case.archived_at,
        can_edit=can_edit_case(actor, case),
        can_manage_members=actor.role == UserRole.ADMINISTRATOR and case.status in EDITABLE,
        transitions=available_transitions(db, actor, case),
    )
    if actor.role == UserRole.ADMINISTRATOR:
        return CaseMetadata(**fields)
    description = db.scalar(select(Case.description).where(Case.id == case.id))
    return CaseDetail(**fields, description=description, can_add_note=case.status in EDITABLE)


def log_case(
    db: Session,
    case: Case,
    actor: User,
    kind: CaseEvent,
    request_id: UUID,
    *,
    target: UUID | None = None,
    previous: CaseStatus | None = None,
    reason: str | None = None,
    subject: UUID | None = None,
) -> None:
    db.add(
        CaseActivity(
            case_id=case.id,
            actor_id=actor.id,
            event_type=kind.value,
            target_user_id=target,
            from_status=previous,
            to_status=case.status if previous else None,
            reason=reason,
            occurred_at=now_utc(),
        )
    )
    append(
        db,
        case.id,
        actor.id,
        kind.value,
        {
            "request_id": str(request_id),
            "target_user_id": str(target) if target else None,
            "subject_id": str(subject) if subject else None,
            "from_status": previous,
            "to_status": case.status if previous else None,
        },
    )
    security_event = {
        CaseEvent.CREATED: "CASE_CREATED",
        CaseEvent.UPDATED: "CASE_UPDATED",
        CaseEvent.ASSIGNED: "CASE_ACCESS_GRANTED",
        CaseEvent.REVOKED: "CASE_ACCESS_REVOKED",
        CaseEvent.LEAD: "CASE_UPDATED",
    }.get(kind)
    if previous:
        security_event = "CASE_STATUS_CHANGED"
    if security_event:
        audit(db, security_event, request_id, actor=actor.id, target_type="CASE", target=case.id)


def touch(case: Case) -> None:
    case.version += 1
    case.updated_at = now_utc()


def check_version(case: Case, version: int) -> None:
    if case.version != version:
        raise HTTPException(409)


def assign(
    db: Session,
    case: Case,
    actor: User,
    user_id: UUID,
    request_id: UUID,
    *,
    investigator_only: bool = False,
) -> CaseMember:
    user = db.get(User, user_id, populate_existing=True)
    roles = (UserRole.INVESTIGATOR,) if investigator_only else ASSIGNABLE
    if user is None or not user.is_active or user.role not in roles:
        raise HTTPException(422)
    if db.scalar(member_lookup(case.id, user_id)) is not None:
        raise HTTPException(409)
    membership = CaseMember(
        case_id=case.id, user_id=user_id, assigned_by=actor.id, assigned_at=now_utc()
    )
    db.add(membership)
    log_case(db, case, actor, CaseEvent.ASSIGNED, request_id, target=user_id)
    db.flush()
    return membership


def revoke(
    db: Session,
    case: Case,
    membership: CaseMember,
    actor: User,
    request_id: UUID,
) -> None:
    membership.revoked_at = now_utc()
    membership.revoked_by = actor.id
    log_case(db, case, actor, CaseEvent.REVOKED, request_id, target=membership.user_id)
    if case.lead_investigator_id == membership.user_id:
        case.lead_investigator_id = None
        log_case(db, case, actor, CaseEvent.LEAD, request_id)
    touch(case)


def invalidate_assignments(db: Session, actor: User, target: User, request_id: UUID) -> None:
    """Called within the same exclusive transaction as role or activation changes."""
    records = db.execute(
        select(Case, CaseMember)
        .join(CaseMember, CaseMember.case_id == Case.id)
        .where(CaseMember.user_id == target.id, CaseMember.revoked_at.is_(None))
    )
    processed = set()
    for case, membership in records:
        revoke(db, case, membership, actor, request_id)
        processed.add(case.id)
    # Clear any lead reference left by data predating the case service.
    for case in db.scalars(select(Case).where(Case.lead_investigator_id == target.id)):
        if case.id not in processed:
            case.lead_investigator_id = None
            touch(case)
            log_case(db, case, actor, CaseEvent.LEAD, request_id)
