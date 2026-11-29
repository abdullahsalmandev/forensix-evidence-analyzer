from collections.abc import Sequence
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import func, or_, select
from sqlalchemy.orm import joinedload, load_only

from app.models import Case, CaseActivity, CaseMember, CaseNote, NoteRevision, User
from app.models.analysis import AnalysisJob
from app.models.case_history import CaseEvent
from app.models.cases import case_number_sequence
from app.models.common import CaseStatus, Classification, Priority, UserRole
from app.models.evidence import Evidence
from app.schemas.cases import (
    Activity,
    ActivityDetail,
    CaseCreate,
    CaseDetail,
    CaseEdit,
    CaseMetadata,
    CaseSummary,
    DashboardSummary,
    LeadInput,
    MemberInput,
    Membership,
    Note,
    NoteEdit,
    NoteInput,
    Page,
    Person,
    Revision,
    TransitionInput,
    WorkflowSummary,
)
from app.security.browser import require_csrf
from app.security.cases import (
    ASSIGNABLE,
    EDITABLE,
    TRANSITIONS,
    authorized_case,
    can_edit_case,
    guard_case_session,
    require_admin,
    require_editable,
    visible_cases,
)
from app.security.dependencies import Database, Unrestricted
from app.services.authentication import now_utc
from app.services.cases import (
    assign,
    available_transitions,
    check_version,
    detail,
    lead_for,
    log_case,
    revoke,
    summary,
    touch,
)
from app.services.workflow import workflow_summary

router = APIRouter(prefix="/cases", tags=["Cases"])
dashboard_router = APIRouter(prefix="/dashboard", tags=["Dashboard"])
CSRF = [Depends(require_csrf)]
PageNumber = Annotated[int, Query(ge=1, le=10000)]
PageSize = Annotated[int, Query(ge=1, le=100)]


def read_actor(db: Database, principal: Unrestricted) -> User:
    return guard_case_session(db, principal, write=False)


def write_actor(db: Database, principal: Unrestricted) -> User:
    return guard_case_session(db, principal, write=True)


Reader = Annotated[User, Depends(read_actor)]
Writer = Annotated[User, Depends(write_actor)]


def correlated(request: Request) -> UUID:
    return UUID(request.state.request_id)


def count_rows(db: Database, query) -> int:
    return db.scalar(select(func.count()).select_from(query.order_by(None).subquery())) or 0


def paginate(db: Database, query, page: int, size: int) -> Sequence:
    return db.scalars(query.offset((page - 1) * size).limit(size)).all()


@router.get("")
def case_list(
    db: Database,
    actor: Reader,
    page: PageNumber = 1,
    page_size: PageSize = 20,
    search: Annotated[str, Query(max_length=160)] = "",
    status: CaseStatus | None = None,
    priority: Priority | None = None,
    classification: Classification | None = None,
    sort: Literal["updated", "created", "number", "title"] = "updated",
    direction: Literal["asc", "desc"] = "desc",
) -> Page[CaseSummary]:
    query = visible_cases(actor)
    if search.strip():
        value = search.strip().lower()
        query = query.where(
            or_(
                func.lower(Case.case_number).contains(value, autoescape=True),
                func.lower(Case.title).contains(value, autoescape=True),
            )
        )
    for column, value in (
        (Case.status, status),
        (Case.priority, priority),
        (Case.classification, classification),
    ):
        if value is not None:
            query = query.where(column == value)
    total = count_rows(db, query.with_only_columns(Case.id))
    column = {
        "updated": Case.updated_at,
        "created": Case.created_at,
        "number": Case.case_number,
        "title": func.lower(Case.title),
    }[sort]
    ordering = column.desc() if direction == "desc" else column.asc()
    items = [
        summary(db, case)
        for case in paginate(db, query.order_by(ordering, Case.id), page, page_size)
    ]
    return Page(items=items, total=total, page=page, page_size=page_size)


@dashboard_router.get("/summary")
def dashboard(db: Database, actor: Reader) -> DashboardSummary:
    query = visible_cases(actor)
    scope = query.with_only_columns(Case.status).subquery()
    counts = dict.fromkeys(CaseStatus, 0)
    for state, count in db.execute(select(scope.c.status, func.count()).group_by(scope.c.status)):
        counts[state] = count
    recent = db.scalars(query.order_by(Case.updated_at.desc(), Case.id).limit(5))
    evidence_count = evidence_size = 0
    analysis_counts = dict.fromkeys(
        ("QUEUED", "RUNNING", "COMPLETED", "PARTIAL", "FAILED", "CANCELLED"), 0
    )
    if actor.role in ASSIGNABLE:
        evidence_count, evidence_size = db.execute(
            select(func.count(), func.coalesce(func.sum(Evidence.size), 0)).where(
                Evidence.case_id.in_(query.with_only_columns(Case.id)),
                Evidence.preservation == "PRESERVED",
            )
        ).one()
        for state, count in db.execute(
            select(AnalysisJob.state, func.count())
            .where(
                AnalysisJob.case_id.in_(query.with_only_columns(Case.id)),
                AnalysisJob.kind != "REPORT_GENERATE",
            )
            .group_by(AnalysisJob.state)
        ):
            analysis_counts[state] = count
    return DashboardSummary(
        total=sum(counts.values()),
        counts=counts,
        recent=[summary(db, case) for case in recent],
        evidence_count=evidence_count,
        evidence_size=evidence_size,
        analysis_counts=analysis_counts,
        workflow=workflow_summary(db, query.with_only_columns(Case.id))
        if actor.role in ASSIGNABLE
        else None,
    )


@router.get("/{case_id}/workflow-summary")
def case_workflow(case_id: UUID, db: Database, actor: Reader) -> WorkflowSummary:
    authorized_case(db, actor, case_id, content=True)
    return workflow_summary(db, select(Case.id).where(Case.id == case_id))


@router.get("/eligible-members")
def eligible_members(
    db: Database,
    actor: Reader,
    page: PageNumber = 1,
    page_size: PageSize = 25,
    search: Annotated[str, Query(max_length=160)] = "",
    role: UserRole | None = None,
    case_id: UUID | None = None,
) -> Page[Person]:
    require_admin(actor)
    query = select(User).where(User.is_active.is_(True), User.role.in_(ASSIGNABLE))
    if case_id is not None:
        authorized_case(db, actor, case_id)
        query = query.join(CaseMember, CaseMember.user_id == User.id).where(
            CaseMember.case_id == case_id, CaseMember.revoked_at.is_(None)
        )
    if role is not None:
        query = query.where(User.role == role)
    if search.strip():
        term = search.strip().lower()
        query = query.where(
            or_(
                func.lower(User.username).contains(term, autoescape=True),
                func.lower(User.display_name).contains(term, autoescape=True),
            )
        )
    rows = paginate(db, query.order_by(func.lower(User.display_name), User.id), page, page_size)
    return Page(
        items=[Person.model_validate(user) for user in rows],
        total=count_rows(db, query.with_only_columns(User.id)),
        page=page,
        page_size=page_size,
    )


@router.post("", status_code=201, dependencies=CSRF)
def create_case(
    payload: CaseCreate,
    db: Database,
    actor: Writer,
    request: Request,
) -> CaseMetadata | CaseDetail:
    if actor.role == UserRole.REVIEWER:
        raise HTTPException(403)
    lead = payload.lead_investigator_id
    if actor.role == UserRole.INVESTIGATOR:
        if lead is not None and lead != actor.id:
            raise HTTPException(403)
        lead = actor.id
    now = now_utc()
    number = db.scalar(select(case_number_sequence.next_value()))
    case = Case(
        case_number=f"FX-{now.year}-{number:04d}",
        title=payload.title,
        description=payload.description or None,
        priority=payload.priority,
        classification=payload.classification,
        status=CaseStatus.OPEN,
        created_by=actor.id,
        created_at=now,
        updated_at=now,
    )
    db.add(case)
    db.flush()
    request_id = correlated(request)
    log_case(db, case, actor, CaseEvent.CREATED, request_id)
    if lead is not None:
        assign(db, case, actor, lead, request_id, investigator_only=True)
        case.lead_investigator_id = lead
        case.updated_at = now_utc()
        log_case(db, case, actor, CaseEvent.LEAD, request_id, target=lead)
    db.flush()
    result = detail(db, actor, case)
    db.commit()
    return result


@router.get("/{case_id}")
def read_case(case_id: UUID, db: Database, actor: Reader) -> CaseMetadata | CaseDetail:
    return detail(db, actor, authorized_case(db, actor, case_id))


@router.patch("/{case_id}", dependencies=CSRF)
def update_case(
    case_id: UUID,
    payload: CaseEdit,
    db: Database,
    actor: Writer,
    request: Request,
) -> CaseMetadata | CaseDetail:
    case = authorized_case(db, actor, case_id)
    if actor.role == UserRole.REVIEWER:
        raise HTTPException(403)
    if not can_edit_case(actor, case):
        raise HTTPException(409)
    check_version(case, payload.version)
    values = payload.model_dump(exclude_unset=True, exclude={"version"})
    if actor.role == UserRole.ADMINISTRATOR and "description" in values:
        raise HTTPException(403)
    for field, value in values.items():
        setattr(case, field, value)
    touch(case)
    log_case(db, case, actor, CaseEvent.UPDATED, correlated(request))
    db.flush()
    result = detail(db, actor, case)
    db.commit()
    return result


@router.get("/{case_id}/members")
def list_members(
    case_id: UUID,
    db: Database,
    actor: Reader,
    page: PageNumber = 1,
    page_size: PageSize = 20,
) -> Page[Membership]:
    case = authorized_case(db, actor, case_id)
    query = select(CaseMember).join(CaseMember.member).where(CaseMember.case_id == case.id)
    if actor.role != UserRole.ADMINISTRATOR:
        query = query.where(
            CaseMember.revoked_at.is_(None), User.is_active.is_(True), User.role.in_(ASSIGNABLE)
        )
    total = count_rows(db, query.with_only_columns(CaseMember.id))
    rows = paginate(
        db,
        query.options(joinedload(CaseMember.member)).order_by(
            CaseMember.assigned_at.desc(), CaseMember.id
        ),
        page,
        page_size,
    )
    return Page(
        items=[Membership.model_validate(row) for row in rows],
        total=total,
        page=page,
        page_size=page_size,
    )


@router.post("/{case_id}/members", status_code=201, dependencies=CSRF)
def add_member(
    case_id: UUID,
    payload: MemberInput,
    db: Database,
    actor: Writer,
    request: Request,
) -> Membership:
    case = authorized_case(db, actor, case_id)
    require_admin(actor)
    require_editable(case)
    member = assign(db, case, actor, payload.user_id, correlated(request))
    touch(case)
    result = Membership.model_validate(member)
    db.commit()
    return result


@router.post("/{case_id}/members/{membership_id}/revoke", dependencies=CSRF)
def revoke_member(
    case_id: UUID,
    membership_id: UUID,
    db: Database,
    actor: Writer,
    request: Request,
) -> Membership:
    case = authorized_case(db, actor, case_id)
    require_admin(actor)
    require_editable(case)
    member = db.scalar(
        select(CaseMember).where(CaseMember.case_id == case.id, CaseMember.id == membership_id)
    )
    if member is None:
        raise HTTPException(404)
    if member.revoked_at is not None:
        raise HTTPException(409)
    revoke(db, case, member, actor, correlated(request))
    result = Membership.model_validate(member)
    db.commit()
    return result


@router.put("/{case_id}/lead-investigator", dependencies=CSRF)
def replace_lead(
    case_id: UUID,
    payload: LeadInput,
    db: Database,
    actor: Writer,
    request: Request,
) -> CaseMetadata | CaseDetail:
    case = authorized_case(db, actor, case_id)
    require_admin(actor)
    require_editable(case)
    check_version(case, payload.version)
    if case.lead_investigator_id != payload.user_id:
        case.lead_investigator_id = payload.user_id
        if payload.user_id is not None and lead_for(db, case) is None:
            raise HTTPException(422)
        touch(case)
        log_case(db, case, actor, CaseEvent.LEAD, correlated(request), target=payload.user_id)
    result = detail(db, actor, case)
    db.commit()
    return result


@router.post("/{case_id}/transitions", dependencies=CSRF)
def transition(
    case_id: UUID,
    payload: TransitionInput,
    db: Database,
    actor: Writer,
    request: Request,
) -> CaseMetadata | CaseDetail:
    case = authorized_case(db, actor, case_id)
    check_version(case, payload.version)
    permitted = TRANSITIONS.get((actor.role, case.status), ())
    if payload.status not in permitted and any(
        payload.status in targets
        for (_, state), targets in TRANSITIONS.items()
        if state == case.status
    ):
        raise HTTPException(403)
    if payload.status not in available_transitions(db, actor, case):
        raise HTTPException(409)
    changes = {
        (CaseStatus.UNDER_REVIEW, CaseStatus.UNDER_ANALYSIS): CaseEvent.RETURNED,
        (CaseStatus.UNDER_REVIEW, CaseStatus.CLOSED): CaseEvent.CLOSED,
        (CaseStatus.CLOSED, CaseStatus.UNDER_ANALYSIS): CaseEvent.REOPENED,
        (CaseStatus.CLOSED, CaseStatus.ARCHIVED): CaseEvent.ARCHIVED,
    }
    previous = case.status
    kind = changes.get((previous, payload.status), CaseEvent.STATUS)
    if kind != CaseEvent.STATUS and payload.reason is None:
        raise HTTPException(422)
    case.status = payload.status
    now = now_utc()
    if case.status == CaseStatus.CLOSED:
        case.closed_at = now
    elif case.status == CaseStatus.ARCHIVED:
        case.archived_at = now
    elif previous == CaseStatus.CLOSED:
        case.closed_at = None
    touch(case)
    log_case(db, case, actor, kind, correlated(request), previous=previous, reason=payload.reason)
    result = detail(db, actor, case)
    db.commit()
    return result


def note_for(db: Database, case: Case, note_id: UUID) -> CaseNote:
    note = db.scalar(select(CaseNote).where(CaseNote.case_id == case.id, CaseNote.id == note_id))
    if note is None:
        raise HTTPException(404)
    return note


def note_view(note: CaseNote, case: Case, actor: User) -> Note:
    return Note(
        id=note.id,
        author=Person.model_validate(note.author),
        content=note.content,
        created_at=note.created_at,
        updated_at=note.updated_at,
        revision=note.revision,
        can_edit=case.status in EDITABLE and note.author_id == actor.id,
    )


@router.get("/{case_id}/notes")
def list_notes(
    case_id: UUID,
    db: Database,
    actor: Reader,
    page: PageNumber = 1,
    page_size: PageSize = 20,
) -> Page[Note]:
    case = authorized_case(db, actor, case_id, content=True)
    query = select(CaseNote).where(CaseNote.case_id == case.id)
    rows = paginate(
        db,
        query.options(joinedload(CaseNote.author)).order_by(
            CaseNote.created_at.desc(), CaseNote.id
        ),
        page,
        page_size,
    )
    return Page(
        items=[note_view(row, case, actor) for row in rows],
        total=count_rows(db, query.with_only_columns(CaseNote.id)),
        page=page,
        page_size=page_size,
    )


@router.post("/{case_id}/notes", status_code=201, dependencies=CSRF)
def add_note(
    case_id: UUID,
    payload: NoteInput,
    db: Database,
    actor: Writer,
    request: Request,
) -> Note:
    case = authorized_case(db, actor, case_id, content=True)
    require_editable(case)
    now = now_utc()
    note = CaseNote(
        case_id=case.id, author_id=actor.id, content=payload.content, created_at=now, updated_at=now
    )
    db.add(note)
    db.flush()
    log_case(db, case, actor, CaseEvent.NOTE_CREATED, correlated(request), subject=note.id)
    db.flush()
    result = note_view(note, case, actor)
    db.commit()
    return result


@router.get("/{case_id}/notes/{note_id}")
def read_note(case_id: UUID, note_id: UUID, db: Database, actor: Reader) -> Note:
    case = authorized_case(db, actor, case_id, content=True)
    return note_view(note_for(db, case, note_id), case, actor)


@router.patch("/{case_id}/notes/{note_id}", dependencies=CSRF)
def edit_note(
    case_id: UUID,
    note_id: UUID,
    payload: NoteEdit,
    db: Database,
    actor: Writer,
    request: Request,
) -> Note:
    case = authorized_case(db, actor, case_id, content=True)
    note = note_for(db, case, note_id)
    if note.author_id != actor.id:
        raise HTTPException(403)
    require_editable(case)
    if payload.revision != note.revision:
        raise HTTPException(409)
    if note.content != payload.content:
        now = now_utc()
        db.add(
            NoteRevision(
                note_id=note.id,
                changed_by=actor.id,
                revision=note.revision,
                content=note.content,
                saved_at=note.updated_at,
                replaced_at=now,
            )
        )
        note.content = payload.content
        note.revision += 1
        note.updated_at = now
        log_case(db, case, actor, CaseEvent.NOTE_UPDATED, correlated(request), subject=note.id)
    result = note_view(note, case, actor)
    db.commit()
    return result


@router.get("/{case_id}/notes/{note_id}/revisions")
def revisions(
    case_id: UUID,
    note_id: UUID,
    db: Database,
    actor: Reader,
    page: PageNumber = 1,
    page_size: PageSize = 20,
) -> Page[Revision]:
    case = authorized_case(db, actor, case_id, content=True)
    note = note_for(db, case, note_id)
    query = select(NoteRevision).where(NoteRevision.note_id == note.id)
    rows = paginate(db, query.order_by(NoteRevision.revision.desc()), page, page_size)
    return Page(
        items=[
            Revision(
                revision=row.revision,
                content=row.content,
                saved_at=row.saved_at,
                replaced_at=row.replaced_at,
                changed_by=Person.model_validate(db.get(User, row.changed_by)),
            )
            for row in rows
        ],
        total=count_rows(db, query.with_only_columns(NoteRevision.id)),
        page=page,
        page_size=page_size,
    )


@router.get("/{case_id}/activity")
def activity(
    case_id: UUID,
    db: Database,
    actor: Reader,
    page: PageNumber = 1,
    page_size: PageSize = 20,
) -> Page[Activity | ActivityDetail]:
    case = authorized_case(db, actor, case_id)
    is_admin = actor.role == UserRole.ADMINISTRATOR
    query = select(CaseActivity).where(CaseActivity.case_id == case.id)
    if is_admin:
        query = query.where(
            CaseActivity.event_type.not_in((CaseEvent.NOTE_CREATED, CaseEvent.NOTE_UPDATED))
        ).options(
            load_only(
                CaseActivity.id,
                CaseActivity.actor_id,
                CaseActivity.target_user_id,
                CaseActivity.event_type,
                CaseActivity.occurred_at,
                CaseActivity.from_status,
                CaseActivity.to_status,
                raiseload=True,
            )
        )
    total = count_rows(db, query.with_only_columns(CaseActivity.id))
    rows = paginate(
        db, query.order_by(CaseActivity.occurred_at.desc(), CaseActivity.id), page, page_size
    )
    items = []
    for row in rows:
        target = db.get(User, row.target_user_id) if row.target_user_id else None
        fields = dict(
            id=row.id,
            actor=Person.model_validate(db.get(User, row.actor_id)),
            target_user=Person.model_validate(target) if target else None,
            event_type=row.event_type,
            occurred_at=row.occurred_at,
            from_status=row.from_status,
            to_status=row.to_status,
        )
        items.append(
            Activity(**fields) if is_admin else ActivityDetail(**fields, reason=row.reason)
        )
    return Page(items=items, total=total, page=page, page_size=page_size)
