from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, HTTPException, Query
from sqlalchemy import func, or_, select

from app.api.v1.cases import CSRF, PageNumber, PageSize, Reader, Writer, count_rows, paginate
from app.models.reporting import Finding, FindingRevision
from app.repositories.findings import findings
from app.schemas.cases import Page
from app.schemas.findings import (
    AttachReference,
    FindingEdit,
    FindingInput,
    FindingView,
    ReferenceInput,
    ReferenceView,
    ReviewInput,
    RevisionView,
    Severity,
    Status,
)
from app.security.cases import authorized_case
from app.security.dependencies import Database
from app.services.findings import attach, edit, get_finding, resolve, review, validate_text, view

router = APIRouter(prefix="/cases/{case_id}/findings", tags=["Findings"])


@router.get("")
def listing(
    case_id: UUID,
    db: Database,
    actor: Reader,
    page: PageNumber = 1,
    page_size: PageSize = 20,
    status: Status | None = None,
    severity: Severity | None = None,
    query: Annotated[str, Query(max_length=160)] = "",
) -> Page[FindingView]:
    authorized_case(db, actor, case_id, content=True)
    validate_text(query)
    stmt = findings(case_id)
    if status:
        stmt = stmt.where(Finding.status == status)
    if severity:
        stmt = stmt.where(Finding.severity == severity)
    if query:
        stmt = stmt.where(
            or_(
                Finding.title.icontains(query, autoescape=True),
                Finding.observation.icontains(query, autoescape=True),
            )
        )
    return Page(
        items=[
            view(db, row)
            for row in paginate(
                db,
                stmt.order_by(Finding.updated_at.desc(), Finding.id),
                page,
                page_size,
            )
        ],
        total=count_rows(db, stmt.with_only_columns(Finding.id)),
        page=page,
        page_size=page_size,
    )


@router.get("/summary")
def summary(case_id: UUID, db: Database, actor: Reader) -> dict[str, dict[str, int]]:
    authorized_case(db, actor, case_id, content=True)
    return {
        name: dict(
            db.execute(
                findings(case_id).with_only_columns(column, func.count()).group_by(column)
            ).all()
        )
        for name, column in (("severity", Finding.severity), ("status", Finding.status))
    }


@router.post("/resolve", dependencies=CSRF)
def resolve_reference(
    case_id: UUID, db: Database, actor: Reader, payload: ReferenceInput
) -> ReferenceView:
    authorized_case(db, actor, case_id, content=True)
    return resolve(db, case_id, payload)


@router.post("", status_code=201, dependencies=CSRF)
def create(case_id: UUID, db: Database, actor: Writer, payload: FindingInput) -> FindingView:
    return edit(db, authorized_case(db, actor, case_id, content=True), actor, payload)


@router.get("/{finding_id}")
def detail(case_id: UUID, finding_id: UUID, db: Database, actor: Reader) -> FindingView:
    authorized_case(db, actor, case_id, content=True)
    return view(db, get_finding(db, case_id, finding_id))


def optimistic(db: Database, case_id: UUID, finding_id: UUID, revision: int) -> Finding:
    row = get_finding(db, case_id, finding_id)
    if row.revision != revision:
        raise HTTPException(409)
    return row


@router.put("/{finding_id}", dependencies=CSRF)
def update(
    case_id: UUID, finding_id: UUID, db: Database, actor: Writer, payload: FindingEdit
) -> FindingView:
    case = authorized_case(db, actor, case_id, content=True)
    return edit(db, case, actor, payload, optimistic(db, case_id, finding_id, payload.revision))


@router.post("/{finding_id}/references", dependencies=CSRF)
def add_reference(
    case_id: UUID,
    finding_id: UUID,
    db: Database,
    actor: Writer,
    payload: AttachReference,
) -> FindingView:
    case = authorized_case(db, actor, case_id, content=True)
    return attach(
        db, case, actor, optimistic(db, case_id, finding_id, payload.revision), payload.reference
    )


@router.post("/{finding_id}/review", dependencies=CSRF)
def change_state(
    case_id: UUID,
    finding_id: UUID,
    db: Database,
    actor: Writer,
    payload: ReviewInput,
) -> FindingView:
    case = authorized_case(db, actor, case_id, content=True)
    return review(db, case, actor, optimistic(db, case_id, finding_id, payload.revision), payload)


@router.get("/{finding_id}/revisions")
def history(
    case_id: UUID,
    finding_id: UUID,
    db: Database,
    actor: Reader,
    page: PageNumber = 1,
    page_size: PageSize = 20,
) -> Page[RevisionView]:
    authorized_case(db, actor, case_id, content=True)
    get_finding(db, case_id, finding_id)
    stmt = select(FindingRevision).where(FindingRevision.finding_id == finding_id)
    rows = paginate(db, stmt.order_by(FindingRevision.revision.desc()), page, page_size)
    return Page(
        items=[RevisionView.model_validate(row) for row in rows],
        total=count_rows(db, stmt),
        page=page,
        page_size=page_size,
    )
