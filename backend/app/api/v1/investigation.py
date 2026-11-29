from uuid import UUID

from fastapi import APIRouter, HTTPException, Query
from sqlalchemy import func

from app.api.v1.cases import CSRF, PageNumber, PageSize, Reader, count_rows
from app.models.analysis import AnalysisJob
from app.models.investigation import InvestigationRecord
from app.repositories.investigation import available_records, derivatives
from app.schemas.analysis import JobView
from app.schemas.cases import Page
from app.schemas.investigation import (
    ArtifactRequest,
    DerivedChoice,
    LookupRequest,
    LookupRow,
    RecordView,
    SearchRequest,
    TimelinePage,
    TimelineRequest,
)
from app.security.cases import authorized_case
from app.security.dependencies import Database, Unrestricted
from app.services.evidence import investigation, lookup, require_analysis_integrity
from app.services.investigation import begin, lookup_results, record_query, timeline

router = APIRouter(prefix="/cases/{case_id}/investigation", tags=["Digital investigation"])


@router.post("/evidence/{evidence_id}/artifacts", status_code=202, dependencies=CSRF)
def extract(
    case_id: UUID,
    evidence_id: UUID,
    payload: ArtifactRequest,
    db: Database,
    principal: Unrestricted,
) -> JobView:
    actor, _ = investigation(db, principal, case_id, write=True, intake=True)
    return begin(db, case_id, evidence_id, actor, payload)


@router.post("/evidence/{evidence_id}/search", status_code=202, dependencies=CSRF)
def search_content(
    case_id: UUID,
    evidence_id: UUID,
    payload: SearchRequest,
    db: Database,
    principal: Unrestricted,
) -> JobView:
    actor, _ = investigation(db, principal, case_id, write=True, intake=True)
    return begin(db, case_id, evidence_id, actor, payload)


@router.post("/lookup", dependencies=CSRF)
def search_lookup(
    case_id: UUID, payload: LookupRequest, db: Database, actor: Reader
) -> Page[LookupRow]:
    authorized_case(db, actor, case_id, content=True)
    return lookup_results(db, case_id, payload)


@router.post("/timeline", dependencies=CSRF)
def timeline_events(
    case_id: UUID, payload: TimelineRequest, db: Database, actor: Reader
) -> TimelinePage:
    authorized_case(db, actor, case_id, content=True)
    return timeline(db, case_id, payload)


@router.get("/records")
def records(
    case_id: UUID,
    db: Database,
    actor: Reader,
    evidence_id: UUID | None = None,
    job_id: UUID | None = None,
    category: str | None = None,
    keyword: str = Query(default="", max_length=160),
    page: PageNumber = 1,
    page_size: PageSize = 20,
) -> Page[RecordView]:
    authorized_case(db, actor, case_id, content=True)
    if evidence_id:
        lookup(db, case_id, evidence_id)
    if "\0" in keyword:
        raise HTTPException(422)
    row = InvestigationRecord
    query = record_query(case_id, category, keyword, evidence_id)
    if job_id:
        query = query.where(row.job_id == job_id)
    else:
        query = query.where(row.category != "SEARCH")
    total = count_rows(db, query.with_only_columns(row.id))
    rows = db.execute(
        query.add_columns(
            AnalysisJob.config["index_id"].astext,
        )
        .order_by(row.id)
        .offset((page - 1) * page_size)
        .limit(page_size)
    )
    return Page(
        items=[
            RecordView.model_validate(record).model_copy(
                update={"source_index": UUID(index) if index else None}
            )
            for record, index in rows
        ],
        total=total,
        page=page,
        page_size=page_size,
    )


@router.get("/summary")
def summary(
    case_id: UUID,
    db: Database,
    actor: Reader,
    evidence_id: UUID | None = None,
    job_id: UUID | None = None,
) -> dict[str, int]:
    authorized_case(db, actor, case_id, content=True)
    if evidence_id:
        lookup(db, case_id, evidence_id)
    table = InvestigationRecord
    query = available_records(case_id)
    if evidence_id:
        query = query.where(table.evidence_id == evidence_id)
    if job_id:
        query = query.where(table.job_id == job_id)
    else:
        query = query.where(table.category != "SEARCH")
    return dict(
        db.execute(
            query.with_only_columns(
                table.category,
                func.count(),
            ).group_by(table.category)
        ).all()
    )


@router.get("/records/{record_id}")
def read_record(case_id: UUID, record_id: UUID, db: Database, actor: Reader) -> RecordView:
    authorized_case(db, actor, case_id, content=True)
    result = db.execute(
        available_records(case_id)
        .where(
            InvestigationRecord.id == record_id,
        )
        .add_columns(AnalysisJob.config["index_id"].astext)
    ).one_or_none()
    if result is None:
        raise HTTPException(404)
    row, index = result
    return RecordView.model_validate(row).model_copy(
        update={"source_index": UUID(index) if index else None}
    )


@router.get("/evidence/{evidence_id}/derivatives")
def selectable_derivatives(
    case_id: UUID,
    evidence_id: UUID,
    db: Database,
    actor: Reader,
    page: PageNumber = 1,
) -> Page[DerivedChoice]:
    from app.models.examination import ExaminationResult

    authorized_case(db, actor, case_id, content=True)
    require_analysis_integrity(lookup(db, case_id, evidence_id))
    query = derivatives(case_id, evidence_id)
    total = count_rows(db, query.with_only_columns(ExaminationResult.id))
    rows = db.execute(
        query.order_by(ExaminationResult.created_at.desc(), ExaminationResult.id)
        .offset((page - 1) * 20)
        .limit(20)
    )
    return Page(
        items=[
            DerivedChoice(id=row.id, name=row.name, size=row.size, job_id=job.id)
            for row, job in rows
        ],
        page=page,
        page_size=20,
        total=total,
    )
