import re
from uuid import UUID

from fastapi import HTTPException
from sqlalchemy import Text, and_, cast, func, or_, select
from sqlalchemy.orm import Session

from app.forensic.investigation.search import compile_search
from app.models import User
from app.models.analysis import AnalysisJob, IndexedFile, IndexedVolume
from app.models.evidence import Evidence
from app.models.examination import ExaminationResult
from app.models.investigation import InvestigationRecord
from app.repositories.examination import index_for
from app.repositories.investigation import (
    available_records,
    derivatives,
    latest_indexes,
    timeline_rows,
)
from app.schemas.cases import Page
from app.schemas.investigation import (
    ArtifactRequest,
    LookupRequest,
    LookupRow,
    SearchRequest,
    TimelineEvent,
    TimelinePage,
    TimelineRequest,
)
from app.services.analysis import enqueue
from app.services.evidence import lookup, require_analysis_integrity

SIZE = 20


def begin(
    db: Session, case: UUID, evidence: UUID, actor: User, request: ArtifactRequest | SearchRequest
):
    require_analysis_integrity(lookup(db, case, evidence))
    if db.scalar(index_for(case, evidence).where(AnalysisJob.id == request.index_id)) is None:
        raise HTTPException(404)
    if isinstance(request, ArtifactRequest):
        if (
            len(set(request.categories)) != len(request.categories)
            or ((request.timezone_offset_minutes is None) != (request.timezone_reason is None))
            or request.timezone_reason is not None
            and not request.timezone_reason.strip()
        ):
            raise HTTPException(422)
        kind = "ARTIFACT_EXTRACT"
    else:
        import regex

        if (
            (request.mode == "PATTERN") != (request.pattern is not None)
            or (request.mode != "PATTERN" and not request.query.strip())
            or "\0" in request.query
        ):
            raise HTTPException(422)
        if (request.scope == "ALLOCATED") == bool(request.derivative_ids) or len(
            set(request.derivative_ids)
        ) != len(request.derivative_ids):
            raise HTTPException(422)
        if request.derivative_ids:
            rows = db.execute(
                derivatives(case, evidence).where(
                    ExaminationResult.id.in_(request.derivative_ids),
                )
            ).all()
            if len(rows) != len(request.derivative_ids):
                raise HTTPException(404)
        try:
            compile_search(request.mode, request.query, request.pattern)
        except (regex.error, OverflowError, RecursionError, ValueError):
            raise HTTPException(422) from None
        kind = "CONTENT_SEARCH"
    config = request.model_dump(mode="json")
    if kind == "ARTIFACT_EXTRACT" and request.timezone_offset_minutes is not None:
        config["timezone_assumed_by"] = str(actor.id)
    return enqueue(db, case, evidence, actor, config, kind=kind)


def record_query(case: UUID, category: str | None, keyword: str, evidence: UUID | None):
    row = InvestigationRecord
    query = available_records(case)
    if category:
        query = query.where(row.category == category)
    if evidence:
        query = query.where(row.evidence_id == evidence)
    if keyword:
        query = query.where(
            or_(
                row.description.icontains(keyword, autoescape=True),
                cast(row.values, Text).icontains(keyword, autoescape=True),
            )
        )
    return query


def lookup_results(db: Session, case: UUID, data: LookupRequest) -> Page[LookupRow]:
    if data.evidence_id:
        lookup(db, case, data.evidence_id)
    if "\0" in data.query or not data.query and data.mode != "METADATA":
        raise HTTPException(422)
    file, volume, job, art = IndexedFile, IndexedVolume, AnalysisJob, InvestigationRecord
    mode = data.mode
    query_text = data.query
    if mode == "ARTIFACT":
        work = record_query(case, None, query_text, data.evidence_id).where(
            art.category != "SEARCH"
        )
        query = work.with_only_columns(
            art.id, art.evidence_id, art.job_id, art.volume_id, art.description
        )
        source = "ARTIFACT"
    elif mode == "HASH":
        key = {32: "MD5", 40: "SHA1", 64: "SHA256"}.get(len(query_text))
        value = query_text.lower()
        if key is None or not re.fullmatch(r"[a-f0-9]+", value):
            raise HTTPException(422)
        result = ExaminationResult
        query = (
            select(result.id, job.evidence_id, job.id, result.volume_id, result.name)
            .join(
                job,
                and_(job.id == result.job_id, job.attempts == result.attempt),
            )
            .join(Evidence, Evidence.id == job.evidence_id)
            .where(
                job.case_id == case,
                job.state.in_(("COMPLETED", "PARTIAL")),
                Evidence.integrity == "VERIFIED",
                Evidence.preservation == "PRESERVED",
                or_(
                    result.details["hashes"][key].astext == value,
                    result.md5 == value,
                    result.sha256 == value,
                ),
            )
        )
        if data.evidence_id:
            query = query.where(job.evidence_id == data.evidence_id)
        source = "EXAMINATION"
    else:
        indexes = latest_indexes(case)
        query = (
            select(file.id, indexes.c.evidence_id, indexes.c.id, volume.id, file.path)
            .select_from(
                indexes,
            )
            .join(volume, volume.job_id == indexes.c.id)
            .join(file, file.volume_id == volume.id)
        )
        if data.evidence_id:
            query = query.where(indexes.c.evidence_id == data.evidence_id)
        if mode == "FILENAME":
            query = query.where(file.name.icontains(query_text, autoescape=True))
        elif mode == "EXTENSION":
            extension = query_text.lower().lstrip(".")
            if not re.fullmatch(r"[a-z0-9]{1,20}", extension):
                raise HTTPException(422)
            query = query.where(func.lower(file.name).endswith("." + extension, autoescape=True))
        elif query_text:
            query = query.where(file.path.icontains(query_text, autoescape=True))
        if data.allocation:
            query = query.where(file.allocation == data.allocation)
        if data.min_size is not None:
            query = query.where(file.size >= data.min_size)
        source = "FILE"
    total = db.scalar(select(func.count()).select_from(query.subquery())) or 0
    rows = db.execute(
        query.order_by(query.selected_columns[0]).offset((data.page - 1) * SIZE).limit(SIZE)
    )
    return Page(
        items=[
            LookupRow(source=source, id=i, evidence_id=e, job_id=j, volume_id=v, description=d)
            for i, e, j, v, d in rows
        ],
        total=total,
        page=data.page,
        page_size=SIZE,
    )


def timeline(db: Session, case: UUID, request: TimelineRequest) -> TimelinePage:
    if request.evidence_id:
        lookup(db, case, request.evidence_id)
    if "\0" in request.query or request.start and request.end and request.start > request.end:
        raise HTTPException(422)
    rows = timeline_rows(case, request.view)
    query = select(rows)
    filters = (
        (rows.c.category, request.category),
        (rows.c.event_type, request.event_type),
        (rows.c.evidence_id, request.evidence_id),
    )
    for column, value in filters:
        if value is not None:
            query = query.where(column == value)
    if request.query:
        query = query.where(rows.c.description.icontains(request.query, autoescape=True))
    if request.start:
        query = query.where(rows.c.occurred_at >= request.start)
    if request.end:
        query = query.where(rows.c.occurred_at <= request.end)
    matched = query.subquery()
    counts = dict(
        db.execute(select(matched.c.category, func.count()).group_by(matched.c.category)).all()
    )
    order = rows.c.occurred_at.asc() if request.order == "asc" else rows.c.occurred_at.desc()
    page = db.execute(
        query.order_by(order.nulls_last(), rows.c.source_id, rows.c.event_type)
        .offset((request.page - 1) * SIZE)
        .limit(SIZE)
    ).mappings()
    return TimelinePage(
        items=[TimelineEvent(case_id=case, **row) for row in page],
        total=sum(counts.values()),
        counts=counts,
        page=request.page,
        page_size=SIZE,
    )
