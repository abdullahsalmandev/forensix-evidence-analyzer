from uuid import UUID

from fastapi import APIRouter, HTTPException

from app.api.v1.cases import CSRF, PageNumber, PageSize, Reader, Writer, count_rows, paginate
from app.models.analysis import AnalysisJob, IndexedFile, IndexedVolume
from app.repositories.analysis import jobs
from app.schemas.analysis import (
    FileView,
    IndexRequest,
    JobView,
    Preview,
    PreviewRequest,
    VolumeView,
)
from app.schemas.cases import Page
from app.security.cases import EDITABLE, authorized_case
from app.security.dependencies import Database, Unrestricted
from app.services.analysis import (
    cancel,
    enqueue,
    file_for,
    files_for,
    job_for,
    preview,
    volumes_for,
)
from app.services.evidence import investigation, lookup

router = APIRouter(prefix="/cases/{case_id}/analysis", tags=["Analysis"])


@router.post("/evidence/{evidence_id}", dependencies=CSRF, status_code=202)
def start(
    case_id: UUID,
    evidence_id: UUID,
    payload: IndexRequest,
    db: Database,
    principal: Unrestricted,
) -> JobView:
    actor, _ = investigation(db, principal, case_id, write=True, intake=True)
    return enqueue(db, case_id, evidence_id, actor, payload)


@router.get("/jobs")
def list_jobs(
    case_id: UUID,
    db: Database,
    actor: Reader,
    evidence_id: UUID | None = None,
    kind: str | None = None,
    page: PageNumber = 1,
    page_size: PageSize = 20,
) -> Page[JobView]:
    authorized_case(db, actor, case_id, content=True)
    query = jobs(case_id)
    if kind is not None:
        query = query.where(AnalysisJob.kind == kind)
    if evidence_id is not None:
        lookup(db, case_id, evidence_id)
        query = query.where(AnalysisJob.evidence_id == evidence_id)
    rows = paginate(
        db, query.order_by(AnalysisJob.created_at.desc(), AnalysisJob.id.desc()), page, page_size
    )
    return Page(
        items=[JobView.model_validate(row) for row in rows],
        total=count_rows(db, query.with_only_columns(AnalysisJob.id)),
        page=page,
        page_size=page_size,
    )


@router.get("/jobs/{job_id}")
def read_job(case_id: UUID, job_id: UUID, db: Database, actor: Reader) -> JobView:
    authorized_case(db, actor, case_id, content=True)
    return JobView.model_validate(job_for(db, case_id, job_id))


@router.post("/jobs/{job_id}/cancel", dependencies=CSRF)
def cancel_job(case_id: UUID, job_id: UUID, db: Database, principal: Unrestricted) -> JobView:
    actor, case = investigation(db, principal, case_id, write=True)
    job = job_for(db, case_id, job_id)
    if job.kind == "REPORT_GENERATE" and case.status not in EDITABLE:
        raise HTTPException(409)
    return cancel(db, job, actor)


@router.post("/jobs/{job_id}/retry", dependencies=CSRF, status_code=202)
def retry_job(case_id: UUID, job_id: UUID, db: Database, principal: Unrestricted) -> JobView:
    actor, _ = investigation(db, principal, case_id, write=True, intake=True)
    job = job_for(db, case_id, job_id)
    if job.state != "FAILED" or job.kind == "REPORT_GENERATE":
        raise HTTPException(409)
    return enqueue(db, case_id, job.evidence_id, actor, job.config, retry=job, kind=job.kind)


@router.get("/jobs/{job_id}/volumes")
def list_volumes(case_id: UUID, job_id: UUID, db: Database, actor: Reader) -> list[VolumeView]:
    authorized_case(db, actor, case_id, content=True)
    _, query = volumes_for(db, case_id, job_id)
    return [
        VolumeView.model_validate(row)
        for row in db.scalars(
            query.order_by(IndexedVolume.ordinal).limit(128),
        )
    ]


FILES = "/jobs/{job_id}/volumes/{volume_id}/files"


@router.get(FILES)
def list_files(
    case_id: UUID,
    job_id: UUID,
    volume_id: UUID,
    db: Database,
    actor: Reader,
    parent_id: UUID | None = None,
    page: PageNumber = 1,
    page_size: PageSize = 20,
) -> Page[FileView]:
    authorized_case(db, actor, case_id, content=True)
    _, query = files_for(db, case_id, job_id, volume_id)
    if parent_id is not None and file_for(db, query, parent_id).kind != "DIRECTORY":
        raise HTTPException(404)
    query = query.where(IndexedFile.parent_id == parent_id)
    rows = paginate(db, query.order_by(IndexedFile.name, IndexedFile.id), page, page_size)
    return Page(
        items=[FileView.model_validate(row) for row in rows],
        total=count_rows(db, query.with_only_columns(IndexedFile.id)),
        page=page,
        page_size=page_size,
    )


@router.get(FILES + "/{file_id}")
def read_file(
    case_id: UUID,
    job_id: UUID,
    volume_id: UUID,
    file_id: UUID,
    db: Database,
    actor: Reader,
) -> FileView:
    authorized_case(db, actor, case_id, content=True)
    _, query = files_for(db, case_id, job_id, volume_id)
    return FileView.model_validate(file_for(db, query, file_id))


@router.post(FILES + "/{file_id}/preview", dependencies=CSRF)
def read_preview(
    case_id: UUID,
    job_id: UUID,
    volume_id: UUID,
    file_id: UUID,
    db: Database,
    actor: Writer,
    payload: PreviewRequest,
) -> Preview:
    authorized_case(db, actor, case_id, content=True)
    job, query = files_for(db, case_id, job_id, volume_id)
    return preview(db, job, file_for(db, query, file_id), actor, payload)


@router.get("/evidence/{evidence_id}/latest")
def latest(case_id: UUID, evidence_id: UUID, db: Database, actor: Reader) -> JobView | None:
    authorized_case(db, actor, case_id, content=True)
    record = lookup(db, case_id, evidence_id)
    if record.integrity != "VERIFIED":
        return None
    row = db.scalar(
        jobs(case_id)
        .where(
            AnalysisJob.evidence_id == evidence_id,
            AnalysisJob.kind == "FILESYSTEM_INDEX",
            AnalysisJob.state.in_(("COMPLETED", "PARTIAL")),
        )
        .order_by(
            (AnalysisJob.state == "COMPLETED").desc(),
            AnalysisJob.created_at.desc(),
            AnalysisJob.id.desc(),
        )
        .limit(1)
    )
    return JobView.model_validate(row) if row else None
