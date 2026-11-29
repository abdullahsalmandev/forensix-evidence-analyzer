from hashlib import sha256
from uuid import UUID

from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import ValidationError
from sqlalchemy import select
from starlette.concurrency import run_in_threadpool

from app.api.v1.cases import CSRF, PageNumber, PageSize, Reader, Writer, count_rows, paginate
from app.forensic.examination.carver import MAX_OUTPUT
from app.forensic.examination.storage import read_output
from app.models.analysis import AnalysisJob, IndexedFile
from app.models.examination import DetectionSet, ExaminationResult
from app.repositories.examination import files_for_index, index_for
from app.schemas.analysis import FileView, JobView
from app.schemas.cases import Page
from app.schemas.examination import ImportSet, ResultView, SetView, StartExamination
from app.security.cases import authorized_case
from app.security.dependencies import Administrator, Database, Unrestricted
from app.services.custody import append
from app.services.evidence import investigation, lookup, require_analysis_integrity
from app.services.examination import begin, import_set, results_for, summarize

router = APIRouter(prefix="/cases/{case_id}/examination", tags=["Examination"])
catalog = APIRouter(prefix="/detection-sets", tags=["Detection sets"])


@catalog.get("")
def list_sets(
    db: Database, _actor: Unrestricted, page: PageNumber = 1, page_size: PageSize = 20
) -> Page[SetView]:
    query = select(DetectionSet)
    return Page(
        items=[
            SetView.model_validate(row)
            for row in paginate(
                db,
                query.order_by(DetectionSet.created_at.desc(), DetectionSet.id),
                page,
                page_size,
            )
        ],
        total=count_rows(db, query.with_only_columns(DetectionSet.id)),
        page=page,
        page_size=page_size,
    )


@catalog.get("/{set_id}")
def read_set(set_id: UUID, db: Database, _actor: Administrator) -> dict:
    row = db.get(DetectionSet, set_id)
    if row is None:
        raise HTTPException(404)
    return SetView.model_validate(row).model_dump() | {"rules": row.rules}


@catalog.post(
    "",
    status_code=201,
    dependencies=CSRF,
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {
                "application/json": {
                    "schema": ImportSet.model_json_schema(),
                }
            },
        },
    },
)
async def create_set(request: Request, db: Database, principal: Administrator) -> SetView:
    data = bytearray()
    async for block in request.stream():
        if len(data) + len(block) > 768 * 1024:
            raise HTTPException(413)
        data.extend(block)
    try:
        payload = ImportSet.model_validate_json(data)
    except ValidationError:
        raise HTTPException(422) from None
    return await run_in_threadpool(import_set, db, principal.user, payload)


@router.post("/evidence/{evidence_id}", status_code=202, dependencies=CSRF)
def start(
    case_id: UUID,
    evidence_id: UUID,
    request: StartExamination,
    db: Database,
    principal: Unrestricted,
) -> JobView:
    actor, _ = investigation(db, principal, case_id, write=True, intake=True)
    return begin(db, case_id, evidence_id, actor, request)


@router.get("/evidence/{evidence_id}/deleted")
def deleted(
    case_id: UUID,
    evidence_id: UUID,
    index_id: UUID,
    db: Database,
    actor: Reader,
    page: PageNumber = 1,
    page_size: PageSize = 20,
) -> Page[FileView]:
    authorized_case(db, actor, case_id, content=True)
    require_analysis_integrity(lookup(db, case_id, evidence_id))
    if not db.scalar(index_for(case_id, evidence_id).where(AnalysisJob.id == index_id)):
        raise HTTPException(404)
    query = (
        files_for_index(index_id)
        .with_only_columns(IndexedFile)
        .where(
            IndexedFile.allocation == "DELETED",
        )
    )
    return Page(
        items=[
            FileView.model_validate(row)
            for row in paginate(
                db,
                query.order_by(IndexedFile.name, IndexedFile.id),
                page,
                page_size,
            )
        ],
        total=count_rows(db, query.with_only_columns(IndexedFile.id)),
        page=page,
        page_size=page_size,
    )


@router.get("/jobs/{job_id}/results")
def results(
    case_id: UUID,
    job_id: UUID,
    db: Database,
    actor: Reader,
    status: str | None = None,
    result_id: UUID | None = None,
    page: PageNumber = 1,
    page_size: PageSize = 20,
) -> Page[ResultView]:
    authorized_case(db, actor, case_id, content=True)
    _, query = results_for(db, case_id, job_id)
    if status:
        query = query.where(ExaminationResult.status == status[:24])
    if result_id:
        query = query.where(ExaminationResult.id == result_id)
    return Page(
        items=[
            ResultView.model_validate(row)
            for row in paginate(
                db,
                query.order_by(ExaminationResult.created_at, ExaminationResult.id),
                page,
                page_size,
            )
        ],
        total=count_rows(db, query.with_only_columns(ExaminationResult.id)),
        page=page,
        page_size=page_size,
    )


@router.get("/jobs/{job_id}/summary")
def summary(case_id: UUID, job_id: UUID, db: Database, actor: Reader) -> dict[str, int]:
    authorized_case(db, actor, case_id, content=True)
    _, query = results_for(db, case_id, job_id)
    return summarize(db, query)


@router.post("/jobs/{job_id}/results/{result_id}/export", dependencies=CSRF)
def export(
    case_id: UUID,
    job_id: UUID,
    result_id: UUID,
    db: Database,
    actor: Writer,
    request: Request,
) -> Response:
    authorized_case(db, actor, case_id, content=True)
    job, query = results_for(db, case_id, job_id)
    row = db.scalar(query.where(ExaminationResult.id == result_id))
    if row is None or not row.stored or row.size is None or not 0 < row.size <= MAX_OUTPUT:
        raise HTTPException(404)
    try:
        with read_output(
            request.app.state.settings.forensix_derived_root, job.id, row.attempt, row.id
        ) as stream:
            content = stream.read(row.size + 1)
    except OSError:
        raise HTTPException(503) from None
    if len(content) != row.size or sha256(content).hexdigest() != row.sha256:
        raise HTTPException(409)
    append(
        db,
        case_id,
        actor.id,
        "ANALYSIS_DERIVATIVE_EXPORTED",
        {
            "job_id": str(job.id),
            "result_id": str(row.id),
            "sha256": row.sha256,
        },
        evidence_id=job.evidence_id,
    )
    db.commit()
    return Response(
        content,
        media_type="application/octet-stream",
        headers={
            "Content-Disposition": f'attachment; filename="forensix-{row.id}.bin"',
            "X-Content-Type-Options": "nosniff",
        },
    )
