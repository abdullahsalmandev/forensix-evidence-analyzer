from base64 import b64encode
from uuid import UUID

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import User
from app.models.analysis import AnalysisJob, IndexedFile, IndexedVolume
from app.repositories.analysis import jobs
from app.schemas.analysis import IndexRequest, JobView, Preview, PreviewRequest
from app.services.authentication import now_utc
from app.services.custody import append
from app.services.evidence import lookup, require_analysis_integrity

ACTIVE = ("QUEUED", "RUNNING")
PUBLISHED = ("COMPLETED", "PARTIAL")


def job_for(db: Session, case_id: UUID, job_id: UUID) -> AnalysisJob:
    job = db.scalar(jobs(case_id).where(AnalysisJob.id == job_id))
    if job is None:
        raise HTTPException(404)
    return job


def enqueue(
    db: Session,
    case_id: UUID,
    evidence_id: UUID,
    actor: User,
    configuration: IndexRequest | dict,
    retry: AnalysisJob | None = None,
    kind: str = "FILESYSTEM_INDEX",
) -> JobView:
    record = lookup(db, case_id, evidence_id)
    require_analysis_integrity(record)
    if db.scalar(
        jobs(case_id)
        .where(
            AnalysisJob.evidence_id == evidence_id,
            AnalysisJob.state.in_(ACTIVE),
        )
        .limit(1)
    ):
        raise HTTPException(409)
    job = AnalysisJob(
        case_id=case_id,
        evidence_id=evidence_id,
        actor_id=actor.id,
        kind=kind,
        retry_of=retry.id if retry else None,
        state="QUEUED",
        created_at=now_utc(),
        attempts=0,
        processed=0,
        cancel_requested=False,
        config=configuration.model_dump()
        if isinstance(configuration, IndexRequest)
        else configuration,
        versions={},
    )
    db.add(job)
    db.flush()
    append(
        db,
        case_id,
        actor.id,
        "ANALYSIS_QUEUED",
        {
            "job_id": str(job.id),
            "retry_of": str(retry.id) if retry else None,
        },
        evidence_id=evidence_id,
    )
    db.commit()
    return JobView.model_validate(job)


def cancel(db: Session, job: AnalysisJob, actor: User) -> JobView:
    if job.state not in ACTIVE:
        raise HTTPException(409)
    if not job.cancel_requested:
        job.cancel_requested = True
        if job.state == "QUEUED":
            job.state = "CANCELLED"
            job.finished_at = now_utc()
        append(
            db,
            job.case_id,
            actor.id,
            "ANALYSIS_CANCELLED" if job.state == "CANCELLED" else "ANALYSIS_CANCEL_REQUESTED",
            {"job_id": str(job.id)},
            evidence_id=job.evidence_id,
        )
    db.commit()
    return JobView.model_validate(job)


def volumes_for(db: Session, case_id: UUID, job_id: UUID):
    job = job_for(db, case_id, job_id)
    if job.kind != "FILESYSTEM_INDEX" or job.state not in PUBLISHED:
        raise HTTPException(409)
    require_analysis_integrity(lookup(db, case_id, job.evidence_id))
    return job, select(IndexedVolume).where(IndexedVolume.job_id == job_id)


def files_for(db: Session, case_id: UUID, job_id: UUID, volume_id: UUID):
    job, volumes = volumes_for(db, case_id, job_id)
    if not db.scalar(volumes.where(IndexedVolume.id == volume_id)):
        raise HTTPException(404)
    return job, select(IndexedFile).where(IndexedFile.volume_id == volume_id)


def file_for(db: Session, query, file_id: UUID) -> IndexedFile:
    entry = db.scalar(query.where(IndexedFile.id == file_id))
    if entry is None:
        raise HTTPException(404)
    return entry


def preview(
    db: Session,
    job: AnalysisJob,
    entry: IndexedFile,
    actor: User,
    request: PreviewRequest,
) -> Preview:
    result = Preview(
        status="UNSUPPORTED", offset=request.offset, length=0, truncated=False, content=None
    )
    if entry.kind != "FILE" or entry.allocation != "ALLOCATED" or entry.preview is None:
        return result
    data = entry.preview[request.offset : request.offset + request.length]
    if request.offset > len(entry.preview):
        return result
    if request.mode == "text":
        try:
            content = data.decode("utf-8")
        except UnicodeDecodeError:
            return result
        if any(ord(value) < 32 and value not in "\r\n\t" for value in content):
            return result
    elif request.mode == "binary":
        content = b64encode(data).decode("ascii")
    else:
        content = data.hex()
    append(
        db,
        job.case_id,
        actor.id,
        "ANALYSIS_PREVIEW_READ",
        {
            "job_id": str(job.id),
            "file_id": str(entry.id),
            "mode": request.mode,
            "offset": request.offset,
            "length": len(data),
        },
        evidence_id=job.evidence_id,
    )
    db.commit()
    return Preview(
        status="AVAILABLE",
        offset=request.offset,
        length=len(data),
        truncated=request.offset + len(data) < (entry.size or 0),
        content=content,
    )
