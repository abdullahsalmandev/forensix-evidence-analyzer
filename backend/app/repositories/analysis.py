from datetime import timedelta
from uuid import UUID, uuid4

from sqlalchemy import delete, or_, select, text
from sqlalchemy.orm import Session, load_only

from app.models.analysis import AnalysisJob, IndexedFile, IndexedVolume
from app.models.evidence import Evidence
from app.services.authentication import now_utc

LEASE = timedelta(seconds=30)
MAX_ATTEMPTS = 3
JOB_LOCK = "hashtextextended(CAST(:id AS text), 792047)"


def jobs(case_id: UUID):
    return select(AnalysisJob).where(AnalysisJob.case_id == case_id)


def case_gate(db: Session) -> None:
    db.execute(text("SELECT pg_advisory_xact_lock_shared(189472031, 5)"))


def eligible(db: Session, job_id: UUID) -> bool:
    return bool(db.scalar(text("SELECT forensix.analysis_eligible(:id)"), {"id": job_id}))


def claim(db: Session) -> tuple[AnalysisJob, bool] | None:
    case_gate(db)
    now = now_utc()
    rows = db.scalars(
        select(AnalysisJob)
        .where(
            or_(
                AnalysisJob.state == "QUEUED",
                (AnalysisJob.state == "RUNNING") & (AnalysisJob.lease_until < now),
            )
        )
        .order_by(AnalysisJob.created_at, AnalysisJob.id)
        .limit(16)
        .with_for_update(skip_locked=True)
    ).all()
    for row in rows:
        if not db.scalar(text(f"SELECT pg_try_advisory_lock({JOB_LOCK})"), {"id": row.id}):
            continue
        recovered = row.state == "RUNNING"
        row.state = "RUNNING"
        row.started_at = row.started_at or now
        row.lease_until = now + LEASE
        row.claim_token = uuid4()
        row.attempts += 1
        if row.attempts <= MAX_ATTEMPTS and recovered:
            volumes = select(IndexedVolume.id).where(IndexedVolume.job_id == row.id)
            db.execute(delete(IndexedFile).where(IndexedFile.volume_id.in_(volumes)))
            db.execute(delete(IndexedVolume).where(IndexedVolume.job_id == row.id))
            row.processed = 0
            row.total = None
            row.pre_verification = row.post_verification = None
        db.flush()
        event(db, row, "ANALYSIS_RECOVERED" if recovered else "ANALYSIS_STARTED")
        db.commit()
        return row, recovered
    db.commit()
    return None


def release(db: Session, job_id: UUID) -> None:
    db.rollback()
    db.execute(text(f"SELECT pg_advisory_unlock({JOB_LOCK})"), {"id": job_id})
    db.commit()


def event(db: Session, job: AnalysisJob, action: str, result=None, md5=None, sha256=None):
    return db.scalar(
        text("""
        SELECT forensix.record_analysis_event(:job, :token, :action, :result, :md5, :sha256)
    """),
        dict(
            job=job.id, token=job.claim_token, action=action, result=result, md5=md5, sha256=sha256
        ),
    )


def evidence_source(db: Session, case_id: UUID, evidence_id: UUID) -> Evidence:
    return db.scalars(
        select(Evidence)
        .options(
            load_only(
                Evidence.id,
                Evidence.case_id,
                Evidence.kind,
                Evidence.storage_id,
                Evidence.size,
                Evidence.md5,
                Evidence.sha256,
                Evidence.media_md5,
                Evidence.media_sha256,
                Evidence.preservation,
                Evidence.integrity,
                raiseload=True,
            )
        )
        .where(Evidence.id == evidence_id, Evidence.case_id == case_id)
        .execution_options(populate_existing=True)
    ).one()


def source(db: Session, job: AnalysisJob) -> Evidence:
    return evidence_source(db, job.case_id, job.evidence_id)
