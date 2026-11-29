from datetime import datetime
from uuid import UUID

from sqlalchemy import bindparam, select, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Session

from app.models.analysis import AnalysisJob
from app.models.reporting import Report, ReportOutput


def reports(case_id: UUID):
    return (
        select(Report, AnalysisJob, ReportOutput)
        .join(
            AnalysisJob,
            AnalysisJob.id == Report.job_id,
        )
        .outerjoin(ReportOutput, ReportOutput.report_id == Report.id)
        .where(Report.case_id == case_id)
    )


def prefix_digest(db: Session, case_id: UUID, sequence: int) -> str:
    return db.scalar(
        text("SELECT forensix.report_prefix_digest(:case_id,:sequence)"),
        {"case_id": case_id, "sequence": sequence},
    )


def current_prefix(db: Session, job: AnalysisJob) -> str | None:
    return db.scalar(
        text("SELECT forensix.report_current_prefix(:job,:token)"),
        {"job": job.id, "token": job.claim_token},
    )


def measure(db: Session, job: AnalysisJob, evidence: UUID, result: str, md5, sha256) -> dict:
    return db.scalar(
        text("""
        SELECT forensix.report_measurement(:job,:token,:evidence,:result,:md5,:sha256)
    """),
        {
            "job": job.id,
            "token": job.claim_token,
            "evidence": evidence,
            "result": result,
            "md5": md5,
            "sha256": sha256,
        },
    )


def report_input(db: Session, job: AnalysisJob) -> Report | None:
    return db.scalar(
        select(Report).from_statement(text("SELECT * FROM forensix.report_input(:job, :token)")),
        {"job": job.id, "token": job.claim_token},
    )


def publish(
    db: Session,
    job: AnalysisJob,
    generated: datetime,
    snapshot: dict,
    snapshot_digest: str,
    html_digest: str,
    pdf_digest: str,
    verified: bool,
) -> None:
    db.execute(
        text("""
            SELECT forensix.report_publish(:job, :token, :generated, :snapshot,
                                            :snapshot_sha, :html_sha, :pdf_sha, :verified)
        """).bindparams(bindparam("snapshot", type_=JSONB)),
        {
            "job": job.id,
            "token": job.claim_token,
            "generated": generated,
            "snapshot": snapshot,
            "snapshot_sha": snapshot_digest,
            "html_sha": html_digest,
            "pdf_sha": pdf_digest,
            "verified": verified,
        },
    )
