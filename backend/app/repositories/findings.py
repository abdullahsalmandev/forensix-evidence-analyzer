from uuid import UUID

from sqlalchemy import select

from app.models.analysis import AnalysisJob, IndexedFile, IndexedVolume
from app.models.examination import ExaminationResult
from app.models.investigation import InvestigationRecord
from app.models.reporting import Finding


def findings(case_id: UUID):
    return select(Finding).where(Finding.case_id == case_id)


def reference_query(case_id: UUID, source: str, identity: UUID):
    job = AnalysisJob
    if source == "FILE":
        row = IndexedFile
        query = select(row, job).join(IndexedVolume, IndexedVolume.id == row.volume_id)
        query = query.join(job, job.id == IndexedVolume.job_id).where(
            job.kind == "FILESYSTEM_INDEX"
        )
    elif source == "EXAMINATION":
        row = ExaminationResult
        query = select(row, job).join(job, job.id == row.job_id).where(row.attempt == job.attempts)
    else:
        row = InvestigationRecord
        query = (
            select(row, job)
            .join(job, job.id == row.job_id)
            .where(
                row.case_id == case_id,
                row.evidence_id == job.evidence_id,
                row.attempt == job.attempts,
            )
        )
    return query.where(
        row.id == identity, job.case_id == case_id, job.state.in_(("COMPLETED", "PARTIAL"))
    )
