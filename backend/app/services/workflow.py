from uuid import UUID

from sqlalchemy import Select, func, select
from sqlalchemy.orm import Session

from app.models.analysis import AnalysisJob
from app.models.evidence import CustodyCheckpoint, Evidence
from app.models.reporting import Finding, Report, ReportOutput
from app.schemas.cases import WorkflowJob, WorkflowSummary


def workflow_summary(db: Session, cases: Select[tuple[UUID]]) -> WorkflowSummary:
    scoped_findings = Finding.case_id.in_(cases)
    states = dict(
        db.execute(
            select(Finding.status, func.count()).where(scoped_findings).group_by(Finding.status)
        ).all()
    )
    severities = dict(
        db.execute(
            select(Finding.severity, func.count()).where(scoped_findings).group_by(Finding.severity)
        ).all()
    )
    evidence, integrity = db.execute(
        select(
            func.count().filter(Evidence.preservation == "PRESERVED"),
            func.count().filter(Evidence.integrity.in_(("FAILED", "UNAVAILABLE"))),
        ).where(Evidence.case_id.in_(cases))
    ).one()
    reports = db.scalar(
        select(func.count())
        .select_from(Report)
        .join(ReportOutput, ReportOutput.report_id == Report.id)
        .where(Report.case_id.in_(cases))
    )
    scope = AnalysisJob.case_id.in_(cases), AnalysisJob.kind != "REPORT_GENERATE"
    jobs = dict(
        db.execute(
            select(AnalysisJob.state, func.count()).where(*scope).group_by(AnalysisJob.state)
        ).all()
    )
    recent = db.execute(
        select(AnalysisJob.case_id, AnalysisJob.kind, AnalysisJob.state, AnalysisJob.created_at)
        .where(*scope)
        .order_by(AnalysisJob.created_at.desc(), AnalysisJob.id)
        .limit(5)
    )
    checkpoints = db.scalar(
        select(func.count())
        .select_from(CustodyCheckpoint)
        .where(CustodyCheckpoint.case_id.in_(cases))
    )
    return WorkflowSummary(
        findings=sum(states.values()),
        findings_by_status=states,
        findings_by_severity=severities,
        reports=reports or 0,
        integrity_warnings=integrity,
        evidence=evidence,
        jobs=sum(jobs.values()),
        jobs_by_status=jobs,
        recent_jobs=[WorkflowJob.model_validate(row) for row in recent],
        checkpoints=checkpoints or 0,
    )
