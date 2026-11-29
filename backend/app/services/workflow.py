from uuid import UUID

from sqlalchemy import Select, func, select
from sqlalchemy.orm import Session

from app.models.analysis import AnalysisJob
from app.models.evidence import Evidence
from app.models.reporting import Finding, Report, ReportOutput
from app.schemas.cases import WorkflowSummary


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
    jobs = db.scalar(
        select(func.count())
        .select_from(AnalysisJob)
        .where(
            AnalysisJob.case_id.in_(cases),
            AnalysisJob.kind != "REPORT_GENERATE",
        )
    )
    return WorkflowSummary(
        findings=sum(states.values()),
        findings_by_status=states,
        findings_by_severity=severities,
        reports=reports or 0,
        integrity_warnings=integrity,
        evidence=evidence,
        jobs=jobs or 0,
    )
