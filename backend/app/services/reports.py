from hashlib import sha256
from pathlib import Path
from uuid import UUID, uuid5

from fastapi import HTTPException
from fastapi.encoders import jsonable_encoder
from sqlalchemy import Text, func, select
from sqlalchemy.orm import Session

from app.forensic.examination.storage import read_output
from app.forensic.integrity.canonical import canonical
from app.models import Case, User
from app.models.analysis import AnalysisJob, IndexedVolume
from app.models.evidence import CustodyCheckpoint, CustodyEntry, Evidence, EvidenceVerification
from app.models.examination import ExaminationResult
from app.models.investigation import InvestigationRecord
from app.models.reporting import Finding, FindingRevision, Report, ReportOutput
from app.repositories.evidence import checkpoints, entries, inventory, lock_chain
from app.repositories.findings import findings
from app.repositories.investigation import available_records, timeline_rows
from app.repositories.reports import prefix_digest, reports
from app.schemas.evidence import Checkpoint, Entry, EvidenceView, Verification
from app.schemas.reports import ReportRequest, ReportVerification, ReportView
from app.services.analysis import ACTIVE
from app.services.authentication import now_utc
from app.services.custody import append, check_chain
from app.services.findings import validate_text
from app.services.findings import view as finding_view

TEMPLATE = "forensix-examination-v1"
MAX_OUTPUT = 16 * 1024**2
MAX_CUSTODY = 1500
SECTION_CAP = 60
KINDS = {
    "FILESYSTEM_INDEX": "Filesystem examination",
    "RECOVERY": "Deleted-file recovery",
    "CARVING": "File carving",
    "SIGNATURE_SCAN": "Signature analysis",
    "HASH_SCAN": "Known-file hash analysis",
    "YARA_SCAN": "YARA analysis",
    "ARTIFACT_EXTRACT": "Artifact examination",
    "CONTENT_SEARCH": "Relevant search results",
    "TIMELINE": "Timeline of significant events",
}


def json_digest(value: dict) -> str:
    return sha256(canonical(value)).hexdigest()


def output_id(report_id: UUID, format_: str) -> UUID:
    return uuid5(report_id, f"forensix.report.{format_}")


def snapshot_sections(db: Session, case_id: UUID, evidence_ids: list[UUID], selected: list[str]):
    jobs = db.scalars(
        select(AnalysisJob)
        .where(
            AnalysisJob.case_id == case_id,
            AnalysisJob.evidence_id.in_(evidence_ids),
            AnalysisJob.kind.in_(KINDS),
        )
        .order_by(AnalysisJob.created_at.desc(), AnalysisJob.id)
        .limit(241)
    ).all()
    job_ids = [job.id for job in jobs if job.state in ("COMPLETED", "PARTIAL")]
    methods = [
        {
            "kind": job.kind,
            "job": str(job.id),
            "evidence": str(job.evidence_id),
            "state": job.state,
            "attempt": job.attempts,
            "versions": job.versions,
            "failure code": job.error,
        }
        for job in jobs[:240]
    ]
    sections = []
    for kind, title in KINDS.items():
        selected_jobs = [job for job in jobs if job.kind == kind]
        statuses = sorted({job.state for job in selected_jobs})
        scoped_ids = [job.id for job in selected_jobs if job.id in job_ids]
        section = {"title": title, "status": ", ".join(statuses) or "Not performed", "rows": []}
        sections.append(section)
        if kind not in selected:
            section["note"] = "Result detail excluded by report configuration"
            continue
        if kind == "TIMELINE":
            data = timeline_rows(case_id, "HISTORICAL")
            uncertain = timeline_rows(case_id, "UNCERTAIN")
            rows = [
                dict(row)
                for row in db.execute(
                    select(
                        data.c.occurred_at,
                        data.c.event_type,
                        data.c.description,
                        data.c.source_id,
                        data.c.evidence_id,
                        data.c.interpretation,
                        data.c.raw_time,
                        data.c.job_id,
                    )
                    .where(data.c.evidence_id.in_(evidence_ids))
                    .order_by(
                        data.c.occurred_at,
                        data.c.source_id,
                        data.c.event_type,
                    )
                    .limit(SECTION_CAP + 1)
                ).mappings()
            ]
            count = db.scalar(
                select(func.count())
                .select_from(uncertain)
                .where(
                    uncertain.c.evidence_id.in_(evidence_ids),
                )
            )
            section["status"] = "Published observations" if rows else "No normalized observations"
            section["note"] = f"{count} source timestamps lack justified UTC normalization"
        elif kind == "FILESYSTEM_INDEX":
            rows = [
                dict(row)
                for row in db.execute(
                    select(
                        IndexedVolume.id,
                        IndexedVolume.job_id,
                        IndexedVolume.offset,
                        IndexedVolume.size,
                        IndexedVolume.filesystem,
                        IndexedVolume.label,
                    )
                    .where(IndexedVolume.job_id.in_(scoped_ids))
                    .order_by(
                        IndexedVolume.job_id,
                        IndexedVolume.ordinal,
                        IndexedVolume.id,
                    )
                    .limit(SECTION_CAP + 1)
                ).mappings()
            ]
        elif kind in ("ARTIFACT_EXTRACT", "CONTENT_SEARCH"):
            record = InvestigationRecord
            rows = [
                dict(row)
                for row in db.execute(
                    available_records(case_id)
                    .with_only_columns(
                        record.id,
                        record.file_id,
                        record.job_id,
                        record.parser_version,
                        record.source_ref,
                        record.status,
                        record.values.cast(Text).label("source_values"),
                        record.category,
                        record.subtype,
                        record.description,
                        record.raw_time,
                        record.occurred_at,
                        record.interpretation,
                        record.warnings,
                    )
                    .where(record.job_id.in_(scoped_ids))
                    .order_by(record.job_id, record.id)
                    .limit(SECTION_CAP + 1),
                ).mappings()
            ]
        else:
            result = ExaminationResult
            rows = [
                dict(row)
                for row in db.execute(
                    select(
                        result.id,
                        result.file_id,
                        result.job_id,
                        result.name,
                        result.status,
                        result.size,
                        result.sha256,
                    )
                    .join(AnalysisJob, AnalysisJob.id == result.job_id)
                    .where(
                        result.job_id.in_(scoped_ids),
                        result.attempt == AnalysisJob.attempts,
                    )
                    .order_by(result.job_id, result.id)
                    .limit(SECTION_CAP + 1)
                ).mappings()
            ]
        for row in rows:
            for key, value in row.items():
                if isinstance(value, str):
                    row[key] = value[:600]
        section["rows"] = rows[:SECTION_CAP]
        if len(rows) > SECTION_CAP:
            section["note"] = section.get("note", "") + " · Only the first 60 records are shown"
    return methods, sections, len(jobs) > 240


def queue(
    db: Session,
    case: Case,
    actor: User,
    payload: ReportRequest,
    key_path: Path,
) -> ReportView:
    validate_text(
        payload.title,
        payload.scope,
        payload.executive_summary,
        payload.conclusion,
        payload.limitations,
    )
    for values in (payload.finding_ids, payload.evidence_ids, payload.sections):
        if len(values) != len(set(values)):
            raise HTTPException(422)
    stamp = now_utc()
    lock_chain(db, case.id)
    evidence_query = inventory(case.id)
    if payload.evidence_ids:
        evidence_query = evidence_query.where(Evidence.id.in_(payload.evidence_ids))
    sources = db.scalars(evidence_query.order_by(Evidence.number).limit(17)).all()
    if not sources:
        raise HTTPException(409)
    if len(sources) > 16 or sum(row.size for row in sources) > 16 * 1024**3:
        raise HTTPException(413)
    if payload.evidence_ids and len(sources) != len(payload.evidence_ids):
        raise HTTPException(404)
    identities = [row.id for row in sources]
    if db.scalar(
        select(AnalysisJob.id)
        .where(
            AnalysisJob.evidence_id.in_(identities),
            AnalysisJob.state.in_(ACTIVE),
        )
        .limit(1)
    ):
        raise HTTPException(409)
    selected = db.scalars(
        findings(case.id)
        .where(
            Finding.id.in_(payload.finding_ids),
        )
        .order_by(Finding.created_at, Finding.id)
    ).all()
    if len(selected) != len(payload.finding_ids):
        raise HTTPException(404)
    finding_records = [finding_view(db, row) for row in selected]
    finding_snapshots = []
    for record in finding_records:
        assessments = db.execute(
            select(
                FindingRevision.actor_id,
                FindingRevision.occurred_at,
                FindingRevision.action,
                FindingRevision.comment,
                FindingRevision.revision,
            )
            .where(
                FindingRevision.finding_id == record.id,
                FindingRevision.comment.is_not(None),
                FindingRevision.action.in_(("COMMENT", "CONFIRM", "DISMISS", "RETURN")),
            )
            .order_by(FindingRevision.revision.desc())
            .limit(5)
        ).mappings()
        finding_snapshots.append(
            record.model_dump(mode="json") | {"assessments": [dict(row) for row in assessments]}
        )
    if any(ref.evidence_id not in identities for row in finding_records for ref in row.references):
        raise HTTPException(422)
    head = db.scalar(entries(case.id).order_by(CustodyEntry.sequence.desc()).limit(1))
    covered = head.sequence if head is not None else 0
    if (
        covered > MAX_CUSTODY
        or (db.scalar(select(func.count()).select_from(checkpoints(case.id).subquery())) or 0) > 256
    ):
        raise HTTPException(413)
    chain = check_chain(db, case.id, key_path)
    verified_at = now_utc()
    if payload.mode == "FINAL" and chain.status != "CHECKPOINT_VERIFIED":
        raise HTTPException(409)
    evidence = []
    for source in sources:
        baseline = EvidenceView.model_validate(source).model_dump(mode="json")
        observations = db.scalars(
            select(EvidenceVerification)
            .where(
                EvidenceVerification.evidence_id == source.id,
            )
            .order_by(EvidenceVerification.occurred_at.desc(), EvidenceVerification.id)
            .limit(3)
        )
        baseline["prior_verifications"] = [
            Verification.model_validate(row).model_dump(mode="json") for row in observations
        ]
        evidence.append(baseline)
    number = 1 + (
        db.scalar(
            select(func.max(Report.version)).where(
                Report.case_id == case.id,
            )
        )
        or 0
    )
    methods, sections, clipped = snapshot_sections(db, case.id, identities, payload.sections)
    warnings = ["ANALYSIS_HISTORY_CAPPED"] if clipped else []
    if chain.status != "CHECKPOINT_VERIFIED":
        warnings.append(f"CUSTODY_{chain.status}")
    snapshot = jsonable_encoder(
        {
            "report": {
                "version": number,
                "template": TEMPLATE,
                "requested_at": stamp,
                "actor": actor.display_name,
                "actor_id": actor.id,
            },
            "case": {
                "id": case.id,
                "number": case.case_number,
                "title": case.title,
                "classification": case.classification,
                "status": case.status,
                "description": db.scalar(select(Case.description).where(Case.id == case.id)),
            },
            "configuration": payload.model_dump(mode="json"),
            "evidence": evidence,
            "findings": finding_snapshots,
            "sections": sections,
            "methods": methods,
            "custody": chain.model_dump(mode="json")
            | {
                "covered_sequence": covered,
                "captured_head": head.entry_hash if head else None,
                "verified_at": verified_at.isoformat(),
                "entries": [
                    Entry.model_validate(row).model_dump(mode="json")
                    for row in db.scalars(
                        entries(case.id).order_by(CustodyEntry.sequence),
                    )
                ],
                "checkpoints": [
                    Checkpoint.model_validate(row).model_dump(mode="json")
                    for row in db.scalars(
                        checkpoints(case.id).order_by(
                            CustodyCheckpoint.sequence,
                            CustodyCheckpoint.id,
                        )
                    )
                ],
            },
            "warnings": warnings,
        }
    )
    if len(canonical(snapshot)) > 2 * 1024**2:
        raise HTTPException(413)
    job = AnalysisJob(
        case_id=case.id,
        evidence_id=identities[0],
        actor_id=actor.id,
        kind="REPORT_GENERATE",
        state="QUEUED",
        created_at=stamp,
        attempts=0,
        processed=0,
        total=len(sources),
        cancel_requested=False,
        config={"report_version": number, "mode": payload.mode},
        versions={},
    )
    db.add(job)
    db.flush()
    report = Report(
        case_id=case.id,
        version=number,
        job_id=job.id,
        actor_id=actor.id,
        requested_at=stamp,
        mode=payload.mode,
        title=payload.title,
        template=TEMPLATE,
        input=snapshot,
        input_digest=json_digest(snapshot),
        custody_digest=prefix_digest(db, case.id, covered),
        custody_sequence=covered,
    )
    db.add(report)
    db.flush()
    append(
        db,
        case.id,
        actor.id,
        "REPORT_REQUESTED",
        {
            "report_id": str(report.id),
            "job_id": str(job.id),
            "version": number,
            "covered": covered,
        },
    )
    detail = report_view(report, job, None)
    db.commit()
    return detail


def report_view(report: Report, job: AnalysisJob, output: ReportOutput | None) -> ReportView:
    snapshot = output.snapshot if output else report.input
    chain = snapshot["custody"]
    status = job.state
    if output is not None and job.state == "COMPLETED" and output.attempt == job.attempts:
        status = "FINALIZED" if output.verified else "DIAGNOSTIC"
    return ReportView(
        id=report.id,
        case_id=report.case_id,
        version=report.version,
        job_id=job.id,
        actor_id=report.actor_id,
        requested_at=report.requested_at,
        generated_at=output.generated_at if output else None,
        mode=report.mode,
        status=status,
        title=report.title,
        template=report.template,
        verified=bool(output and output.verified and status == "FINALIZED"),
        covered_sequence=report.custody_sequence,
        custody_status=chain["status"],
        chain_head=chain.get("captured_head"),
        trusted_through=chain.get("trusted_through"),
        html_sha256=output.html_digest if output else None,
        pdf_sha256=output.pdf_digest if output else None,
        snapshot_sha256=output.snapshot_digest if output else None,
        warnings=snapshot["warnings"] + ([job.error] if job.error else []),
    )


def get_report(db: Session, case_id: UUID, report_id: UUID):
    result = db.execute(reports(case_id).where(Report.id == report_id)).one_or_none()
    if result is None:
        raise HTTPException(404)
    return result


def read_artifact(root: Path, report: Report, output: ReportOutput, format_: str) -> bytes:
    digest = output.html_digest if format_ == "html" else output.pdf_digest
    with read_output(root, report.job_id, output.attempt, output_id(report.id, format_)) as stream:
        data = stream.read(MAX_OUTPUT + 1)
    if len(data) > MAX_OUTPUT or sha256(data).hexdigest() != digest:
        raise ValueError("REPORT_DIGEST_MISMATCH")
    return data


def verify_output(root: Path, report: Report, output: ReportOutput) -> ReportVerification:
    def valid(format_: str) -> bool:
        try:
            read_artifact(root, report, output, format_)
            return True
        except (OSError, ValueError):
            return False

    return ReportVerification(
        snapshot_valid=json_digest(output.snapshot) == output.snapshot_digest,
        html_valid=valid("html"),
        pdf_valid=valid("pdf"),
    )
