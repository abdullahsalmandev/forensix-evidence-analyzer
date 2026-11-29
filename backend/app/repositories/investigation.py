from collections.abc import Callable
from uuid import UUID, uuid4

from sqlalchemy import and_, select
from sqlalchemy.orm import Session

from app.forensic.investigation.records import Observation, clean
from app.models.analysis import AnalysisJob, IndexedFile, IndexedVolume
from app.models.evidence import Evidence
from app.models.examination import ExaminationResult
from app.models.investigation import InvestigationRecord
from app.repositories.examination import files_for_index, index_for

KINDS = ("ARTIFACT_EXTRACT", "CONTENT_SEARCH")
PUBLISHED = ("COMPLETED", "PARTIAL")


def available_records(case: UUID):
    row = InvestigationRecord
    return (
        select(row)
        .join(
            AnalysisJob,
            and_(
                AnalysisJob.id == row.job_id,
                AnalysisJob.case_id == row.case_id,
                AnalysisJob.evidence_id == row.evidence_id,
                AnalysisJob.attempts == row.attempt,
            ),
        )
        .join(Evidence, Evidence.id == row.evidence_id)
        .where(
            row.case_id == case,
            AnalysisJob.state.in_(PUBLISHED),
            Evidence.preservation == "PRESERVED",
            Evidence.integrity == "VERIFIED",
        )
    )


def derivatives(case: UUID, evidence: UUID):
    return (
        select(ExaminationResult, AnalysisJob)
        .join(
            AnalysisJob,
            AnalysisJob.id == ExaminationResult.job_id,
        )
        .where(
            AnalysisJob.case_id == case,
            AnalysisJob.evidence_id == evidence,
            AnalysisJob.kind.in_(("RECOVERY", "CARVING")),
            AnalysisJob.state.in_(PUBLISHED),
            ExaminationResult.attempt == AnalysisJob.attempts,
            ExaminationResult.stored.is_(True),
        )
    )


def file_inputs(db: Session, job: AnalysisJob):
    config = job.config
    index = db.scalar(
        index_for(job.case_id, job.evidence_id).where(
            AnalysisJob.id == UUID(config["index_id"]),
        )
    )
    if index is None:
        raise ValueError("INDEX_UNAVAILABLE")
    rows = list(
        db.execute(
            files_for_index(index.id)
            .where(IndexedFile.allocation == "ALLOCATED")
            .order_by(IndexedFile.path, IndexedFile.id)
            .limit(2001),
        )
    )
    ids = [UUID(item) for item in config.get("derivative_ids", [])]
    derived = (
        list(
            db.execute(
                derivatives(job.case_id, job.evidence_id).where(ExaminationResult.id.in_(ids)),
            )
        )
        if ids
        else []
    )
    if len(derived) != len(ids):
        raise ValueError("DERIVATIVE_UNAVAILABLE")
    db.commit()
    return rows[:2000], derived, len(rows) > 2000


def sink(job: AnalysisJob, save: Callable):
    def emit(
        observation: Observation,
        category: str,
        application: str,
        version: str,
        file: IndexedFile | None = None,
        volume: IndexedVolume | None = None,
        derivative: ExaminationResult | None = None,
    ) -> None:
        values = observation.values
        if file is not None:
            values = {"path": file.path, **values}
        elif derivative is not None:
            values = {"derivative_name": derivative.name, **values}
        save(
            InvestigationRecord(
                id=uuid4(),
                case_id=job.case_id,
                evidence_id=job.evidence_id,
                job_id=job.id,
                attempt=job.attempts,
                category=category,
                subtype=observation.subtype,
                application=application,
                parser_version=version,
                source_ref=clean(observation.source_ref, 500),
                description=clean(observation.description),
                values=values,
                raw_time=observation.raw_time,
                occurred_at=observation.occurred_at,
                interpretation=observation.interpretation,
                precision=observation.precision,
                warnings=observation.warnings,
                status=observation.status,
                file_id=file.id if file else None,
                volume_id=volume.id if volume else None,
                derivative_id=derivative.id if derivative else None,
            )
        )

    return emit


def latest_indexes(case: UUID):
    from sqlalchemy import func

    job = AnalysisJob
    ranked = (
        select(
            job.id,
            job.evidence_id,
            func.row_number()
            .over(
                partition_by=job.evidence_id,
                order_by=((job.state == "COMPLETED").desc(), job.created_at.desc(), job.id.desc()),
            )
            .label("rank"),
        )
        .join(Evidence, Evidence.id == job.evidence_id)
        .where(
            job.case_id == case,
            job.kind == "FILESYSTEM_INDEX",
            job.state.in_(PUBLISHED),
            Evidence.integrity == "VERIFIED",
            Evidence.preservation == "PRESERVED",
        )
        .subquery()
    )
    return select(ranked.c.id, ranked.c.evidence_id).where(ranked.c.rank == 1).subquery()


def timeline_rows(case: UUID, view: str):
    from sqlalchemy import Text, cast, literal, null, union_all
    from sqlalchemy.dialects.postgresql import JSONB
    from sqlalchemy.dialects.postgresql import UUID as PGUUID

    row, job, file, volume = InvestigationRecord, AnalysisJob, IndexedFile, IndexedVolume
    no_id = cast(null(), PGUUID)
    warnings = cast(literal("[]"), JSONB)
    if view == "INVESTIGATION":
        return union_all(
            select(
                job.evidence_id.label("evidence_id"),
                job.id.label("source_id"),
                no_id.label("file_id"),
                no_id.label("volume_id"),
                job.id.label("job_id"),
                literal("INVESTIGATION").label("category"),
                literal("ANALYSIS_QUEUED").label("event_type"),
                cast(job.created_at, Text).label("raw_time"),
                job.created_at.label("occurred_at"),
                literal("SERVER_UTC").label("interpretation"),
                literal("MICROSECOND").label("precision"),
                job.kind.label("description"),
                warnings.label("warnings"),
            ).where(job.case_id == case),
            select(
                job.evidence_id,
                job.id,
                no_id,
                no_id,
                job.id,
                literal("INVESTIGATION"),
                literal("ANALYSIS_FINISHED"),
                cast(job.finished_at, Text),
                job.finished_at,
                literal("SERVER_UTC"),
                literal("MICROSECOND"),
                (job.kind + literal(" · ") + job.state),
                warnings,
            ).where(job.case_id == case, job.finished_at.is_not(None)),
        ).subquery()

    artifacts = (
        available_records(case)
        .with_only_columns(
            row.evidence_id.label("evidence_id"),
            row.id.label("source_id"),
            row.file_id.label("file_id"),
            row.volume_id.label("volume_id"),
            row.job_id.label("job_id"),
            row.category.label("category"),
            row.subtype.label("event_type"),
            row.raw_time.label("raw_time"),
            row.occurred_at.label("occurred_at"),
            row.interpretation.label("interpretation"),
            row.precision.label("precision"),
            row.description.label("description"),
            row.warnings.label("warnings"),
        )
        .where(row.category.in_(("BROWSER", "REGISTRY", "EXIF")), row.raw_time.is_not(None))
    )
    if view == "UNCERTAIN":
        return artifacts.where(row.occurred_at.is_(None)).subquery()

    index = latest_indexes(case)
    # One relational branch per native timestamp preserves distinct event semantics.
    events = [
        select(
            index.c.evidence_id,
            file.id,
            file.id,
            volume.id,
            index.c.id,
            literal("FILESYSTEM"),
            literal(event),
            cast(stamp, Text),
            stamp,
            literal("FILESYSTEM_UTC"),
            literal("UP_TO_MICROSECOND"),
            file.path,
            warnings,
        )
        .select_from(index)
        .join(volume, volume.job_id == index.c.id)
        .join(
            file,
            file.volume_id == volume.id,
        )
        .where(stamp.is_not(None))
        for event, stamp in (
            ("FILE_CREATED", file.created),
            ("FILE_MODIFIED", file.modified),
            ("FILE_ACCESSED", file.accessed),
            ("FILE_METADATA_CHANGED", file.changed),
        )
    ]
    return union_all(artifacts.where(row.occurred_at.is_not(None)), *events).subquery()
