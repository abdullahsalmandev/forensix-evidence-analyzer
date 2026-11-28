from collections.abc import Callable
from pathlib import Path
from uuid import UUID, uuid4

from sqlalchemy import select, tuple_
from sqlalchemy.orm import Session

from app.forensic.examination.analyzers import Inputs
from app.forensic.examination.storage import write_output
from app.forensic.intake.storage import Hasher
from app.forensic.readers.preserved import Unsupported
from app.models.analysis import AnalysisJob, IndexedFile, IndexedVolume
from app.models.examination import DetectionSet, ExaminationResult, KnownDigest
from app.services.authentication import now_utc

KINDS = ("RECOVERY", "CARVING", "SIGNATURE_SCAN", "HASH_SCAN", "YARA_SCAN")


def index_for(case_id: UUID, evidence_id: UUID):
    return select(AnalysisJob).where(
        AnalysisJob.case_id == case_id,
        AnalysisJob.evidence_id == evidence_id,
        AnalysisJob.kind == "FILESYSTEM_INDEX",
        AnalysisJob.state.in_(("COMPLETED", "PARTIAL")),
    )


def files_for_index(index_id: UUID):
    return (
        select(IndexedFile, IndexedVolume)
        .join(
            IndexedVolume,
            IndexedVolume.id == IndexedFile.volume_id,
        )
        .where(IndexedVolume.job_id == index_id, IndexedFile.kind == "FILE")
    )


def inputs(
    db: Session,
    job: AnalysisJob,
    root: Path,
    save: Callable,
) -> tuple[Inputs, bool]:
    config = job.config
    source = db.scalar(
        index_for(job.case_id, job.evidence_id).where(
            AnalysisJob.id == UUID(config["index_id"]),
        )
    )
    if source is None:
        raise Unsupported("INDEX_UNAVAILABLE")
    set_ids = [UUID(value) for value in config.get("set_ids", [])]
    sets = list(db.scalars(select(DetectionSet).where(DetectionSet.id.in_(set_ids))))
    if len(sets) != len(set_ids):
        raise Unsupported("DETECTION_SET_UNAVAILABLE")
    volumes = []
    files = []
    limited = False
    if job.kind == "CARVING":
        volumes = list(
            db.scalars(
                select(IndexedVolume)
                .where(
                    IndexedVolume.job_id == source.id,
                )
                .order_by(IndexedVolume.ordinal)
                .limit(128)
            )
        )
    else:
        allocation = "DELETED" if job.kind == "RECOVERY" else "ALLOCATED"
        query = files_for_index(source.id).where(IndexedFile.allocation == allocation)
        if job.kind == "RECOVERY":
            query = query.where(IndexedFile.id.in_([UUID(file) for file in config["file_ids"]]))
        limit = 64 if job.kind == "RECOVERY" else 2000
        files = [
            (file, volume)
            for file, volume in db.execute(query.order_by(IndexedFile.id).limit(limit + 1))
        ]
        limited = len(files) > limit
        files = files[:limit]
    db.commit()

    def lookup(hashes: dict[str, str]) -> list[dict[str, str]]:
        rows = db.execute(
            select(KnownDigest, DetectionSet)
            .join(
                DetectionSet,
                DetectionSet.id == KnownDigest.set_id,
            )
            .where(
                KnownDigest.set_id.in_(set_ids),
                tuple_(
                    KnownDigest.algorithm,
                    KnownDigest.digest,
                ).in_(list(hashes.items())),
            )
            .order_by(DetectionSet.id, KnownDigest.algorithm)
        )
        matches = [
            {
                "set_id": str(stamp.id),
                "name": stamp.name,
                "kind": stamp.kind,
                "version": stamp.version,
                "source": stamp.source,
                "set_digest": stamp.digest,
                "algorithm": digest.algorithm,
            }
            for digest, stamp in rows
        ]
        db.commit()
        return matches

    def emit(file, volume, name, status, details, content):
        result_id = uuid4()
        observed = None
        if content is not None:
            hashes = Hasher()
            hashes.update(content)
            observed = hashes.finish()
            write_output(root, job.id, job.attempts, result_id, content)
        save(
            ExaminationResult(
                id=result_id,
                job_id=job.id,
                attempt=job.attempts,
                file_id=file.id if file else None,
                volume_id=volume.id if volume else None,
                name=name,
                status=status,
                details=details,
                size=observed.size if observed else None,
                md5=observed.md5 if observed else None,
                sha256=observed.sha256 if observed else None,
                stored=content is not None,
                created_at=now_utc(),
            )
        )

    return Inputs(files, volumes, sets, lookup, emit), limited
