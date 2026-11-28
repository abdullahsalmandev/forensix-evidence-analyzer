from collections import Counter
from csv import Error as CSVError
from hashlib import sha256
from uuid import UUID

from fastapi import HTTPException
from sqlalchemy import insert, select, text
from sqlalchemy.orm import Session

from app.forensic.examination.catalog import compile_rules, parse_digests
from app.models import User
from app.models.analysis import AnalysisJob, IndexedFile
from app.models.examination import DetectionSet, ExaminationResult, KnownDigest
from app.repositories.examination import KINDS, files_for_index, index_for
from app.schemas.analysis import JobView
from app.schemas.examination import ImportSet, SetView, StartExamination
from app.services.analysis import PUBLISHED, enqueue, job_for
from app.services.authentication import now_utc
from app.services.evidence import lookup, require_analysis_integrity


def begin(
    db: Session,
    case_id: UUID,
    evidence_id: UUID,
    actor: User,
    request: StartExamination,
) -> JobView:
    evidence = lookup(db, case_id, evidence_id)
    require_analysis_integrity(evidence)
    if not db.scalar(index_for(case_id, evidence_id).where(AnalysisJob.id == request.index_id)):
        raise HTTPException(404)
    if any(
        len(values) != len(set(values))
        for values in (
            request.file_ids,
            request.set_ids,
            request.formats,
        )
    ):
        raise HTTPException(422)
    if request.kind == "RECOVERY":
        if not request.file_ids:
            raise HTTPException(422)
        found = list(
            db.scalars(
                files_for_index(request.index_id)
                .with_only_columns(
                    IndexedFile.id,
                )
                .where(IndexedFile.allocation == "DELETED", IndexedFile.id.in_(request.file_ids))
            )
        )
        if len(found) != len(request.file_ids):
            raise HTTPException(404)
    elif request.file_ids:
        raise HTTPException(422)
    if request.kind == "CARVING":
        if not request.formats or evidence.kind not in ("RAW", "E01"):
            raise HTTPException(422)
    elif request.formats:
        raise HTTPException(422)
    if request.kind in ("HASH_SCAN", "YARA_SCAN"):
        if not request.set_ids or (request.kind == "YARA_SCAN" and len(request.set_ids) != 1):
            raise HTTPException(422)
        kinds = ("YARA",) if request.kind == "YARA_SCAN" else ("KNOWN_GOOD", "KNOWN_BAD")
        selected = list(
            db.scalars(
                select(DetectionSet.id).where(
                    DetectionSet.id.in_(request.set_ids),
                    DetectionSet.kind.in_(kinds),
                )
            )
        )
        if len(selected) != len(request.set_ids):
            raise HTTPException(404)
    elif request.set_ids:
        raise HTTPException(422)
    return enqueue(
        db, case_id, evidence_id, actor, request.model_dump(mode="json"), kind=request.kind
    )


def results_for(db: Session, case_id: UUID, job_id: UUID):
    job = job_for(db, case_id, job_id)
    if job.kind not in KINDS or job.state not in PUBLISHED:
        raise HTTPException(409)
    require_analysis_integrity(lookup(db, case_id, job.evidence_id))
    return job, select(ExaminationResult).where(
        ExaminationResult.job_id == job.id,
        ExaminationResult.attempt == job.attempts,
    )


def import_set(db: Session, actor: User, payload: ImportSet) -> SetView:
    import yara

    if any(
        "\x00" in field
        for field in (payload.name, payload.version, payload.source, payload.content)
    ):
        raise HTTPException(422)
    digests = set()
    try:
        if payload.kind == "YARA":
            if payload.layout != "YARA":
                raise ValueError
            rules = compile_rules(payload.content)
            count = sum(1 for _ in rules)
            if not 1 <= count <= 128:
                raise ValueError
        else:
            if payload.layout == "YARA" or (
                payload.layout == "NSRL" and payload.kind != "KNOWN_GOOD"
            ):
                raise ValueError
            digests = parse_digests(payload.content, payload.layout)
            count = len(digests)
    except (ValueError, CSVError, yara.Error):
        raise HTTPException(422) from None
    digest = sha256(payload.content.encode()).hexdigest()
    db.execute(text("SELECT pg_advisory_xact_lock(189472031, 8)"))
    current = db.scalar(
        select(DetectionSet)
        .where(
            DetectionSet.kind == payload.kind,
            DetectionSet.name == payload.name,
            DetectionSet.version == payload.version,
        )
        .limit(1)
    )
    if current is not None:
        raise HTTPException(409)
    stamp = DetectionSet(
        kind=payload.kind,
        name=payload.name,
        version=payload.version,
        source=payload.source,
        digest=digest,
        created_at=now_utc(),
        actor_id=actor.id,
        count=count,
        rules=payload.content if payload.kind == "YARA" else None,
    )
    db.add(stamp)
    db.flush()
    for start in range(0, len(digests), 500):
        if start == 0:
            records = sorted(digests)
        db.execute(
            insert(KnownDigest),
            [
                {"set_id": stamp.id, "algorithm": algorithm, "digest": value}
                for algorithm, value in records[start : start + 500]
            ],
        )
    db.commit()
    return SetView.model_validate(stamp)


def summarize(db: Session, query) -> dict[str, int]:
    return dict(Counter(db.scalars(query.with_only_columns(ExaminationResult.status))))
