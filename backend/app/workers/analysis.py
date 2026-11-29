from collections.abc import Callable
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from shutil import rmtree
from time import monotonic

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.forensic.analyzers import AnalysisContext, Analyzer, IndexLimit
from app.forensic.examination.analyzers import examine
from app.forensic.examination.storage import attempt_path
from app.forensic.filesystem.indexer import index
from app.forensic.intake.storage import CHUNK, Hasher, InvalidIntake, directory
from app.forensic.investigation.analyzers import content_search, extraction
from app.forensic.readers.preserved import PreservedReader, Unsupported, open_reader
from app.models.analysis import AnalysisJob, IndexedFile, IndexedVolume
from app.models.examination import ExaminationResult
from app.models.investigation import InvestigationRecord
from app.repositories.analysis import LEASE, MAX_ATTEMPTS, case_gate, eligible, event, source
from app.repositories.examination import KINDS, inputs
from app.repositories.investigation import KINDS as INVESTIGATION_KINDS
from app.repositories.investigation import file_inputs, sink
from app.services.authentication import now_utc
from app.services.evidence import compare, expected_parts

REGISTRY: dict[str, Analyzer] = {"FILESYSTEM_INDEX": index}


class Cancelled(Exception):
    pass


def package_versions() -> dict[str, str]:
    values = {"filesystem_index": "1"}
    for name in ("pytsk3", "libewf-python", "yara-python", "python-magic"):
        try:
            values[name] = version(name)
        except PackageNotFoundError:
            values[name] = "unavailable"
    return values


def decoded_integrity(reader: PreservedReader, md5: str, sha256: str, check: Callable) -> bool:
    hashes = Hasher()
    size = reader.media_size or 0
    for offset in range(0, size, CHUNK):
        data = reader.read(offset, CHUNK)
        hashes.update(data)
        check()
    actual = hashes.finish()
    return actual.size == size and actual.md5 == md5 and actual.sha256 == sha256


class Execution:
    def __init__(
        self,
        db: Session,
        job: AnalysisJob,
        stopping: Callable[[], bool],
        heartbeat: Callable[[], None],
    ):
        self.db = db
        self.job = job
        self.stopping = stopping
        self.heartbeat = heartbeat
        self.last_check = 0.0
        self.pending: list[
            IndexedFile | IndexedVolume | ExaminationResult | InvestigationRecord
        ] = []
        self.context: AnalysisContext | None = None

    def invalidate_check(self) -> None:
        self.last_check = 0

    def check(self) -> None:
        if self.stopping():
            raise Cancelled("WORKER_SHUTDOWN")
        now = monotonic()
        if now - self.last_check < 1 and len(self.pending) < 256:
            return
        case_gate(self.db)
        cancelled = self.db.scalar(
            select(AnalysisJob.cancel_requested)
            .where(
                AnalysisJob.id == self.job.id,
                AnalysisJob.claim_token == self.job.claim_token,
            )
            .with_for_update()
        )
        if cancelled is None or cancelled or not eligible(self.db, self.job.id):
            self.db.rollback()
            raise Cancelled("CANCEL_REQUESTED" if cancelled else "NO_LONGER_ELIGIBLE")
        self.db.add_all(self.pending)
        self.pending.clear()
        if self.context is not None:
            self.job.processed = self.context.processed
        self.job.lease_until = now_utc() + LEASE
        self.db.commit()
        self.heartbeat()
        self.last_check = now

    def save(
        self, record: IndexedFile | IndexedVolume | ExaminationResult | InvestigationRecord
    ) -> None:
        # Persist each volume before file batches reference it.
        self.pending.append(record)
        if isinstance(record, IndexedVolume):
            self.invalidate_check()
            self.check()

    def integrity(self, root: Path, phase: str, *, decoded_failure: bool = False) -> bool:
        record = source(self.db, self.job)
        parts = expected_parts(self.db, record)
        self.db.commit()
        observed = None
        if record.integrity != "VERIFIED" or record.preservation != "PRESERVED":
            outcome = "FAILED" if record.integrity == "FAILED" else "UNAVAILABLE"
        else:
            try:
                folder = directory(root, record.storage_id)
                outcome, _, observed = compare(record, parts, folder, check=self.check)
            except InvalidIntake:
                outcome = "FAILED"
            except OSError:
                outcome = "UNAVAILABLE"
        if decoded_failure:
            outcome = "FAILED"
        case_gate(self.db)
        event(
            self.db,
            self.job,
            phase,
            outcome,
            observed.md5 if observed else None,
            observed.sha256 if observed else None,
        )
        allowed = source(self.db, self.job).integrity == "VERIFIED" and outcome == "VERIFIED"
        self.db.commit()
        return allowed

    def finish(self, state: str, error: str | None = None) -> None:
        case_gate(self.db)
        cancel = self.db.scalar(
            select(AnalysisJob.cancel_requested)
            .where(
                AnalysisJob.id == self.job.id,
            )
            .with_for_update()
        )
        if state in ("COMPLETED", "PARTIAL") and (cancel or not eligible(self.db, self.job.id)):
            state, error = "CANCELLED", "NO_LONGER_ELIGIBLE"
        if self.context is not None and state in ("COMPLETED", "PARTIAL"):
            if source(self.db, self.job).integrity != "VERIFIED":
                state, error = "FAILED", "INTEGRITY_FAILED"
            else:
                self.db.add_all(self.pending)
                self.job.processed = self.context.processed
                if state == "COMPLETED":
                    self.job.total = self.job.processed
        event(self.db, self.job, f"ANALYSIS_{state}")
        self.job.state = state
        self.job.error = error
        self.job.finished_at = now_utc()
        self.job.lease_until = None
        self.job.claim_token = None
        self.db.commit()


def process(
    db: Session,
    job: AnalysisJob,
    root: Path,
    stopping: Callable[[], bool],
    heartbeat: Callable[[], None],
    derived_root: Path | None = None,
) -> None:
    run = Execution(db, job, stopping, heartbeat)
    try:
        run.check()
        if job.attempts > MAX_ATTEMPTS:
            run.finish("FAILED", "WORKER_RETRY_LIMIT")
            return
        job.versions = package_versions()
        if job.kind in KINDS:
            job.versions = job.versions | {"examination": "1"}
            if job.kind == "SIGNATURE_SCAN":
                import magic

                job.versions = job.versions | {"libmagic": str(magic.version())}
            if derived_root is None:
                raise Unsupported("DERIVED_STORAGE_UNAVAILABLE")
            for prior in range(1, job.attempts):
                folder = attempt_path(derived_root, job.id, prior)
                if folder.is_dir():
                    rmtree(folder)

        if job.kind in INVESTIGATION_KINDS:
            job.versions = job.versions | {
                "investigation": "1",
                **{name: version(name) for name in ("ExifRead", "python-registry", "regex")},
            }
        db.commit()
        if not run.integrity(root, "ANALYSIS_PRECHECK"):
            run.finish("FAILED", "INTEGRITY_FAILED")
            return
        record = source(db, job)
        parts = expected_parts(db, record)
        db.commit()
        folder = directory(root, record.storage_id)
        with open_reader(folder, record.kind, parts) as reader:
            if (
                record.media_md5
                and record.media_sha256
                and not decoded_integrity(
                    reader,
                    record.media_md5,
                    record.media_sha256,
                    run.check,
                )
            ):
                run.integrity(root, "ANALYSIS_POSTCHECK", decoded_failure=True)
                run.finish("FAILED", "DECODED_INTEGRITY_FAILED")
                return
            run.context = AnalysisContext(
                job.case_id,
                job.evidence_id,
                job.id,
                job.actor_id,
                reader,
                job.config,
                run.save,
                run.check,
            )
            try:
                if job.kind in KINDS:
                    assert derived_root is not None
                    arguments, limited = inputs(db, job, derived_root, run.save)
                    run.context.incomplete = limited
                    examine(job.kind, run.context, arguments)
                elif job.kind in INVESTIGATION_KINDS:
                    files, derivatives, limited = file_inputs(db, job)
                    run.context.incomplete = limited and job.config.get("scope") != "DERIVED"
                    emit = sink(job, run.save)
                    if job.kind == "ARTIFACT_EXTRACT":
                        extraction(run.context, files, emit)
                    else:
                        content_search(run.context, files, derivatives, derived_root, emit)
                else:
                    REGISTRY[job.kind](run.context)
            except IndexLimit:
                run.context.incomplete = True
        run.invalidate_check()
        run.check()
        if not run.integrity(root, "ANALYSIS_POSTCHECK"):
            run.finish("FAILED", "INTEGRITY_FAILED")
        elif run.context.incomplete:
            run.finish(
                "PARTIAL",
                "INCOMPLETE_INDEX" if job.kind == "FILESYSTEM_INDEX" else "INCOMPLETE_ANALYSIS",
            )
        else:
            run.finish("COMPLETED")
    except Cancelled as exc:
        if str(exc) == "WORKER_SHUTDOWN":
            db.rollback()
            return
        db.rollback()
        run.finish("CANCELLED", str(exc))
    except Unsupported as exc:
        db.rollback()
        run.finish("FAILED", str(exc))
    except (OSError, RuntimeError, ValueError, OverflowError):
        db.rollback()
        run.finish("FAILED", "READER_OR_ANALYZER_ERROR")
