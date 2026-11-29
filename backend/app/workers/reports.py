from __future__ import annotations

import os
import subprocess
import sys
from collections.abc import Callable
from hashlib import sha256
from pathlib import Path
from shutil import rmtree
from tempfile import TemporaryDirectory
from time import monotonic
from typing import TYPE_CHECKING
from uuid import UUID

from app.forensic.examination.storage import attempt_path, write_output
from app.forensic.intake.storage import Digests, InvalidIntake, directory
from app.forensic.integrity.canonical import canonical
from app.forensic.readers.preserved import Unsupported, decoded_integrity, open_reader
from app.repositories.analysis import case_gate, eligible, event, evidence_source
from app.repositories.evidence import lock_chain
from app.repositories.reports import current_prefix, measure, publish, report_input
from app.services.authentication import now_utc
from app.services.evidence import compare, expected_parts
from app.services.reports import MAX_OUTPUT, json_digest, output_id

if TYPE_CHECKING:
    from app.workers.analysis import Execution


def render(snapshot: dict, check: Callable[[], None]) -> tuple[bytes, bytes]:
    with TemporaryDirectory(prefix="forensix-report-") as path:
        folder = Path(path)
        (folder / "input.json").write_bytes(canonical(snapshot))
        environment = {"TZ": "UTC", "PYTHONDONTWRITEBYTECODE": "1"}
        if "PYTHONPATH" in os.environ:
            environment["PYTHONPATH"] = os.environ["PYTHONPATH"]
        deadline = monotonic() + 90
        with subprocess.Popen(
            [sys.executable, "-m", "app.reporting.render", path],
            env=environment,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        ) as process:
            try:
                while process.poll() is None:
                    if monotonic() > deadline:
                        raise Unsupported("REPORT_RENDER_TIMEOUT")
                    check()
                    try:
                        process.wait(timeout=0.5)
                    except subprocess.TimeoutExpired:
                        continue
                if process.returncode:
                    raise Unsupported("REPORT_RENDER_FAILED")
            finally:
                if process.poll() is None:
                    process.kill()
        html = (folder / "report.html").read_bytes()
        pdf = (folder / "report.pdf").read_bytes()
        if not html or not pdf.startswith(b"%PDF-") or max(len(html), len(pdf)) > MAX_OUTPUT:
            raise Unsupported("INVALID_REPORT_OUTPUT")
        return html, pdf


def verify_source(
    run: Execution, root: Path, baseline: dict
) -> tuple[UUID, str, str, Digests | None]:
    db, job = run.db, run.job
    run.invalidate_check()
    run.check()
    identity = UUID(baseline["id"])
    evidence = evidence_source(db, job.case_id, identity)
    parts = expected_parts(db, evidence)
    db.commit()
    observed = None
    if (evidence.md5, evidence.sha256, evidence.media_md5, evidence.media_sha256) != (
        baseline["md5"],
        baseline["sha256"],
        baseline["media_md5"],
        baseline["media_sha256"],
    ):
        raise Unsupported("REPORT_BASELINE_CHANGED")
    outcome = "FAILED" if evidence.integrity == "FAILED" else "UNAVAILABLE"
    media_outcome = "NOT_APPLICABLE"
    if evidence.kind == "E01":
        media_outcome = "UNAVAILABLE" if evidence.media_sha256 else "NO_ACQUISITION_MEDIA_BASELINE"
    if evidence.preservation == "PRESERVED" and evidence.integrity != "FAILED":
        try:
            folder = directory(root, evidence.storage_id)
            outcome, _, observed = compare(
                evidence,
                parts,
                folder,
                check=run.check,
            )
            if evidence.media_md5 and evidence.media_sha256:
                media_outcome = "UNAVAILABLE"
                if outcome == "VERIFIED":
                    with open_reader(folder, evidence.kind, parts) as reader:
                        media_outcome = (
                            "VERIFIED"
                            if decoded_integrity(
                                reader, evidence.media_md5, evidence.media_sha256, run.check
                            )
                            else "FAILED"
                        )
                    outcome = media_outcome
        except InvalidIntake:
            outcome = "FAILED"
        except (OSError, Unsupported):
            outcome = "UNAVAILABLE"
    return identity, outcome, media_outcome, observed


def generate(run: Execution, root: Path, derived: Path | None) -> None:
    db, job = run.db, run.job
    if derived is None:
        raise Unsupported("DERIVED_STORAGE_UNAVAILABLE")
    report = report_input(db, job)
    if report is None or json_digest(report.input) != report.input_digest:
        raise Unsupported("REPORT_SNAPSHOT_UNAVAILABLE")
    snapshot = report.input
    db.commit()
    for prior in range(1, job.attempts):
        path = attempt_path(derived, job.id, prior)
        if path.is_dir():
            rmtree(path)
    verified = report.mode == "FINAL"
    if verified and snapshot["custody"]["status"] != "CHECKPOINT_VERIFIED":
        raise Unsupported("REPORT_CUSTODY_UNVERIFIED")
    observations = []
    for baseline in snapshot["evidence"]:
        identity, outcome, media_outcome, observed = verify_source(run, root, baseline)
        case_gate(db)
        result = measure(
            db,
            job,
            identity,
            outcome,
            observed.md5 if observed else None,
            observed.sha256 if observed else None,
        )
        observations.append(result | {"decoded_media": media_outcome})
        job.processed = len(observations)
        db.commit()
    warnings = list(snapshot["warnings"])
    if any(result["result"] != "VERIFIED" for result in observations):
        if verified:
            raise Unsupported("REPORT_EVIDENCE_UNVERIFIED")
        warnings.append("EVIDENCE_INTEGRITY_WARNINGS")
    if not verified:
        warnings.append("DIAGNOSTIC_REPORT")
    # This immutable timestamp is used in both artifacts and the persisted snapshot.
    generated = now_utc()
    snapshot = snapshot | {
        "report": snapshot["report"]
        | {
            "generated_at": generated.isoformat(),
            "job_id": str(job.id),
            "verified": verified,
        },
        "measurements": observations,
        "warnings": warnings,
    }
    html, pdf = render(snapshot, run.check)
    if verified:
        for baseline in snapshot["evidence"]:
            identity, outcome, _, observed = verify_source(run, root, baseline)
            if outcome != "VERIFIED":
                case_gate(db)
                measure(
                    db,
                    job,
                    identity,
                    outcome,
                    observed.md5 if observed else None,
                    observed.sha256 if observed else None,
                )
                db.commit()
                raise Unsupported("REPORT_EVIDENCE_UNVERIFIED")
    try:
        for format_, data in (("html", html), ("pdf", pdf)):
            write_output(derived, job.id, job.attempts, output_id(report.id, format_), data)
    except OSError:
        folder = attempt_path(derived, job.id, job.attempts)
        if folder.is_dir():
            rmtree(folder, ignore_errors=True)
        raise Unsupported("REPORT_STORAGE_UNAVAILABLE") from None
    run.invalidate_check()
    run.check()
    case_gate(db)
    lock_chain(db, job.case_id)
    if not eligible(db, job.id):
        db.rollback()
        run.finish("CANCELLED", "NO_LONGER_ELIGIBLE")
        return
    if current_prefix(db, job) != report.custody_digest:
        raise Unsupported("REPORT_CUSTODY_CHANGED")
    if verified:
        for baseline in snapshot["evidence"]:
            state = evidence_source(db, job.case_id, UUID(baseline["id"]))
            if state.integrity != "VERIFIED" or state.preservation != "PRESERVED":
                raise Unsupported("REPORT_EVIDENCE_UNVERIFIED")
    publish(
        db,
        job,
        generated,
        snapshot,
        json_digest(snapshot),
        sha256(html).hexdigest(),
        sha256(pdf).hexdigest(),
        verified,
    )
    event(db, job, "REPORT_CREATED")
    if verified:
        event(db, job, "REPORT_FINALIZED")
    run.finish("COMPLETED")
