from hashlib import sha256
from uuid import UUID

import pytest
import test_custody_evidence as fixtures
import test_forensic_engine as engine_fixtures
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from test_authentication import mutate
from test_cases import assign, create, get, transition
from test_examination import run_one

from app.forensic.examination.storage import attempt_path
from app.models.common import UserRole
from app.services.reports import output_id

account = fixtures.account
database = fixtures.database
clients = fixtures.clients
worker_engine = engine_fixtures.worker_engine
pytestmark = pytest.mark.postgres


def payload(title, *finding_ids, mode="FINAL"):
    return {
        "title": title,
        "scope": "Synthetic filesystem and custody verification",
        "executive_summary": "Fixture observations are documented below.",
        "conclusion": "No attribution is established.",
        "mode": mode,
        "finding_ids": finding_ids,
        "sections": ["FILESYSTEM_INDEX", "TIMELINE"],
    }


def test_finding_and_immutable_report_from_actual_index(clients, database, worker_engine, tmp_path):
    pytest.importorskip("weasyprint")
    investigator = clients()
    reviewer = clients(UserRole.REVIEWER)
    admin = clients(UserRole.ADMINISTRATOR)
    outsider = clients()
    case = create(investigator, title="Reporting fixture").json()
    base = f"/cases/{case['id']}"
    uid = get(reviewer, "/auth/me").json()["id"]
    assert assign(admin, case["id"], uid).status_code == 201
    hostile = "<script>fixture<script>" + "x" * 96 + ".txt"
    item = fixtures.upload(investigator, base, "FILE", [(hostile, b"abc")])
    assert item.status_code == 201, item.text
    evidence = item.json()["id"]
    other = create(outsider).json()
    foreign = fixtures.upload(
        outsider, f"/cases/{other['id']}", "FILE", [("outside.txt", b"outside")]
    )
    job_route = f"{base}/analysis/evidence/{evidence}"
    index = mutate(investigator, job_route, {})
    assert index.status_code == 202, index.text
    job = index.json()["id"]
    assert run_one(worker_engine, tmp_path) == (job, "COMPLETED")
    runs = f"{base}/analysis/jobs/{job}"
    volume = get(investigator, f"{runs}/volumes").json()[0]["id"]
    records = get(investigator, f"{runs}/volumes/{volume}/files").json()["items"]
    identity = next(row["id"] for row in records if row["name"] == hostile)
    data = {
        "title": "Observation before snapshot",
        "observation": "<img src='https://invalid.example/report'>",
        "interpretation": "Analyst-authored assessment",
        "severity": "HIGH",
        "references": [{"source": "FILE", "id": identity}, {"source": "EVIDENCE", "id": evidence}],
    }
    path = f"{base}/findings"
    failures = data | {"references": [{"source": "EVIDENCE", "id": foreign.json()["id"]}]}
    assert mutate(investigator, path, failures).status_code == 404
    assert mutate(reviewer, path, data).status_code == 403
    assert get(admin, path).status_code == 404
    result = mutate(investigator, path, data)
    assert result.status_code == 201, result.text
    finding = result.json()
    assert len(finding["references"]) == 2
    assert finding["references"][0]["attempt"] == 1
    fpath = f"{path}/{finding['id']}"
    review = fpath + "/review"
    assert mutate(investigator, review, {"revision": 1, "action": "SUBMIT"}).status_code == 200
    assert mutate(investigator, fpath, data | {"revision": 1}, method="PUT").status_code == 409
    assert (
        mutate(
            investigator, review, {"revision": 2, "action": "CONFIRM", "comment": "No"}
        ).status_code
        == 403
    )
    assert (
        mutate(
            reviewer,
            review,
            {"revision": 2, "action": "RETURN", "comment": "Clarify interpretation."},
        ).status_code
        == 200
    )
    assert (
        get(reviewer, fpath + "/revisions").json()["items"][0]["comment"]
        == "Clarify interpretation."
    )
    report_path = f"{base}/reports"
    request = payload("Verified synthetic examination", finding["id"])
    assert mutate(investigator, report_path, request).status_code == 409
    assert mutate(investigator, f"{base}/custody/checkpoints").status_code == 201
    assert mutate(reviewer, report_path, request).status_code == 403
    queued = mutate(investigator, report_path, request)
    assert queued.status_code == 202, queued.text
    report = queued.json()
    assert report["custody_status"] == "CHECKPOINT_VERIFIED"
    assert report["trusted_through"] <= report["covered_sequence"]
    assert report["version"] == 1
    update = mutate(
        investigator, fpath, data | {"revision": 3, "title": "Later amendment"}, method="PUT"
    )
    assert update.status_code == 200, update.text
    assert run_one(worker_engine, tmp_path) == (report["job_id"], "COMPLETED")
    published = f"{report_path}/{report['id']}"
    final = get(reviewer, published).json()
    assert final["status"] == "FINALIZED" and final["verified"]
    assert final["covered_sequence"] == report["covered_sequence"]
    assert get(reviewer, published + "/verify").json() == {
        "snapshot_valid": True,
        "html_valid": True,
        "pdf_valid": True,
    }
    assert mutate(admin, published + "/download/html").status_code == 404
    assert mutate(outsider, published + "/download/pdf").status_code == 404
    assert reviewer.post(f"/api/v1{published}/download/html").status_code == 403
    html = mutate(reviewer, published + "/download/html")
    assert html.status_code == 200, html.text
    assert sha256(html.content).hexdigest() == final["html_sha256"]
    assert hostile not in html.text
    assert "&lt;script&gt;fixture&lt;script&gt;" in html.text and "&lt;img" in html.text
    assert "Observation before snapshot" in html.text and "Later amendment" not in html.text
    pdf = mutate(reviewer, published + "/download/pdf")
    assert (
        pdf.content.startswith(b"%PDF-") and sha256(pdf.content).hexdigest() == final["pdf_sha256"]
    )
    totals = get(investigator, base + "/workflow-summary").json()
    assert (totals["findings"], totals["reports"], totals["jobs"]) == (1, 1, 1)
    assert get(admin, base + "/workflow-summary").status_code == 404
    assert get(admin, "/dashboard/summary").json()["workflow"] is None
    assert get(outsider, "/dashboard/summary").json()["workflow"]["reports"] == 0
    entries = get(reviewer, f"{base}/custody?page_size=100").json()["items"]
    for action in ("REPORT_REQUESTED", "REPORT_CREATED", "REPORT_FINALIZED", "REPORT_EXPORTED"):
        assert any(
            entry["action"] == action and entry["sequence"] > report["covered_sequence"]
            for entry in entries
        )
    report_file = (
        attempt_path(tmp_path / "derived", UUID(report["job_id"]), 1)
        / output_id(UUID(report["id"]), "pdf").hex
    )
    report_file.chmod(0o600)
    report_file.write_bytes(b"synthetic output tamper")
    assert get(reviewer, published + "/verify").json()["pdf_valid"] is False
    assert mutate(reviewer, published + "/download/pdf").status_code == 409
    assert (
        transition(investigator, get(investigator, base).json(), "UNDER_ANALYSIS").status_code
        == 200
    )
    assert (
        transition(investigator, get(investigator, base).json(), "UNDER_REVIEW").status_code == 200
    )
    assert (
        transition(
            reviewer, get(reviewer, base).json(), "CLOSED", "Synthetic review complete."
        ).status_code
        == 200
    )
    assert mutate(investigator, report_path, request).status_code == 409
    assert mutate(investigator, path, data).status_code == 409
    assert get(reviewer, published).json()["status"] == "FINALIZED"


def test_report_diagnostic_records_tampered_bytes_and_invalid_custody(
    clients, database, worker_engine, tmp_path
):
    pytest.importorskip("weasyprint")
    owner, _ = database
    investigator = clients()
    case = create(investigator).json()
    base = f"/cases/{case['id']}"
    evidence = fixtures.upload(investigator, base, "FILE", [("a.txt", b"abc")]).json()["id"]
    with owner.begin() as db:
        identity = db.scalar(
            text("SELECT storage_id FROM forensix.evidence WHERE id=:id"), {"id": evidence}
        )
    original = tmp_path / identity.hex / "0000"
    original.chmod(0o600)
    original.write_bytes(b"xyz")
    assert mutate(investigator, f"{base}/custody/checkpoints").status_code == 201
    path = f"{base}/reports"
    final = mutate(investigator, path, payload("Prerequisite test")).json()
    assert run_one(worker_engine, tmp_path) == (final["job_id"], "FAILED")
    assert (
        get(investigator, path + "/" + final["id"]).json()["warnings"][-1]
        == "REPORT_EVIDENCE_UNVERIFIED"
    )
    with owner.begin() as db:
        db.execute(
            text("""
            UPDATE forensix.custody_entries SET details='{}'
            WHERE case_id=:id AND sequence=2
        """),
            {"id": case["id"]},
        )
    assert mutate(investigator, path, payload("Broken chain")).status_code == 409
    draft = mutate(
        investigator, path, payload("Diagnostic warning report", mode="DIAGNOSTIC")
    ).json()
    assert draft["version"] == 2
    assert run_one(worker_engine, tmp_path) == (draft["job_id"], "COMPLETED")
    draft_path = path + "/" + draft["id"]
    status = get(investigator, draft_path).json()
    assert status["status"] == "DIAGNOSTIC" and not status["verified"]
    assert "EVIDENCE_INTEGRITY_WARNINGS" in status["warnings"]
    assert status["custody_status"] == "INVALID"
    assert get(investigator, base + "/workflow-summary").json()["integrity_warnings"] == 1
    assert get(investigator, path + "/" + final["id"]).json()["status"] == "FAILED"


def test_reporting_worker_privileges(worker_engine):
    with worker_engine.connect() as connection:
        for query in (
            "SELECT * FROM forensix.findings",
            "SELECT * FROM forensix.examination_reports",
            "SELECT * FROM forensix.report_outputs",
            "SELECT * FROM forensix.custody_entries",
            "SELECT * FROM forensix.users",
            "UPDATE forensix.examination_reports SET title='changed' WHERE FALSE",
            "DELETE FROM forensix.report_outputs WHERE FALSE",
        ):
            with pytest.raises(DBAPIError):
                connection.execute(text(query))
            connection.rollback()


def test_pdf_renderer_blocks_file_and_network_resources(tmp_path, caplog):
    pytest.importorskip("weasyprint")

    from app.reporting.render import pdf_document

    stylesheet = tmp_path / "hide.css"
    stylesheet.write_text("body{display:none}", encoding="utf-8")
    markup = (
        f'<link rel="stylesheet" href="{stylesheet.as_uri()}">'
        '<link rel="stylesheet" href="https://forensix.invalid/remote.css">'
        "<p>Visible synthetic content</p>"
    )
    assert pdf_document(markup).startswith(b"%PDF-")
    blocked = [
        record.message
        for record in caplog.records
        if "Report resource retrieval is disabled" in record.message
    ]
    assert len(blocked) == 2
    assert any(stylesheet.as_uri() in message for message in blocked)
    assert any("https://forensix.invalid/remote.css" in message for message in blocked)


@pytest.mark.parametrize(
    ("fault", "expected_error"),
    [
        ("changed_evidence", "REPORT_EVIDENCE_UNVERIFIED"),
        ("storage_full", "REPORT_STORAGE_UNAVAILABLE"),
    ],
)
def test_report_publication_failures_leave_no_download(
    clients, database, worker_engine, tmp_path, monkeypatch, fault, expected_error
):
    pytest.importorskip("weasyprint")
    from errno import ENOSPC

    from app.workers import reports

    owner, _ = database
    investigator = clients()
    base = f"/cases/{create(investigator).json()['id']}"
    evidence = fixtures.upload(investigator, base, "FILE", [("a.txt", b"abc")]).json()["id"]
    assert mutate(investigator, f"{base}/custody/checkpoints").status_code == 201
    if fault == "changed_evidence":
        with owner.begin() as db:
            identity = db.scalar(
                text("SELECT storage_id FROM forensix.evidence WHERE id=:id"), {"id": evidence}
            )
        preserved = tmp_path / identity.hex / "0000"
        render = reports.render

        def mutate_after_render(*args):
            outputs = render(*args)
            preserved.chmod(0o600)
            preserved.write_bytes(b"xyz")
            return outputs

        monkeypatch.setattr(reports, "render", mutate_after_render)
    else:
        write_output = reports.write_output
        writes = 0

        def exhaust_on_second_write(*args):
            nonlocal writes
            writes += 1
            if writes == 2:
                raise OSError(ENOSPC, "Synthetic space exhaustion")
            write_output(*args)

        monkeypatch.setattr(reports, "write_output", exhaust_on_second_write)
    report = mutate(investigator, f"{base}/reports", payload("Interrupted publication")).json()
    assert run_one(worker_engine, tmp_path) == (report["job_id"], "FAILED")
    path = f"{base}/reports/{report['id']}"
    saved = get(investigator, path).json()
    assert not saved["verified"] and saved["warnings"][-1] == expected_error
    assert mutate(investigator, path + "/download/html").status_code == 409
    assert not list((tmp_path / "derived").iterdir())
