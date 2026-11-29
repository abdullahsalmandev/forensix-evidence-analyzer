import os
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from hashlib import sha256
from pathlib import Path

import pytest
import test_custody_evidence as fixtures
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from test_authentication import mutate
from test_cases import create, get
from test_custody_evidence import upload

from app.core.config import WorkerSettings
from app.db.session import build_engine
from app.repositories.analysis import claim, release
from app.services.authentication import now_utc
from app.workers.analysis import process

account = fixtures.account
database = fixtures.database
clients = fixtures.clients
pytestmark = pytest.mark.postgres


@pytest.fixture
def worker_engine():
    engine = build_engine(WorkerSettings())
    yield engine
    engine.dispose()


def run_one(engine, root):
    with (
        engine.connect() as connection,
        Session(
            connection,
            expire_on_commit=False,
            autoflush=False,
        ) as db,
    ):
        job, _ = claim(db)
        try:
            process(db, job, root, lambda: False, lambda: None)
            return str(job.id), job.state
        finally:
            release(db, job.id)


def submit(client, case_route, kind, files):
    result = upload(client, case_route, kind, files)
    assert result.status_code == 201, result.text
    item = result.json()
    response = mutate(client, f"{case_route}/analysis/evidence/{item['id']}", {})
    assert response.status_code == 202, response.text
    return item, response.json()


def test_logical_index_preview_and_scope(clients, worker_engine, tmp_path):
    inv, outsider = clients(), clients()
    case = create(inv).json()
    route = f"/cases/{case['id']}"
    other = create(outsider).json()
    item, job = submit(inv, route, "LOGICAL", [("folder/hello.txt", b"<b>plain</b>")])
    job_path = f"{route}/analysis/jobs/{job['id']}"
    assert run_one(worker_engine, tmp_path) == (job["id"], "COMPLETED")
    detail = get(inv, job_path).json()
    assert detail["processed"] == detail["total"] == 2
    assert detail["pre_verification"] and detail["post_verification"]
    assert get(outsider, job_path).status_code == 404
    assert get(outsider, f"/cases/{other['id']}/analysis/jobs/{job['id']}").status_code == 404
    volume = get(inv, job_path + "/volumes").json()[0]
    assert volume["filesystem"] == "LOGICAL" and volume["sector_size"] is None
    path = f"{job_path}/volumes/{volume['id']}/files"
    folder = get(inv, path).json()["items"][0]
    entry = get(inv, path + f"?parent_id={folder['id']}").json()["items"][0]
    assert entry["component"] == 0 and entry["path"] == "folder/hello.txt"
    preview = path + f"/{entry['id']}/preview"
    assert mutate(inv, preview, {"mode": "text"}).json()["content"] == "<b>plain</b>"
    result = mutate(inv, preview, {"mode": "hex", "length": 2}).json()
    assert result["content"] == "3c62" and result["truncated"]
    assert mutate(inv, preview, {"mode": "hex", "length": 4097}).status_code == 422
    assert mutate(inv, route + "/custody/verify").json()["status"] == "STRUCTURALLY_VALID"
    events = get(inv, route + f"/custody?evidence_id={item['id']}").json()["items"]
    assert {"ANALYSIS_PRECHECK", "ANALYSIS_POSTCHECK", "ANALYSIS_PREVIEW_READ"} <= {
        entry["action"] for entry in events
    }
    assert get(inv, "/dashboard/summary").json()["analysis_counts"]["COMPLETED"] == 1


def test_lease_claim_cancel_and_worker_permissions(clients, database, worker_engine, tmp_path):
    inv = clients()
    case = create(inv).json()
    route = f"/cases/{case['id']}"
    _, job = submit(inv, route, "FILE", [("test.txt", b"test")])
    path = f"{route}/analysis/jobs/{job['id']}"
    with (
        worker_engine.connect() as connection,
        Session(
            connection,
            expire_on_commit=False,
            autoflush=False,
        ) as first,
    ):
        original, _ = claim(first)
        owner, _ = database
        with owner.begin() as db:
            db.execute(
                text("UPDATE forensix.analysis_jobs SET lease_until=:t WHERE id=:id"),
                {
                    "t": now_utc() - timedelta(seconds=1),
                    "id": job["id"],
                },
            )
        with ThreadPoolExecutor(max_workers=3) as workers:

            def compete(_):
                with worker_engine.connect() as other, Session(other) as db:
                    return claim(db)

            assert list(workers.map(compete, range(3))) == [None] * 3
        release(first, original.id)
    assert mutate(inv, path + "/cancel").json()["cancel_requested"] is True
    run_one(worker_engine, tmp_path)
    final = get(inv, path).json()
    assert final["attempts"] == 2 and final["state"] == "CANCELLED"
    assert get(inv, path + "/volumes").status_code == 409
    for statement in (
        "SELECT password_hash FROM forensix.users",
        "SELECT refresh_token_hash FROM forensix.auth_sessions",
        "SELECT * FROM forensix.custody_entries",
        "UPDATE forensix.evidence SET sha256='bad' WHERE FALSE",
    ):
        with worker_engine.connect() as db, pytest.raises(DBAPIError) as exc:
            db.execute(text(statement))
        assert exc.value.orig.sqlstate == "42501"


def test_changed_evidence_blocks_worker_and_retry(clients, database, worker_engine, tmp_path):
    inv = clients()
    route = f"/cases/{create(inv).json()['id']}"
    item, job = submit(inv, route, "FILE", [("test.txt", b"before")])
    owner, _ = database
    with owner.connect() as db:
        storage = db.scalar(
            text("SELECT storage_id FROM forensix.evidence WHERE id=:id"), {"id": item["id"]}
        )
    file = tmp_path / storage.hex / "0000"
    file.chmod(0o640)
    file.write_bytes(b"forged")
    run_one(worker_engine, tmp_path)
    path = f"{route}/analysis/jobs/{job['id']}"
    detail = get(inv, path).json()
    assert detail["state"] == "FAILED" and detail["pre_verification"]
    assert file.read_bytes() == b"forged"
    assert mutate(inv, path + "/retry").status_code == 409


@pytest.mark.parametrize(
    ("filename", "filesystem", "offset"),
    [
        ("ext4.raw", "EXT4", 0),
        ("partitioned.raw", "EXT4", 1048576),
        ("ntfs.raw", "NTFS", 0),
        ("fat32.raw", "FAT32", 0),
        ("exfat.raw", "EXFAT", 0),
    ],
)
def test_raw_filesystem_fixtures(clients, worker_engine, tmp_path, filename, filesystem, offset):
    directory = os.getenv("FORENSIX_ENGINE_FIXTURES")
    if not directory:
        pytest.skip("Requires generated filesystem fixtures")
    raw = (Path(directory) / filename).read_bytes()
    expected = sha256(raw).hexdigest()
    inv = clients()
    route = f"/cases/{create(inv).json()['id']}"
    item, job = submit(inv, route, "RAW", [(filename, raw)])
    assert item["sha256"] == expected
    run_one(worker_engine, tmp_path)
    path = f"{route}/analysis/jobs/{job['id']}"
    volumes = get(inv, path + "/volumes")
    assert volumes.status_code == 200, get(inv, path).json()
    volume = next(v for v in volumes.json() if v["filesystem"] == filesystem)
    assert volume["offset"] == offset
    entries = f"{path}/volumes/{volume['id']}/files"
    rows = get(inv, entries + "?page_size=100").json()["items"]
    if filesystem in ("EXT4", "NTFS", "FAT32"):
        entry = next(row for row in rows if row["name"].lower() == "reference.txt")
        assert entry["inode"] > 0 and entry["allocation"] == "ALLOCATED"
        result = mutate(inv, f"{entries}/{entry['id']}/preview", {"mode": "text"}).json()
        assert result["content"] == "ForensiX reference contents\n"
    if filesystem == "EXT4":
        deleted = next(row for row in rows if row["name"] == "removed.txt")
        assert deleted["allocation"] == "DELETED"
        assert (
            mutate(inv, f"{entries}/{deleted['id']}/preview", {"mode": "hex"}).json()["status"]
            == "UNSUPPORTED"
        )


def test_e01_reader_end_to_end(clients, worker_engine, tmp_path):
    single = os.getenv("FORENSIX_E01_FIXTURE")
    split = os.getenv("FORENSIX_E01_SPLIT_FIXTURES")
    if not single or not split:
        pytest.skip("Requires real single and segmented E01 fixtures")
    inv = clients()
    route = f"/cases/{create(inv).json()['id']}"
    for references in ([Path(single)], sorted(Path(split).glob("*.E0?"))):
        _, job = submit(inv, route, "E01", [(ref.name, ref.read_bytes()) for ref in references])
        run_one(worker_engine, tmp_path)
        path = f"{route}/analysis/jobs/{job['id']}"
        detail = get(inv, path).json()
        assert detail["pre_verification"] and detail["post_verification"], detail
        assert detail["state"] in ("COMPLETED", "PARTIAL"), detail
        volumes = get(inv, path + "/volumes").json()
        if len(references) == 1:
            assert any(volume["filesystem"] == "FAT16" for volume in volumes)
        else:
            assert detail["state"] == "PARTIAL" and volumes[0]["filesystem"] is None


def test_revoked_investigator_cannot_continue_a_claimed_job(clients, worker_engine, tmp_path):
    from app.models.common import UserRole

    inv = clients()
    admin = clients(UserRole.ADMINISTRATOR)
    route = f"/cases/{create(inv).json()['id']}"
    _, view = submit(inv, route, "LOGICAL", [("file.txt", b"synthetic")])
    path = f"{route}/analysis/jobs/{view['id']}"
    membership = get(admin, route + "/members").json()["items"][0]
    with (
        worker_engine.connect() as connection,
        Session(
            connection,
            expire_on_commit=False,
            autoflush=False,
        ) as db,
    ):
        job, _ = claim(db)
        try:
            response = mutate(admin, route + f"/members/{membership['id']}/revoke")
            assert response.status_code == 200, response.text
            process(db, job, tmp_path, lambda: False, lambda: None)
            assert job.state == "CANCELLED" and job.error == "NO_LONGER_ELIGIBLE"
            assert job.pre_verification is None
        finally:
            release(db, job.id)
    assert get(inv, path).status_code == 404
    assert get(admin, path).status_code == 404


def test_closed_case_cancels_queued_work(clients, worker_engine, tmp_path):
    from app.models.common import UserRole

    inv = clients()
    admin = clients(UserRole.ADMINISTRATOR)
    reviewer = clients(UserRole.REVIEWER)
    route = f"/cases/{create(inv).json()['id']}"
    reviewer_id = get(reviewer, "/auth/me").json()["id"]
    assert mutate(admin, route + "/members", {"user_id": reviewer_id}).status_code == 201
    item, view = submit(inv, route, "FILE", [("file.txt", b"synthetic")])
    for client, status in ((inv, "UNDER_ANALYSIS"), (inv, "UNDER_REVIEW"), (reviewer, "CLOSED")):
        version = get(client, route).json()["version"]
        response = mutate(
            client,
            route + "/transitions",
            {
                "status": status,
                "version": version,
                "reason": "Synthetic transition",
            },
        )
        assert response.status_code == 200, response.text
    assert run_one(worker_engine, tmp_path) == (view["id"], "CANCELLED")
    path = f"{route}/analysis/jobs/{view['id']}"
    assert get(reviewer, path).json()["error"] == "NO_LONGER_ELIGIBLE"
    assert mutate(inv, f"{route}/analysis/evidence/{item['id']}", {}).status_code == 409


@pytest.mark.parametrize(
    ("filename", "filesystem", "offset", "partition_table"),
    [
        ("silent-transfer-gpt.raw", "FAT32", 1048576, "16"),
        ("silent-transfer-exfat.raw", "EXFAT", 0, None),
    ],
)
def test_populated_demo_volumes(
    clients, worker_engine, tmp_path, filename, filesystem, offset, partition_table
):
    import json

    fixture = os.getenv("FORENSIX_DEMO_FIXTURES")
    if not fixture:
        pytest.skip("Generate the demo fixture set with --exfat")
    folder = Path(fixture)
    truth = json.loads((folder / "ground-truth.json").read_text())
    raw = (folder / filename).read_bytes()
    inv = clients()
    route = f"/cases/{create(inv).json()['id']}"
    item, job = submit(inv, route, "RAW", [(filename, raw)])
    assert item["sha256"] == truth["images"][filename]["sha256"]
    assert run_one(worker_engine, tmp_path) == (job["id"], "COMPLETED")
    scope = f"{route}/analysis/jobs/{job['id']}"
    volume = next(
        row for row in get(inv, scope + "/volumes").json() if row["filesystem"] == filesystem
    )
    assert volume["offset"] == offset and volume["partition_table"] == partition_table
    entries = f"{scope}/volumes/{volume['id']}/files"
    row = next(row for row in get(inv, entries).json()["items"] if row["name"] == "MARKER.TXT")
    assert row["allocation"] == "ALLOCATED"
    preview = mutate(inv, f"{entries}/{row['id']}/preview", {"mode": "text"}).json()
    assert (
        sha256(preview["content"].encode()).hexdigest() == truth["fixtures"]["MARKER.TXT"]["sha256"]
    )
