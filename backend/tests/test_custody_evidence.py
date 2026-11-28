import json
import os
import tracemalloc
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from hashlib import md5, sha256
from io import BytesIO
from pathlib import Path
from secrets import token_hex
from uuid import UUID, uuid4

import pytest
import test_authentication as auth_fixtures
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from test_authentication import ORIGIN, mutate, sign_in
from test_cases import create, get

from app.core.config import Settings, WorkerSettings
from app.db.session import build_engine
from app.forensic.intake.storage import (
    CHUNK,
    InvalidIntake,
    StagedUpload,
    directory,
    hash_file,
    validate_manifest,
)
from app.forensic.integrity.canonical import genesis
from app.forensic.integrity.checkpoints import initialize
from app.main import create_app
from app.models.common import UserRole
from app.models.evidence import CustodyEntry
from app.repositories.evidence import entries
from app.schemas.evidence import IntakeManifest, SignedAnchor
from app.security.config import AuthSettings
from app.services.custody import append, check_chain, entry_hash, validate_structure

account = auth_fixtures.account
database = auth_fixtures.database


def test_known_hash_vectors_and_stream_memory():
    digests = hash_file(BytesIO(b"abc"))
    assert digests.md5 == "900150983cd24fb0d6963f7d28e17f72"
    assert digests.sha256 == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

    class RepeatedBytes:
        size = 0

        def read(self, size: int) -> bytes:
            assert size <= CHUNK
            take = min(size, 64 * CHUNK - self.size)
            self.size += take
            return b"x" * take

    tracemalloc.start()
    try:
        assert hash_file(RepeatedBytes()).size == 64 * CHUNK
        assert tracemalloc.get_traced_memory()[1] < 3 * CHUNK
    finally:
        tracemalloc.stop()


def test_deterministic_chain_and_first_invalid():
    case = UUID("91bd7985-8516-4990-8d1e-fdb35f819925")
    row = CustodyEntry(
        case_id=case,
        sequence=1,
        actor_id=UUID("91bd7985-8516-4990-8d1e-fdb35f819926"),
        occurred_at=datetime(2026, 1, 2, 3, 4, 5, 6, tzinfo=UTC),
        action="CASE_CREATED",
        details={"z": None, "a": 1},
        previous_hash=genesis(case),
        version=1,
    )
    golden = sha256(
        b'["forensix.custody.entry",1,"91bd7985-8516-4990-8d1e-fdb35f819925",1,'
        b'"91bd7985-8516-4990-8d1e-fdb35f819926",null,"2026-01-02T03:04:05.000006Z",'
        b'"CASE_CREATED",null,{"a":1,"z":null},"' + genesis(case).encode() + b'"]'
    ).hexdigest()
    row.entry_hash = entry_hash(row)
    assert row.entry_hash == golden
    assert validate_structure(case, [row], {1: {golden}}) == (1, None, golden)
    assert validate_structure(case, [row], {2: {golden}})[:2] == (2, "TRUNCATED")
    row.action = "CASE_UPDATED"
    assert validate_structure(case, [row], {})[:2] == (1, "ENTRY_HASH")
    row.entry_hash = entry_hash(row)
    assert validate_structure(case, [row], {1: {golden}})[:2] == (1, "CHECKPOINT_HEAD")
    row.sequence = 2
    assert validate_structure(case, [row], {})[:2] == (1, "SEQUENCE")
    row.sequence = 1
    row.previous_hash = "0" * 64
    assert validate_structure(case, [row], {})[:2] == (1, "GENESIS")


def manifest(kind, paths, name="Sample"):
    return {
        "kind": kind,
        "name": name,
        "source": "Synthetic source",
        "description": "Fixture",
        "files": [{"path": path, "size": len(data)} for path, data in paths],
    }


@pytest.mark.parametrize(
    "paths",
    [
        ["../target"],
        ["/absolute"],
        ["nested\\file"],
        ["drive:target"],
        ["A", "a"],
        ["a", "a/b"],
        ["\u00e9", "e\u0301"],
        ["\ud800"],
    ],
)
def test_rejects_unsafe_and_duplicate_paths(paths):
    with pytest.raises((InvalidIntake, ValidationError)):
        validate_manifest(
            IntakeManifest.model_validate(
                manifest(
                    "LOGICAL",
                    [(path, b"") for path in paths],
                )
            )
        )


def test_storage_symlink_and_incomplete_ewf(tmp_path):
    storage_id = uuid4()
    (tmp_path / storage_id.hex).symlink_to(tmp_path.parent, target_is_directory=True)
    with pytest.raises(InvalidIntake):
        directory(tmp_path, storage_id)
    invalid = IntakeManifest.model_validate(manifest("E01", [("image.E02", b"abc")]))
    with pytest.raises(InvalidIntake):
        validate_manifest(invalid)
    invalid = IntakeManifest.model_validate(manifest("E01", [("image.E01", b"abc")]))
    upload = StagedUpload(tmp_path, invalid)
    upload.write(b"abc")
    with pytest.raises(InvalidIntake):
        upload.verify()


@pytest.fixture
def clients(account, tmp_path):
    keys = tmp_path / "signing.key"
    derived = tmp_path / "derived"
    derived.mkdir()
    initialize(keys)
    settings = Settings(
        forensix_preserved_root=tmp_path, forensix_custody_key=keys, forensix_derived_root=derived
    )
    auth = AuthSettings(signing_secret=token_hex(32), origin=ORIGIN)
    opened = []

    def start(role=UserRole.INVESTIGATOR):
        _, username = account(role)
        client = TestClient(create_app(settings, auth), base_url=ORIGIN)
        client.__enter__()
        opened.append(client)
        assert sign_in(client, username).status_code == 200
        return client

    yield start
    for client in reversed(opened):
        client.__exit__(None, None, None)


def upload(client, route, kind, files, *, override=None):
    token = get(client, "/auth/csrf").json()["token"]
    return client.post(
        f"/api/v1{route}/evidence",
        headers={
            "Origin": ORIGIN,
            "X-CSRF-Token": token,
            "Content-Type": "application/octet-stream",
            "X-Evidence-Manifest": json.dumps(manifest(kind, files)),
        },
        content=override if override is not None else b"".join(data for _, data in files),
    )


@pytest.mark.postgres
def test_intake_integrity_scope_and_checkpoint(clients, database, tmp_path):
    owner, api = database
    investigator = clients()
    outsider = clients()
    admin = clients(UserRole.ADMINISTRATOR)
    reviewer = clients(UserRole.REVIEWER)
    case = create(investigator).json()
    route = f"/cases/{case['id']}"
    outsider_case = create(outsider).json()
    assert upload(outsider, route, "RAW", [("image.dd", b"abc")]).status_code == 404
    assert upload(investigator, route, "E01", [("image.E01", b"bad")]).status_code == 422
    assert not list(tmp_path.glob(".stage-*"))
    interrupted = upload(
        investigator, route, "RAW", [("image.dd", b"abc")], override=(part for part in [b"a"])
    )
    assert interrupted.status_code == 422
    assert not list(tmp_path.glob(".stage-*"))

    response = upload(investigator, route, "RAW", [("image.dd", b"abc")])
    assert response.status_code == 201, response.text
    item = response.json()
    assert item["sha256"] == sha256(b"abc").hexdigest()
    assert item["md5"] == md5(b"abc", usedforsecurity=False).hexdigest()
    assert item["integrity"] == "VERIFIED" and "storage_id" not in item
    repeated = upload(investigator, route, "RAW", [("image.dd", b"xyz")])
    assert repeated.status_code == 201 and repeated.json()["number"] == item["number"] + 1
    logical = upload(investigator, route, "LOGICAL", [("dir/a", b""), ("nested/b", b"payload")])
    assert logical.status_code == 201, logical.text
    assert logical.json()["sha256"] != sha256(b"payload").hexdigest()
    detail = route + "/evidence/" + item["id"]
    assert get(investigator, route + "/evidence/totals").json() == {"count": 3, "size": 13}
    assert get(admin, detail).status_code == 404
    assert get(admin, route + "/custody").status_code == 404
    assert get(reviewer, detail).status_code == 404
    response = get(outsider, f"/cases/{outsider_case['id']}/evidence/{item['id']}")
    assert response.status_code == 404
    assert get(investigator, "/dashboard/summary").json()["evidence_count"] == 3

    assert mutate(investigator, route + "/custody/verify").json()["status"] == "STRUCTURALLY_VALID"
    checkpoint = mutate(investigator, route + "/custody/checkpoints")
    assert checkpoint.status_code == 201, checkpoint.text
    checkpoint_route = route + "/custody/checkpoints/" + checkpoint.json()["id"]
    export = get(investigator, checkpoint_route + "/export").json()
    assert export["algorithm"] == "Ed25519"
    assert (
        mutate(investigator, checkpoint_route + "/verify").json()["status"] == "CHECKPOINT_VERIFIED"
    )
    signature = export["checkpoint"]["signature"]
    bad = export["checkpoint"] | {
        "signature": ("0" if signature[0] != "0" else "1") + signature[1:]
    }
    assert mutate(investigator, route + "/custody/verify", bad).json()["reason"] == "SIGNATURE"

    with owner.connect() as db:
        storage_id = db.scalar(
            text("SELECT storage_id FROM forensix.evidence WHERE id=:id"),
            {"id": item["id"]},
        )
    preserved = tmp_path / storage_id.hex / "0000"
    assert preserved.read_bytes() == b"abc"
    assert mutate(investigator, detail + "/verify").json()["result"] == "VERIFIED"
    preserved.chmod(0o640)
    preserved.write_bytes(b"bad")
    mismatch = mutate(investigator, detail + "/verify").json()
    assert mismatch["result"] == "FAILED" and mismatch["expected_sha256"] == item["sha256"]
    assert mismatch["calculated_sha256"] == sha256(b"bad").hexdigest()
    assert get(investigator, detail).json()["integrity"] == "FAILED"
    assert get(investigator, detail).json()["sha256"] == item["sha256"]
    preserved.write_bytes(b"abc")
    assert mutate(investigator, detail + "/verify").json()["result"] == "VERIFIED"
    assert get(investigator, detail).json()["integrity"] == "FAILED"
    assert get(investigator, detail + "/verifications").json()["total"] == 3
    assert get(investigator, route + f"/custody?evidence_id={item['id']}").json()["total"] == 5
    for statement in (
        "UPDATE forensix.custody_entries SET action='ALTERED' WHERE FALSE",
        "DELETE FROM forensix.custody_entries WHERE FALSE",
        "TRUNCATE forensix.custody_entries",
        "UPDATE forensix.evidence SET sha256='altered' WHERE FALSE",
        "DELETE FROM forensix.custody_checkpoints WHERE FALSE",
    ):
        with api.begin() as db, pytest.raises(DBAPIError) as exc:
            db.execute(text(statement))
        assert exc.value.orig.sqlstate == "42501"
    worker = build_engine(WorkerSettings())
    try:
        with worker.connect() as db, pytest.raises(DBAPIError) as exc:
            db.execute(text("SELECT * FROM forensix.custody_entries"))
        assert exc.value.orig.sqlstate == "42501"
    finally:
        worker.dispose()


@pytest.mark.postgres
def test_per_case_append_serializes_without_global_write_guard(clients, database, tmp_path):
    _, api = database
    case = create(clients()).json()
    case_id = UUID(case["id"])
    actor = UUID(case["lead_investigator"]["id"])

    def write(index: int):
        with Session(api, autoflush=False) as db, db.begin():
            append(db, case_id, actor, "SYNTHETIC_EVENT", {"index": index})

    with ThreadPoolExecutor(max_workers=6) as writers:
        list(writers.map(write, range(12)))

    with Session(api) as db:
        result = check_chain(db, case_id, tmp_path / "signing.key")
        assert result.status == "STRUCTURALLY_VALID" and result.sequence == 15
        rows = db.scalars(entries(case_id).order_by(CustodyEntry.sequence)).all()
        shuffled = [rows[1], rows[0], *rows[2:]]
        assert validate_structure(case_id, shuffled, {})[:2] == (1, "SEQUENCE")
        assert validate_structure(case_id, [rows[0], *rows[2:]], {})[:2] == (2, "SEQUENCE")


@pytest.mark.postgres
def test_migration_import_when_synthetic_preexisting_case_available(database, tmp_path):
    owner, _ = database
    with Session(owner) as db:
        case_id = db.scalar(
            text("SELECT id FROM forensix.cases WHERE case_number = 'FX-2026-990001'")
        )
        if case_id is None:
            pytest.skip("Requires a pre-0004 synthetic history snapshot")
        row = db.scalar(select(CustodyEntry).where(CustodyEntry.case_id == case_id))
        assert row.sequence == 1 and row.action == "HISTORICAL_IMPORT"
        assert row.system_actor == "migration:0004" and row.actor_id is None
        assert row.details["event_count"] == 1
        assert check_chain(db, case_id, tmp_path / "absent.key").status == "STRUCTURALLY_VALID"


@pytest.mark.postgres
def test_real_e01_fixture(clients):
    fixture = os.getenv("FORENSIX_E01_FIXTURE")
    if not fixture:
        pytest.skip("Requires the documented synthetic E01 reference fixture")
    path = Path(fixture)
    data = path.read_bytes()
    assert (
        sha256(data).hexdigest()
        == "f435137492191daecda71f75d24bbbc2672899ad2b29088c47167e16de6b20f2"
    )
    client = clients()
    route = f"/cases/{create(client).json()['id']}"
    response = upload(client, route, "E01", [(path.name, data)])
    assert response.status_code == 201, response.text
    item = response.json()
    assert item["media_status"] == "HASHED"
    assert (
        item["media_sha256"] == "aad4777bc9cee7fd00440dc6ad9153ec04a3f327b83ffe6c4bb200894b89496f"
    )
    assert item["media_md5"] == "dc7a44ab3c5b76b131997c72e7b62a11"
    detail = get(client, f"{route}/evidence/{item['id']}").json()
    assert detail["components"][0]["sha256"] == sha256(data).hexdigest()


@pytest.mark.postgres
def test_segmented_e01_reference_matches_published_media_digest(clients):
    fixture_dir = os.getenv("FORENSIX_E01_SPLIT_FIXTURES")
    if not fixture_dir:
        pytest.skip("Requires the documented synthetic segmented E01 reference set")
    files = [
        (path.name, path.read_bytes())
        for path in (Path(fixture_dir) / f"encase6-split.E{number:02d}" for number in range(1, 5))
    ]
    client = clients()
    route = f"/cases/{create(client).json()['id']}"
    assert upload(client, route, "E01", files[:-1]).status_code == 422
    assert upload(client, route, "E01", files[:1] + files[2:]).status_code == 422
    response = upload(client, route, "E01", files)
    assert response.status_code == 201, response.text
    item = response.json()
    assert item["media_status"] == "HASHED"
    assert item["media_sha256"] == (
        "770be732aafc4962c6940a2076c35471419621d9d6ca57cda60cbd6e82a8b36f"
    )
    evidence = get(client, f"{route}/evidence/{item['id']}").json()
    assert [part["path"] for part in evidence["components"]] == [name for name, _ in files]
    assert [part["sha256"] for part in evidence["components"]] == [
        sha256(data).hexdigest() for _, data in files
    ]


@pytest.mark.postgres
def test_pending_publication_and_closed_case_reverification(clients, database, monkeypatch):
    owner, _ = database
    investigator = clients()
    reviewer = clients(UserRole.REVIEWER)
    admin = clients(UserRole.ADMINISTRATOR)
    case = create(investigator).json()
    route = f"/cases/{case['id']}"
    reviewer_id = get(reviewer, "/auth/me").json()["id"]
    assert mutate(admin, route + "/members", {"user_id": reviewer_id}).status_code == 201
    with monkeypatch.context() as patch:

        def fail_publish(*_):
            raise OSError("simulated publication error")

        patch.setattr("app.services.evidence.os.rename", fail_publish)
        assert upload(investigator, route, "FILE", [("fixture", b"abc")]).status_code == 503
    pending = get(investigator, route + "/evidence").json()["items"][0]
    assert pending["preservation"] == pending["integrity"] == "PENDING"
    detail = f"{route}/evidence/{pending['id']}"
    assert get(reviewer, detail).status_code == 200
    assert mutate(reviewer, detail + "/reconcile").status_code == 403
    assert mutate(investigator, detail + "/verify").status_code == 409
    assert mutate(investigator, detail + "/reconcile").json()["integrity"] == "VERIFIED"

    def move(client, status, reason=None):
        version = get(client, route).json()["version"]
        response = mutate(
            client,
            route + "/transitions",
            {
                "status": status,
                "version": version,
                "reason": reason,
            },
        )
        assert response.status_code == 200, response.text

    move(investigator, "UNDER_ANALYSIS")
    move(investigator, "UNDER_REVIEW")
    move(reviewer, "CLOSED", "Synthetic closure")
    assert upload(investigator, route, "FILE", [("fixture", b"closed")]).status_code == 409
    assert mutate(investigator, detail + "/verify").json()["result"] == "VERIFIED"
    move(admin, "ARCHIVED", "Synthetic archival")
    assert mutate(investigator, detail + "/verify").json()["result"] == "VERIFIED"
    assert mutate(reviewer, detail + "/verify").status_code == 403
    assert get(investigator, route).json()["status"] == "ARCHIVED"
    with owner.connect() as db:
        assert (
            db.scalar(
                text("SELECT integrity FROM forensix.evidence WHERE id=:id"),
                {"id": pending["id"]},
            )
            == "VERIFIED"
        )


@pytest.mark.postgres
def test_retained_checkpoint_detects_database_rewrite_and_truncation(clients, database, tmp_path):
    investigator = clients()
    case = create(investigator).json()
    case_id = UUID(case["id"])
    route = f"/cases/{case_id}"
    response = mutate(investigator, route + "/custody/checkpoints")
    assert response.status_code == 201
    anchor = SignedAnchor.model_validate(response.json())
    key = tmp_path / "signing.key"

    owner, _ = database
    with Session(owner, autoflush=False) as db:
        rows = db.scalars(entries(case_id).order_by(CustodyEntry.sequence)).all()
        db.execute(
            text("DELETE FROM forensix.custody_checkpoints WHERE case_id=:id"), {"id": case_id}
        )
        rows[0].details = {"substitution": "synthetic"}
        previous = genesis(case_id)
        for row in rows:
            row.previous_hash = previous
            row.entry_hash = entry_hash(row)
            previous = row.entry_hash
        db.flush()
        assert check_chain(db, case_id, key).status == "STRUCTURALLY_VALID"
        assert check_chain(db, case_id, key, anchor).reason == "CHECKPOINT_HEAD"
        db.delete(rows[-1])
        db.flush()
        result = check_chain(db, case_id, key, anchor)
        assert result.reason == "TRUNCATED"
        assert result.first_invalid == anchor.sequence
        db.rollback()
