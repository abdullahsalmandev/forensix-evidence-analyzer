import os
from hashlib import md5, sha256
from io import BytesIO
from pathlib import Path
from zipfile import ZipFile

import pytest
import test_custody_evidence as fixtures
import test_forensic_engine as engine_fixtures
from sqlalchemy.orm import Session
from test_authentication import mutate
from test_cases import create, get

from app.forensic.examination.catalog import compile_rules, parse_digests
from app.forensic.examination.formats import archive_format, candidate
from app.models.common import UserRole
from app.repositories.analysis import claim, release
from app.workers.analysis import process

account = fixtures.account
database = fixtures.database
clients = fixtures.clients
worker_engine = engine_fixtures.worker_engine

RULE = """rule harmless_indicator {
    meta:
        description = "Known synthetic indicator"
    strings:
        $fixture = "abc"
    condition:
        $fixture
}"""


def office():
    content = BytesIO()
    with ZipFile(content, "w") as archive:
        archive.writestr("[Content_Types].xml", "<Type>wordprocessingml.document.main+xml</Type>")
        archive.writestr("_rels/.rels", "<Relationships/>")
        archive.writestr("word/document.xml", "<document/>")
    return content.getvalue()


def test_catalog_and_structural_detection():
    yara = pytest.importorskip("yara")
    assert compile_rules(RULE).match(data=b"xxabc")[0].strings[0].instances[0].offset == 2
    assert not compile_rules(RULE).match(data=b"nothing")
    with pytest.raises(yara.SyntaxError):
        compile_rules("rule broken { condition: }")
    with pytest.raises(ValueError):
        compile_rules('import/* comment */ "pe" rule denied { condition: true }')
    assert parse_digests("md5," + "a" * 32 + "\nMD5," + "A" * 32, "CSV") == {("MD5", "a" * 32)}
    with pytest.raises(ValueError):
        parse_digests("SHA256,xyz", "CSV")
    source = office()
    assert archive_format(source) == "DOCX"
    assert candidate("ZIP", source) == (len(source), "DOCX")
    assert candidate("ZIP", source[:-8]) is None
    assert candidate("PNG", b"\x89PNG\r\n\x1a\n") is None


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
            process(db, job, root, lambda: False, lambda: None, root / "derived")
            return str(job.id), job.state
        finally:
            release(db, job.id)


def queue(client, route, evidence, index, kind, **kwargs):
    response = mutate(
        client,
        f"{route}/examination/evidence/{evidence}",
        {"kind": kind, "index_id": index} | kwargs,
    )
    assert response.status_code == 202, response.text
    return response.json()["id"]


def import_set(admin, kind, layout, name, content):
    response = mutate(
        admin,
        "/detection-sets",
        {
            "kind": kind,
            "layout": layout,
            "name": name,
            "source": "Synthetic test data",
            "version": "1",
            "content": content,
        },
    )
    assert response.status_code == 201, response.text
    return response.json()["id"]


@pytest.mark.postgres
def test_detection_jobs_and_case_isolation(clients, worker_engine, tmp_path):
    inv, admin, outsider = clients(), clients(UserRole.ADMINISTRATOR), clients()
    route = f"/cases/{create(inv).json()['id']}"
    item, indexed = engine_fixtures.submit(
        inv,
        route,
        "LOGICAL",
        [
            ("marker.txt", b"abc"),
            ("correct.docx", office()),
            ("mismatch.pdf", office()),
        ],
    )
    assert run_one(worker_engine, tmp_path) == (indexed["id"], "COMPLETED")
    evidence, index = item["id"], indexed["id"]
    assert mutate(inv, "/detection-sets", {}).status_code == 403
    invalid = {
        "kind": "YARA",
        "layout": "YARA",
        "name": "Invalid",
        "version": "1",
        "source": "Synthetic",
        "content": "rule broken {}",
    }
    assert mutate(admin, "/detection-sets", invalid).status_code == 422
    yara = import_set(admin, "YARA", "YARA", f"Harmless {evidence}", RULE)
    # NIST NSRL published test-vector digests for the byte sequence abc, in RDS CSV layout.
    nsrl = import_set(
        admin,
        "KNOWN_GOOD",
        "NSRL",
        f"NIST vector {evidence}",
        '"SHA-1","MD5","FileName"\n'
        '"A9993E364706816ABA3E25717850C26C9CD0D89D",'
        '"900150983CD24FB0D6963F7D28E17F72","abc"',
    )
    bad = import_set(
        admin, "KNOWN_BAD", "TEXT", f"Conflicting set {evidence}", sha256(b"abc").hexdigest()
    )
    variants = {
        "SIGNATURE_SCAN": ({}, {"correct.docx": "MATCH", "mismatch.pdf": "MISMATCH"}),
        "HASH_SCAN": (
            {"set_ids": [nsrl, bad]},
            {"marker.txt": "CONFLICTING", "correct.docx": "UNKNOWN"},
        ),
        "YARA_SCAN": ({"set_ids": [yara]}, {"marker.txt": "MATCH", "correct.docx": "NO_MATCH"}),
    }
    for kind, (config, expected) in variants.items():
        job_id = queue(inv, route, evidence, index, kind, **config)
        assert run_one(worker_engine, tmp_path) == (job_id, "COMPLETED")
        path = f"{route}/examination/jobs/{job_id}/results"
        rows = {row["name"]: row for row in get(inv, path).json()["items"]}
        assert {name: rows[name]["status"] for name in expected} == expected
        assert get(admin, path).status_code == 404
        assert get(outsider, path).status_code == 404
        if kind == "YARA_SCAN":
            offsets = rows["marker.txt"]["details"]["matches"][0]["offsets"]
            assert offsets == [{"identifier": "$fixture", "offset": 0, "length": 3}]
        if kind == "HASH_SCAN":
            assert {match["algorithm"] for match in rows["marker.txt"]["details"]["matches"]} == {
                "MD5",
                "SHA1",
                "SHA256",
            }
    assert mutate(inv, route + "/custody/verify").json()["status"] == "STRUCTURALLY_VALID"


@pytest.mark.postgres
def test_deleted_recovery_carving_and_authorized_exports(clients, worker_engine, tmp_path):
    fixture = os.getenv("FORENSIX_RECOVERY_FIXTURES")
    if not fixture:
        pytest.skip("Requires the generated synthetic FAT32 recovery fixture")
    folder = Path(fixture)
    original = (folder / "recovery.raw").read_bytes()
    inv, outsider = clients(), clients()
    route = f"/cases/{create(inv).json()['id']}"
    item, indexed = engine_fixtures.submit(inv, route, "RAW", [("recovery.raw", original)])
    assert run_one(worker_engine, tmp_path) == (indexed["id"], "COMPLETED")
    evidence, index = item["id"], indexed["id"]
    rows = get(inv, f"{route}/examination/evidence/{evidence}/deleted?index_id={index}").json()[
        "items"
    ]
    entry = next(row for row in rows if row["path"].lower().endswith("emoved.txt"))
    recovery = queue(inv, route, evidence, index, "RECOVERY", file_ids=[entry["id"]])
    assert run_one(worker_engine, tmp_path) == (recovery, "COMPLETED")
    recovery_url = f"{route}/examination/jobs/{recovery}/results"
    result = get(inv, recovery_url).json()["items"][0]
    assert result["status"] == "RECOVERED", result
    expected = (folder / "removed.txt").read_bytes()
    assert result["md5"] == md5(expected, usedforsecurity=False).hexdigest()
    assert result["sha256"] == sha256(expected).hexdigest()
    assert result["details"]["original_verified"] is False
    export_url = f"{recovery_url}/{result['id']}/export"
    assert mutate(outsider, export_url).status_code == 404
    export = mutate(inv, export_url)
    assert "attachment;" in export.headers["content-disposition"] and export.content == expected

    carving = queue(inv, route, evidence, index, "CARVING", formats=["PNG"])
    assert run_one(worker_engine, tmp_path) == (carving, "COMPLETED")
    rows = get(inv, f"{route}/examination/jobs/{carving}/results").json()["items"]
    recovered = next(row for row in rows if row["status"] == "STRUCTURE_VALIDATED")
    assert recovered["details"]["offset"] == int((folder / "carved-offset.txt").read_text())
    assert recovered["sha256"] == sha256((folder / "reference.png").read_bytes()).hexdigest()
    assert sum(row["status"] == "STRUCTURE_VALIDATED" for row in rows) == 1
    assert any(row["status"] == "UNVALIDATED" for row in rows)
    preserved = next(tmp_path.glob("*/0000"))
    assert preserved.read_bytes() == original
    assert mutate(inv, route + "/custody/verify").json()["status"] == "STRUCTURALLY_VALID"


def test_real_yara_timeout_is_reported():
    pytest.importorskip("yara")
    from app.forensic.examination.analyzers import yara_scan
    from app.models.examination import DetectionSet

    slow = compile_rules(
        "rule slow { condition: for all i in (1..1000000000) : (uint8(i % filesize) == 65) }"
    )
    status, details = yara_scan(slow, b"A" * 32, DetectionSet(digest="a" * 64))
    assert status == "TIMEOUT"
    assert details["rule_set_digest"] == "a" * 64


def synthetic_pdf() -> bytes:
    contents = bytearray(b"%PDF-1.4\n")
    offsets = []
    for index, value in enumerate(
        (
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Count 0 /Kids [] >>",
        ),
        1,
    ):
        offsets.append(len(contents))
        contents.extend(f"{index} 0 obj\n".encode() + value + b"\nendobj\n")
    xref = len(contents)
    contents.extend(b"xref\n0 3\n0000000000 65535 f \n")
    for offset in offsets:
        contents.extend(f"{offset:010d} 00000 n \n".encode())
    contents.extend(f"trailer\n<< /Size 3 /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode())
    return bytes(contents)


def test_generated_contiguous_carving_formats():
    image = pytest.importorskip("PIL.Image")
    from app.forensic.examination.carver import CHUNK, scan

    output = BytesIO()
    image.new("RGB", (1, 1), (10, 20, 30)).save(output, format="JPEG")
    zip_file = BytesIO()
    with ZipFile(zip_file, "w") as archive:
        archive.writestr("reference.txt", b"synthetic")
    candidates = {
        "JPEG": output.getvalue(),
        "PDF": synthetic_pdf(),
        "ZIP": zip_file.getvalue(),
        "DOCX": office(),
    }
    assert all(
        candidate("ZIP" if name == "DOCX" else name, data) == (len(data), name)
        for name, data in candidates.items()
    )
    expected = {}
    media = bytearray(b"\0" * (CHUNK - 2))
    for name, data in candidates.items():
        expected[len(media)] = (name, sha256(data).hexdigest())
        media.extend(data + b"\0" * 256)
    actual = {
        offset: (name, sha256(data).hexdigest())
        for offset, name, status, data in scan(
            lambda offset, count: bytes(media[offset : offset + count]),
            0,
            len(media),
            ["JPEG", "PDF", "ZIP"],
            lambda: None,
        )
        if status == "STRUCTURE_VALIDATED" and data is not None
    }
    assert actual == expected


def test_recovery_distinguishes_partial_and_missing_content(monkeypatch):
    from uuid import uuid4

    from app.forensic.analyzers import AnalysisContext
    from app.forensic.examination import analyzers
    from app.models.analysis import IndexedFile, IndexedVolume

    outcomes = []
    context = AnalysisContext(
        uuid4(),
        uuid4(),
        uuid4(),
        uuid4(),
        None,
        {},
        lambda _: None,
        lambda: None,
    )
    file = IndexedFile(name="deleted.bin", path="deleted.bin", size=10, inode=7)
    args = analyzers.Inputs(
        [(file, IndexedVolume(offset=0))],
        [],
        [],
        lambda _: [],
        lambda _file, _volume, _name, status, _details, content: outcomes.append((status, content)),
    )
    monkeypatch.setattr(analyzers, "file_reader", lambda *_a, **_k: lambda _o, _l: b"part")
    analyzers.recover(context, args)
    monkeypatch.setattr(analyzers, "file_reader", lambda *_a, **_k: lambda _o, _l: b"")
    analyzers.recover(context, args)
    assert outcomes == [("PARTIAL", b"part"), ("UNRECOVERABLE", None)]
