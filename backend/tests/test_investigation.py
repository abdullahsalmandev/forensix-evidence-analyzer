import os
import sqlite3
from datetime import UTC, datetime
from io import BytesIO
from pathlib import Path

import pytest
import test_custody_evidence as fixtures
import test_forensic_engine as engine_fixtures
from test_authentication import mutate
from test_cases import create, get
from test_examination import run_one

from app.forensic.investigation.browser import browser_time, extract_browser
from app.forensic.investigation.exif import extract_exif
from app.forensic.investigation.registry import extract_registry
from app.forensic.investigation.search import compile_search, matches
from app.models.common import UserRole

account = fixtures.account
database = fixtures.database
clients = fixtures.clients
worker_engine = engine_fixtures.worker_engine


def browser_fixture(kind: str) -> bytes:
    with sqlite3.connect(":memory:") as db:
        if kind == "CHROME":
            db.executescript("""
                CREATE TABLE urls(id INTEGER PRIMARY KEY, url TEXT, title TEXT,
                                  visit_count INTEGER);
                CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER,
                                    transition INTEGER);
                CREATE TABLE downloads(id INTEGER PRIMARY KEY, start_time INTEGER,
                                       target_path TEXT, received_bytes INTEGER, state INTEGER);
                CREATE TABLE downloads_url_chains(id INTEGER, chain_index INTEGER, url TEXT);
                INSERT INTO urls VALUES(9, 'https://chrome.example.test/', 'Chrome fixture', 3);
                INSERT INTO visits VALUES(2, 9, 13348540800000000, 1);
                INSERT INTO visits VALUES(3, 9, 'invalid', 2);
                INSERT INTO downloads VALUES(4, 13348540802000000, '/downloads/example.txt', 17, 1);
                INSERT INTO downloads_url_chains VALUES(4, 0, 'https://download.example.test/file');
            """)
        else:
            db.executescript("""
                CREATE TABLE moz_places(id INTEGER PRIMARY KEY, url TEXT, title TEXT);
                CREATE TABLE moz_historyvisits(id INTEGER PRIMARY KEY, place_id INTEGER,
                                               visit_date INTEGER, visit_type INTEGER);
                INSERT INTO moz_places VALUES(1, 'https://firefox.example.test/',
                                              'Firefox fixture');
                INSERT INTO moz_historyvisits VALUES(2, 1, 1704067201000000, 1);
            """)
        return db.serialize()


def exif_fixture(offset=None) -> bytes:
    from PIL import Image
    from PIL.TiffImagePlugin import IFDRational

    tags = Image.Exif()
    tags[271] = "Fixture Camera"
    tags[272] = "Model A"
    tags[274] = 1
    tags[34853] = {
        1: "N",
        2: tuple(IFDRational(v, 1) for v in (45, 30, 0)),
        3: "W",
        4: tuple(IFDRational(v, 1) for v in (73, 0, 0)),
    }
    tags[34665] = {36867: "2024:01:02 03:04:05", 36868: "2024:01:03 04:05:06", 40962: 2, 40963: 2}
    if offset:
        tags[34665][36881] = offset
    data = BytesIO()
    Image.new("RGB", (2, 2)).save(data, "JPEG", exif=tags)
    return data.getvalue()


def test_chrome_firefox_and_missing_schema():
    chrome = list(extract_browser(browser_fixture("CHROME"), "CHROME", lambda: None))
    firefox = list(
        extract_browser(browser_fixture("FIREFOX"), "FIREFOX", lambda: None, sidecars=True)
    )
    visit = next(row for row in chrome if row.subtype == "BROWSER_VISIT")
    assert visit.occurred_at == datetime(2024, 1, 1, tzinfo=UTC)
    assert visit.raw_time == "13348540800000000" and visit.values["visit_count"] == 3
    assert next(row for row in chrome if row.source_ref == "BROWSER_VISIT:3").occurred_at is None
    download = next(row for row in chrome if row.subtype == "BROWSER_DOWNLOAD_STARTED")
    assert download.values["url"] == "https://download.example.test/file"
    assert download.values["received_bytes"] == 17
    assert firefox[1].occurred_at == datetime(2024, 1, 1, 0, 0, 1, tzinfo=UTC)
    assert "SQLITE_SIDECARS_NOT_REPLAYED" in firefox[1].warnings
    assert browser_time(2**63 - 1, "FIREFOX") is None
    with sqlite3.connect(":memory:") as db:
        db.execute("CREATE TABLE unrelated(test TEXT)")
        assert (
            list(extract_browser(db.serialize(), "CHROME", lambda: None))[0].status == "UNSUPPORTED"
        )
    with pytest.raises(ValueError):
        list(extract_browser(b"malformed", "CHROME", lambda: None))


def test_exif_raw_timezone_and_missing_tags():
    image = pytest.importorskip("PIL.Image")
    data = exif_fixture()
    rows = list(extract_exif(data, None))
    assert rows[0].values["make"] == "Fixture Camera"
    assert rows[0].values["latitude"] == 45.5 and rows[0].values["longitude"] == -73
    assert rows[1].occurred_at is None and rows[1].interpretation == "TIMEZONE_UNCERTAIN"
    assert list(extract_exif(data, 300))[1].occurred_at == datetime(
        2024, 1, 1, 22, 4, 5, tzinfo=UTC
    )
    assert list(extract_exif(exif_fixture("+01:30"), 300))[1].occurred_at == datetime(
        2024,
        1,
        2,
        1,
        34,
        5,
        tzinfo=UTC,
    )
    empty = BytesIO()
    image.new("RGB", (1, 1)).save(empty, "JPEG")
    assert list(extract_exif(empty.getvalue(), None))[0].status == "UNSUPPORTED"


def test_bom_offsets_boundary_patterns_and_regex_timeout():
    regex = pytest.importorskip("regex")
    from app.forensic.examination.analyzers import BLOCK

    text = b"x" * (BLOCK - 3) + b"findme"
    rows = list(matches(text, compile_search("KEYWORD", "findme", None), None, 3))
    assert rows[0].values["offset"] == BLOCK - 3
    data = "α email user@example.test".encode("utf-16")
    assert list(matches(data, compile_search("PATTERN", "", "EMAIL"), "EMAIL", 5))[0].values[
        "offset"
    ] == 2 + len("α email ".encode("utf-16-le"))
    source = b"https://example.test/ 192.0.2.10 999.999.0.1 +1-202-555-0181"
    for pattern, expected in {
        "URL": "https://example.test/",
        "IPV4": "192.0.2.10",
        "PHONE": "+1-202-555-0181",
    }.items():
        rows = list(matches(source, compile_search("PATTERN", "", pattern), pattern, 5))
        assert rows[0].values["match"] == expected
    with pytest.raises(regex.error):
        compile_search("REGEX", "(", None)
    rows = list(matches(b"a" * 20000 + b"!", compile_search("REGEX", "(a+)+$", None), None, 2))
    assert rows[-1].status == "TIMEOUT"


def test_real_registry_usb_fixture():
    sample = os.getenv("FORENSIX_SYSTEM_HIVE")
    if not sample:
        pytest.skip("Requires generated REGF SYSTEM fixture")
    rows = list(extract_registry(Path(sample).read_bytes(), "system", lambda: None))
    row = next(item for item in rows if item.subtype == "USB_STORAGE_KEY")
    assert "ControlSet002" in row.source_ref and "FixtureSerial" in row.source_ref
    assert row.values["registry_values"]["FriendlyName"]["value"] == "Synthetic USB"
    assert row.interpretation == "REGISTRY_KEY_LAST_WRITE"
    assert row.occurred_at and row.occurred_at.tzinfo is UTC
    assert int(row.raw_time) > 0


@pytest.mark.postgres
def test_live_artifacts_search_timeline_and_scope(clients, worker_engine, tmp_path):
    pytest.importorskip("PIL.Image")
    pytest.importorskip("regex")
    inv, outsider, admin = clients(), clients(), clients(UserRole.ADMINISTRATOR)
    case = create(inv).json()
    path = f"/cases/{case['id']}"
    root = path + "/investigation"
    sources = [
        ("Chrome/History", browser_fixture("CHROME")),
        ("Firefox/places.sqlite", browser_fixture("FIREFOX")),
        ("photos/capture.jpg", exif_fixture()),
        ("Notes/indicator.txt", "α cobalt-needle".encode("utf-16")),
    ]
    item, index = engine_fixtures.submit(inv, path, "LOGICAL", sources)
    assert run_one(worker_engine, tmp_path)[1] == "COMPLETED"
    evidence = item["id"]
    artifact = mutate(
        inv,
        f"{root}/evidence/{evidence}/artifacts",
        {
            "index_id": index["id"],
            "categories": ["BROWSER", "EXIF"],
        },
    )
    assert artifact.status_code == 202, artifact.text
    assert run_one(worker_engine, tmp_path)[1] == "COMPLETED"
    decoded = get(inv, root + f"/records?job_id={artifact.json()['id']}").json()
    assert len(decoded["items"]) == 9
    record = next(row for row in decoded["items"] if row["subtype"] == "BROWSER_VISIT")
    assert record["source_index"] == index["id"]
    assert get(inv, root + "/records/" + record["id"]).status_code == 200
    assert get(outsider, root + "/records/" + record["id"]).status_code == 404
    assert get(admin, root + "/records").status_code == 404

    timeline = mutate(inv, root + "/timeline", {"category": "BROWSER", "order": "asc"})
    assert timeline.status_code == 200, timeline.text
    assert [row["event_type"] for row in timeline.json()["items"]] == [
        "BROWSER_VISIT",
        "BROWSER_VISIT",
        "BROWSER_DOWNLOAD_STARTED",
    ]
    filtered = mutate(
        inv,
        root + "/timeline",
        {
            "start": "2024-01-01T00:00:01Z",
            "end": "2024-01-01T00:00:02Z",
            "evidence_id": evidence,
            "query": "firefox",
        },
    )
    assert filtered.json()["total"] == 1
    uncertain = mutate(inv, root + "/timeline", {"view": "UNCERTAIN", "category": "EXIF"})
    assert uncertain.json()["total"] == 2
    assert all(row["occurred_at"] is None for row in uncertain.json()["items"])
    assert mutate(inv, root + "/timeline", {"view": "INVESTIGATION"}).json()["total"] >= 4

    lookup = mutate(inv, root + "/lookup", {"mode": "EXTENSION", "query": ".txt"})
    assert lookup.json()["items"][0]["description"] == "Notes/indicator.txt"
    assert mutate(inv, root + "/lookup", {"mode": "ARTIFACT", "query": "Chrome fixture"}).json()[
        "total"
    ]
    invalid = mutate(
        inv,
        f"{root}/evidence/{evidence}/search",
        {
            "index_id": index["id"],
            "mode": "REGEX",
            "query": "(",
        },
    )
    assert invalid.status_code == 422
    content = mutate(
        inv,
        f"{root}/evidence/{evidence}/search",
        {
            "index_id": index["id"],
            "mode": "KEYWORD",
            "query": "cobalt-needle",
        },
    )
    assert content.status_code == 202, content.text
    assert run_one(worker_engine, tmp_path)[1] == "PARTIAL"
    rows = get(inv, root + f"/records?job_id={content.json()['id']}").json()["items"]
    found = next(row for row in rows if row["status"] == "MATCH")
    assert found["values"]["offset"] == 6 and found["file_id"]
    assert found["values"]["basis"] == "DECODED_TEXT"
    assert mutate(inv, path + "/custody/verify").json()["status"] == "STRUCTURALLY_VALID"


@pytest.mark.parametrize(
    ("filename", "subtype", "value", "expected"),
    [
        ("SOFTWARE", "OS_VERSION_KEY", "ProductName", "Synthetic Windows"),
        ("SOFTWARE", "INSTALLED_APPLICATION_KEY", "DisplayName", "Synthetic App"),
        ("NTUSER.DAT", "RECENT_DOCS_KEY", "1", "recent.txt"),
    ],
)
def test_genuine_hives_os_applications_and_recent_documents(filename, subtype, value, expected):
    seed = os.getenv("FORENSIX_SYSTEM_HIVE")
    if not seed or not (fixture := Path(seed).with_name(filename)).exists():
        pytest.skip("Requires the generated REGF hive fixtures")
    row = next(
        item
        for item in extract_registry(fixture.read_bytes(), filename.lower(), lambda: None)
        if item.subtype == subtype
    )
    assert row.values["registry_values"][value]["value"] == expected
    assert row.interpretation == "REGISTRY_KEY_LAST_WRITE"


@pytest.mark.postgres
def test_published_derivative_text_and_exact_hash_lookup(clients, worker_engine, tmp_path):
    pytest.importorskip("regex")
    from hashlib import sha256

    fixture = os.getenv("FORENSIX_RECOVERY_FIXTURES")
    if not fixture:
        pytest.skip("Requires the synthetic FAT32 recovery fixture")
    directory = Path(fixture)
    inv = clients()
    route = f"/cases/{create(inv).json()['id']}"
    root = route + "/investigation"
    item, index = engine_fixtures.submit(
        inv,
        route,
        "RAW",
        [("recovery.raw", (directory / "recovery.raw").read_bytes())],
    )
    assert run_one(worker_engine, tmp_path)[1] == "COMPLETED"
    evidence = item["id"]
    deleted = get(inv, f"{route}/examination/evidence/{evidence}/deleted?index_id={index['id']}")
    source = next(row for row in deleted.json()["items"] if row["name"].endswith("emoved.txt"))
    request = mutate(
        inv,
        f"{route}/examination/evidence/{evidence}",
        {
            "kind": "RECOVERY",
            "index_id": index["id"],
            "file_ids": [source["id"]],
        },
    )
    assert request.status_code == 202
    assert run_one(worker_engine, tmp_path)[1] == "COMPLETED"
    options = get(inv, f"{root}/evidence/{evidence}/derivatives").json()["items"]
    assert len(options) == 1
    derivative = options[0]["id"]
    digest = sha256((directory / "removed.txt").read_bytes()).hexdigest()
    matched = mutate(
        inv, root + "/lookup", {"mode": "HASH", "query": digest, "evidence_id": evidence}
    )
    assert matched.status_code == 200, matched.text
    assert matched.json()["items"][0]["id"] == derivative
    search = mutate(
        inv,
        f"{root}/evidence/{evidence}/search",
        {
            "index_id": index["id"],
            "mode": "KEYWORD",
            "query": "deleted fixture",
            "scope": "DERIVED",
            "derivative_ids": [derivative],
        },
    )
    assert search.status_code == 202, search.text
    assert run_one(worker_engine, tmp_path)[1] == "COMPLETED"
    rows = get(inv, root + f"/records?job_id={search.json()['id']}").json()["items"]
    assert rows[0]["derivative_id"] == derivative and rows[0]["file_id"] is None
    assert rows[0]["values"]["offset"] == 6
