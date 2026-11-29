import sqlite3
from collections.abc import Callable, Iterator
from contextlib import closing
from datetime import UTC, datetime, timedelta
from time import monotonic

from app.forensic.investigation.records import Observation, clean

CAP = 2000
EPOCHS = {"CHROME": datetime(1601, 1, 1, tzinfo=UTC), "FIREFOX": datetime(1970, 1, 1, tzinfo=UTC)}


def browser_time(value: object, browser: str) -> datetime | None:
    if type(value) is not int or value <= 0:
        return None
    try:
        return EPOCHS[browser] + timedelta(microseconds=value)
    except OverflowError:
        return None


def tables(db: sqlite3.Connection) -> dict[str, set[str]]:
    expected = (
        "urls",
        "visits",
        "downloads",
        "downloads_url_chains",
        "moz_places",
        "moz_historyvisits",
    )
    accepted = {}
    for name, sql in db.execute(
        "SELECT name, sql FROM sqlite_schema WHERE type='table' "
        "AND name IN ('urls','visits','downloads','downloads_url_chains', "
        "'moz_places','moz_historyvisits')"
    ):
        if (
            name in expected
            and isinstance(sql, str)
            and sql.upper().lstrip().startswith("CREATE TABLE")
        ):
            accepted[name] = {row[1] for row in db.execute(f'PRAGMA table_info("{name}")')}
    return accepted


def statements(schema: dict[str, set[str]], browser: str) -> Iterator[tuple[str, str]]:
    def optional(table: str, alias: str, field: str) -> str:
        return f'{alias}."{field}"' if field in schema.get(table, set()) else "NULL"

    url, visits = ("urls", "visits") if browser == "CHROME" else ("moz_places", "moz_historyvisits")
    time, foreign, transition = (
        ("visit_time", "url", "transition")
        if browser == "CHROME"
        else ("visit_date", "place_id", "visit_type")
    )
    if {"id", "url"} <= schema.get(url, set()):
        yield (
            "BROWSER_URL",
            (
                f"SELECT u.id, u.url, {optional(url, 'u', 'title')}, "
                f'{optional(url, "u", "visit_count")}, NULL, NULL FROM "{url}" u '
                "ORDER BY u.id LIMIT 2001"
            ),
        )
        if {"id", foreign, time} <= schema.get(visits, set()):
            yield (
                "BROWSER_VISIT",
                (
                    f"SELECT v.id, u.url, {optional(url, 'u', 'title')}, "
                    f'{optional(url, "u", "visit_count")}, v."{time}", '
                    f'{optional(visits, "v", transition)} FROM "{visits}" v '
                    f'JOIN "{url}" u ON u.id=v."{foreign}" ORDER BY v.id LIMIT 2001'
                ),
            )
    if browser == "CHROME" and {"id", "start_time"} <= schema.get("downloads", set()):
        path = optional("downloads", "d", "target_path")
        url_field = optional("downloads", "d", "tab_url")
        if {"id", "chain_index", "url"} <= schema.get("downloads_url_chains", set()):
            url_field = (
                "COALESCE((SELECT c.url FROM downloads_url_chains c "
                f"WHERE c.id=d.id ORDER BY c.chain_index DESC LIMIT 1), {url_field})"
            )
        received = optional("downloads", "d", "received_bytes")
        state = optional("downloads", "d", "state")
        yield (
            "BROWSER_DOWNLOAD_STARTED",
            (
                f"SELECT d.id, {url_field}, {path}, {received}, d.start_time, {state} "
                "FROM downloads d ORDER BY d.id LIMIT 2001"
            ),
        )


def extract_browser(
    data: bytes,
    browser: str,
    check: Callable,
    *,
    sidecars: bool = False,
) -> Iterator[Observation]:
    if not data.startswith(b"SQLite format 3\x00") or len(data) < 100:
        raise ValueError("INVALID_SQLITE_HEADER")
    # Serialize working data in memory. No VFS path comes from evidence.
    journal_warning = sidecars or data[18:20] != b"\x01\x01"
    working = data[:18] + b"\x01\x01" + data[20:] if journal_warning else data
    with closing(sqlite3.connect(":memory:")) as db:
        db.deserialize(working)
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA query_only=ON")
        db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 2 * 1024**2)
        deadline = monotonic() + 3
        db.set_progress_handler(lambda: int(monotonic() > deadline), 1000)
        queries = list(statements(tables(db), browser))
        if not queries:
            yield Observation(
                "EXTRACTION_STATUS",
                "database",
                "Unsupported browser schema",
                status="UNSUPPORTED",
                warnings=["MISSING_SUPPORTED_TABLES"],
            )
            return
        warnings = ["SQLITE_SIDECARS_NOT_REPLAYED"] if journal_warning else []
        if not any(subtype == "BROWSER_VISIT" for subtype, _ in queries):
            warnings = [*warnings, "VISIT_SCHEMA_UNAVAILABLE"]
        for subtype, query in queries:
            for count, (identity, url, title, amount, stamp, extra) in enumerate(db.execute(query)):
                if count >= CAP:
                    yield Observation(
                        "EXTRACTION_STATUS",
                        subtype,
                        "Browser row limit reached",
                        status="PARTIAL",
                        warnings=["ROW_LIMIT"],
                    )
                    break
                if count % 64 == 0:
                    check()
                if (
                    type(identity) is not int
                    or subtype != "BROWSER_DOWNLOAD_STARTED"
                    and not isinstance(url, str)
                ):
                    yield Observation(
                        "EXTRACTION_STATUS",
                        f"{subtype}:{count}",
                        "Malformed browser record",
                        status="PARTIAL",
                        warnings=["INVALID_SOURCE_ROW"],
                    )
                    continue
                timestamp = browser_time(stamp, browser)
                values = {
                    "url": clean(url) if isinstance(url, str) else None,
                    "target_path" if subtype == "BROWSER_DOWNLOAD_STARTED" else "title": clean(
                        title
                    )
                    if isinstance(title, str)
                    else None,
                    "received_bytes"
                    if subtype == "BROWSER_DOWNLOAD_STARTED"
                    else "visit_count": amount if type(amount) is int else None,
                    "state" if subtype == "BROWSER_DOWNLOAD_STARTED" else "transition": extra
                    if type(extra) is int
                    else None,
                }
                yield Observation(
                    subtype,
                    f"{subtype}:{identity}",
                    clean(url or title or subtype),
                    values,
                    clean(stamp, 120) if stamp is not None else None,
                    timestamp,
                    f"{browser}_UTC" if timestamp else "UNAVAILABLE",
                    "MICROSECOND" if timestamp else None,
                    warnings
                    + (
                        ["INVALID_BROWSER_TIMESTAMP"]
                        if stamp is not None and timestamp is None
                        else []
                    ),
                )
