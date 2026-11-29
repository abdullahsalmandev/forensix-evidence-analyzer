import sqlite3
from collections.abc import Callable
from hashlib import sha256
from importlib.metadata import version
from pathlib import Path, PurePosixPath

from app.forensic.analyzers import AnalysisContext
from app.forensic.examination.analyzers import file_reader, read_all
from app.forensic.examination.storage import read_output
from app.forensic.investigation.browser import extract_browser
from app.forensic.investigation.exif import extract_exif
from app.forensic.investigation.records import Observation
from app.forensic.investigation.registry import extract_registry
from app.forensic.investigation.search import compile_search, matches

SEARCH_BYTES = 2 * 1024**2
ARTIFACT_BYTES = 32 * 1024**2
TOTAL_BYTES = 128 * 1024**2
MAX_OBSERVATIONS = 12000


def parser_for(path: str) -> tuple[str, str] | None:
    name = PurePosixPath(path.lower()).name
    if name == "history":
        return "BROWSER", "CHROME"
    if name == "places.sqlite":
        return "BROWSER", "FIREFOX"
    if name in ("system", "software", "ntuser.dat"):
        return "REGISTRY", name
    if Path(name).suffix in (".jpg", ".jpeg", ".tif", ".tiff"):
        return "EXIF", "EXIF"
    return None


def extraction(ctx: AnalysisContext, files: list, emit: Callable) -> None:
    from exifread.core.exceptions import ExifError
    from Registry import Registry, RegistryParse

    budget = TOTAL_BYTES
    count = 0
    handles = {}
    paths = {(volume.id, file.path.lower()) for file, volume in files}
    for file, volume in files:
        ctx.check()
        parser = parser_for(file.path)
        if parser is None or parser[0] not in ctx.config["categories"]:
            continue
        category, application = parser
        library = {
            "BROWSER": f"SQLite {sqlite3.sqlite_version}",
            "REGISTRY": f"python-registry {version('python-registry')}",
            "EXIF": f"ExifRead {version('ExifRead')}",
        }[category]
        ctx.processed += 1
        try:
            if file.size is None or file.size > min(budget, ARTIFACT_BYTES):
                ctx.incomplete = True
                emit(
                    Observation(
                        "EXTRACTION_STATUS",
                        "file",
                        "Artifact file size limit",
                        status="UNSUPPORTED",
                    ),
                    category,
                    application,
                    library,
                    file,
                    volume,
                )
                continue
            budget -= file.size
            read = file_reader(ctx, file, volume, handles, deleted=False)
            data = read_all(read, file.size, ctx.check)
            if category == "BROWSER":
                sidecars = any(
                    (volume.id, file.path.lower() + ext) in paths for ext in ("-wal", "-journal")
                )
                extracted = extract_browser(data, application, ctx.check, sidecars=sidecars)
            elif category == "REGISTRY":
                extracted = extract_registry(data, application, ctx.check)
            else:
                extracted = extract_exif(data, ctx.config.get("timezone_offset_minutes"))
            for row in extracted:
                if count >= MAX_OBSERVATIONS:
                    ctx.incomplete = True
                    return
                ctx.incomplete |= row.status in ("PARTIAL", "FAILED") or any(
                    warning
                    in (
                        "SQLITE_SIDECARS_NOT_REPLAYED",
                        "REGISTRY_LOGS_NOT_REPLAYED",
                        "VISIT_SCHEMA_UNAVAILABLE",
                    )
                    for warning in row.warnings
                )
                emit(row, category, application, library, file, volume)
                count += 1
        except (
            ValueError,
            OSError,
            RuntimeError,
            sqlite3.Error,
            IndexError,
            TypeError,
            OverflowError,
            Registry.RegistryKeyNotFoundException,
            Registry.RegistryValueNotFoundException,
            RegistryParse.RegistryException,
            ExifError,
        ):
            emit(
                Observation(
                    "EXTRACTION_STATUS",
                    "file",
                    "Artifact parser could not read the source",
                    warnings=["MALFORMED_OR_UNSUPPORTED_SOURCE"],
                    status="FAILED",
                ),
                category,
                application,
                library,
                file,
                volume,
            )
            ctx.incomplete = True


def content_search(
    ctx: AnalysisContext,
    files: list,
    derivatives: list,
    root: Path | None,
    emit: Callable,
) -> None:
    config = ctx.config
    compiled = compile_search(config["mode"], config.get("query", ""), config.get("pattern"))
    budget = TOTAL_BYTES
    remaining = 2000
    handles = {}
    exclude_index = config.get("scope") == "DERIVED"
    selected = [(file, volume, None, None) for file, volume in files] if not exclude_index else []
    selected += [(None, None, result, job) for result, job in derivatives]
    for file, volume, result, job in selected:
        ctx.check()
        if remaining <= 0:
            ctx.incomplete = True
            return
        ctx.processed += 1
        size = file.size if file is not None else result.size
        if size is None or size > min(SEARCH_BYTES, budget):
            result_rows = [
                Observation(
                    "SEARCH_STATUS", "source", "Text search byte limit", status="UNSUPPORTED"
                )
            ]
        else:
            budget -= size
            try:
                if file is not None:
                    read = file_reader(ctx, file, volume, handles, deleted=False)
                    data = read_all(read, size, ctx.check)
                else:
                    if root is None:
                        raise OSError
                    with read_output(root, job.id, result.attempt, result.id) as stream:
                        data = stream.read(size + 1)
                    if len(data) != size or sha256(data).hexdigest() != result.sha256:
                        raise OSError
                result_rows = matches(data, compiled, config.get("pattern"), min(remaining, 100))
            except (OSError, ValueError, RuntimeError, OverflowError):
                result_rows = [
                    Observation(
                        "SEARCH_STATUS", "source", "Unable to read source bytes", status="FAILED"
                    )
                ]
        for row in result_rows:
            ctx.incomplete |= row.status in ("PARTIAL", "TIMEOUT", "FAILED", "UNSUPPORTED")
            if row.status == "MATCH":
                remaining -= 1
            emit(row, "SEARCH", "TEXT_SEARCH", f"regex {version('regex')}", file, volume, result)
        ctx.check()
