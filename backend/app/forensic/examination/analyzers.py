from bisect import bisect_right
from collections.abc import Callable
from dataclasses import dataclass
from hashlib import md5, sha1, sha256
from itertools import islice
from typing import Any

from app.forensic.analyzers import AnalysisContext
from app.forensic.examination.carver import MAX_CANDIDATES, MAX_OUTPUT, MAX_SCAN, fat32_free, scan
from app.forensic.examination.catalog import compile_rules
from app.forensic.examination.formats import archive_format
from app.forensic.readers.preserved import Unsupported, tsk_image
from app.models.analysis import IndexedFile, IndexedVolume
from app.models.examination import DetectionSet

BLOCK = 256 * 1024
MAX_FILE = 32 * 1024**2
MIME = {
    "image/jpeg": "JPEG",
    "image/png": "PNG",
    "image/gif": "GIF",
    "application/pdf": "PDF",
    "application/zip": "ZIP",
    "application/x-dosexec": "PE",
    "application/vnd.microsoft.portable-executable": "PE",
    "text/plain": "TEXT",
    "application/x-executable": "ELF",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document": "DOCX",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": "XLSX",
    "application/vnd.openxmlformats-officedocument.presentationml.presentation": "PPTX",
}
EXTENSIONS = {
    "JPEG": {"jpg", "jpeg", "jpe"},
    "PNG": {"png"},
    "GIF": {"gif"},
    "PDF": {"pdf"},
    "ZIP": {"zip"},
    "DOCX": {"docx"},
    "XLSX": {"xlsx"},
    "PPTX": {"pptx"},
    "PE": {"exe", "dll", "sys", "ocx", "scr"},
    "ELF": {"elf", "so", "bin"},
}


@dataclass
class Inputs:
    files: list[tuple[IndexedFile, IndexedVolume]]
    volumes: list[IndexedVolume]
    sets: list[DetectionSet]
    lookup: Callable[[dict[str, str]], list[dict[str, str]]]
    emit: Callable[..., None]


def file_reader(
    ctx: AnalysisContext,
    file: IndexedFile,
    volume: IndexedVolume,
    handles: dict,
    *,
    deleted: bool,
    locations: list | None = None,
) -> Callable[[int, int], bytes]:
    if file.component is not None and not deleted:
        if ctx.reader.kind not in ("LOGICAL", "FILE") or not 0 <= file.component < len(
            ctx.reader.parts
        ):
            raise ValueError("UNSAFE_COMPONENT")
        part = ctx.reader.parts[file.component]
        if part.path != file.path or part.size != file.size:
            raise ValueError("SOURCE_CHANGED")
        stream = ctx.reader.streams[file.component]

        def read(offset: int, length: int) -> bytes:
            stream.seek(offset)
            return stream.read(length)

        return read
    if file.inode is None or not volume.filesystem or ctx.reader.media_size is None:
        raise ValueError("MISSING_FILE_REFERENCE")
    if volume.offset < 0 or volume.offset + volume.size > ctx.reader.media_size:
        raise ValueError("INVALID_VOLUME")
    import pytsk3 as tsk

    if volume.id not in handles:
        image = tsk_image(tsk, ctx.reader, volume.offset, volume.size)
        handles[volume.id] = image, tsk.FS_Info(image)
    _, filesystem = handles[volume.id]
    item = filesystem.open_meta(inode=file.inode)
    meta = item.info.meta
    flag = tsk.TSK_FS_META_FLAG_UNALLOC if deleted else tsk.TSK_FS_META_FLAG_ALLOC
    if (
        meta is None
        or not meta.flags & flag
        or meta.type != tsk.TSK_FS_META_TYPE_REG
        or meta.size != file.size
        or file.source_sequence is not None
        and meta.seq != file.source_sequence
    ):
        raise ValueError("STALE_METADATA")
    if deleted:
        # TSK can return synthesized zeros for sparse or missing allocation runs.
        attributes = [
            attribute
            for attribute in item
            if attribute.info.type
            in (
                tsk.TSK_FS_ATTR_TYPE_DEFAULT,
                tsk.TSK_FS_ATTR_TYPE_NTFS_DATA,
            )
            and not attribute.info.name
        ]
        if len(attributes) != 1:
            raise ValueError("AMBIGUOUS_DATA_ATTRIBUTE")
        attribute = attributes[0]
        if attribute.info.flags & (
            tsk.TSK_FS_ATTR_SPARSE | tsk.TSK_FS_ATTR_COMP | tsk.TSK_FS_ATTR_ENC
        ):
            raise ValueError("UNSUPPORTED_DATA_LAYOUT")
        if not attribute.info.flags & tsk.TSK_FS_ATTR_RES:
            if volume.filesystem != "FAT32":
                raise ValueError("UNVERIFIED_PHYSICAL_ALLOCATION")
            runs = list(islice(attribute, 1025))
            if not runs or len(runs) > 1024:
                raise ValueError("MISSING_OR_EXCESSIVE_EXTENTS")
            if any(
                run.flags & tsk.TSK_FS_ATTR_RUN_FLAG_SPARSE or run.addr <= 0 or run.len <= 0
                for run in runs
            ):
                raise ValueError("SPARSE_OR_MISSING_EXTENT")
            free_key = ("free", volume.id)
            if free_key not in handles:

                def read_relative(offset: int, size: int) -> bytes:
                    if offset < 0 or size < 0 or offset + size > volume.size:
                        raise OSError("Invalid FAT32 read")
                    return ctx.reader.read(volume.offset + offset, size)

                free = list(islice(fat32_free(read_relative, volume.size, ctx.check), 65537))
                if len(free) > 65536:
                    raise ValueError("ALLOCATION_MAP_FRAGMENT_LIMIT")
                handles[free_key] = free
            free = handles[free_key]
            unit = filesystem.info.block_size
            expected_run = 0
            for run in runs:
                offset, length = run.addr * unit, run.len * unit
                slot = bisect_right(free, (offset, volume.size + 1)) - 1
                if run.offset != expected_run or slot < 0 or offset + length > sum(free[slot]):
                    raise ValueError("REALLOCATED_OR_NONCONTIGUOUS_LOGICAL_EXTENT")
                expected_run += run.len
                if locations is not None:
                    locations.append({"offset": volume.offset + offset, "length": length})
            if expected_run * unit < file.size:
                raise ValueError("INCOMPLETE_EXTENT_MAP")
    return item.read_random


def read_all(read: Callable, size: int, check: Callable) -> bytes:
    data = bytearray()
    for offset in range(0, size, BLOCK):
        check()
        block = read(offset, min(BLOCK, size - offset))
        data.extend(block)
        if len(block) != min(BLOCK, size - offset):
            raise OSError("Short file content")
    return bytes(data)


def recover(ctx: AnalysisContext, args: Inputs) -> None:
    handles = {}
    budget = 64 * 1024**2
    for file, volume in args.files:
        ctx.check()
        status = "UNRECOVERABLE"
        content = bytearray()
        details: dict[str, Any] = {
            "method": "TSK_METADATA",
            "original_verified": False,
            "inode": file.inode,
            "expected_size": file.size,
            "partition_offset": volume.offset,
            "path": file.path,
        }
        try:
            if file.size is None or file.size <= 0:
                raise ValueError("NO_RECOVERABLE_SIZE")
            if file.size > min(MAX_OUTPUT, budget):
                raise ValueError("RECOVERY_SIZE_LIMIT")
            locations: list[dict[str, int]] = []
            read = file_reader(ctx, file, volume, handles, deleted=True, locations=locations)
            details["source_extents"] = locations
            for offset in range(0, file.size, BLOCK):
                ctx.check()
                wanted = min(file.size - offset, BLOCK)
                chunk = read(offset, wanted)
                content.extend(chunk)
                if len(chunk) != wanted:
                    break
            status = (
                "RECOVERED"
                if len(content) == file.size
                else "PARTIAL"
                if content
                else "UNRECOVERABLE"
            )
        except (ValueError, Unsupported) as exc:
            details["reason"] = str(exc)
        except (OSError, RuntimeError, OverflowError):
            status = "PARTIAL" if content else "FAILED"
            details["reason"] = "READ_ERROR"
        budget -= len(content)
        args.emit(file, volume, file.name, status, details, bytes(content) if content else None)
        ctx.processed += 1


def carve(ctx: AnalysisContext, args: Inputs) -> None:
    if ctx.reader.media_size is None:
        raise Unsupported("LOGICAL_HAS_NO_UNALLOCATED_SPACE")
    budget = MAX_SCAN

    def progress(size: int) -> None:
        ctx.processed += size
        ctx.check()

    candidates = 0
    output = 0
    supported = False
    for volume in args.volumes:
        if volume.filesystem != "FAT32":
            ctx.incomplete = True
            continue
        if args.volumes and budget <= 0:
            return

        def read(offset: int, length: int) -> bytes:
            if offset < 0 or length < 0 or offset + length > volume.size:
                raise OSError("Invalid partition read")
            return ctx.reader.read(volume.offset + offset, length)

        try:
            for offset, extent in fat32_free(read, volume.size, ctx.check):
                supported = True
                size = min(budget, extent)
                for absolute, kind, status, content in scan(
                    read,
                    offset,
                    size,
                    ctx.config["formats"],
                    ctx.check,
                    progress,
                ):
                    output += len(content) if content is not None else 0
                    if output > 64 * 1024**2:
                        ctx.incomplete = True
                        return
                    args.emit(
                        None,
                        volume,
                        f"candidate.{kind.lower()}",
                        status,
                        {
                            "method": "FAT32_FREE_CLUSTER_CONTIGUOUS",
                            "offset": volume.offset + absolute,
                            "format": kind,
                            "original_verified": False,
                        },
                        content,
                    )
                    candidates += 1
                    if candidates >= MAX_CANDIDATES:
                        ctx.incomplete = True
                        return
                budget -= size
                ctx.check()
                if not budget:
                    ctx.incomplete = True
                    return
            supported = True
        except Unsupported:
            ctx.incomplete = True
    if not supported:
        raise Unsupported("NO_SUPPORTED_FAT32_VOLUME")


def signature(read: Callable, file: IndexedFile, ctx: AnalysisContext) -> tuple[str, dict]:
    import magic

    extension = file.name.rpartition(".")[2].lower() if "." in file.name else ""
    header = read(0, min(file.size or 0, 65536))
    mime = magic.from_buffer(header, mime=True)
    found = MIME.get(mime)
    if mime == "application/zip" or header.startswith(b"PK\x03\x04"):
        if (file.size or 0) > MAX_OUTPUT:
            return "UNSUPPORTED", {
                "extension": extension,
                "mime": mime,
                "reason": "ZIP_INSPECTION_LIMIT",
            }
        found = archive_format(read_all(read, file.size or 0, ctx.check))
    status = "UNKNOWN"
    if found in EXTENSIONS and extension:
        status = "MATCH" if extension in EXTENSIONS[found] else "MISMATCH"
    return status, {
        "extension": extension,
        "mime": mime,
        "format": found,
        "header_hex": header[:16].hex(),
    }


def hash_file(read: Callable, size: int, ctx: AnalysisContext, args: Inputs) -> tuple[str, dict]:
    hashes = {
        "MD5": md5(usedforsecurity=False),
        "SHA1": sha1(usedforsecurity=False),
        "SHA256": sha256(),
    }
    for offset in range(0, size, BLOCK):
        ctx.check()
        wanted = min(size - offset, BLOCK)
        data = read(offset, wanted)
        if len(data) != wanted:
            raise OSError("Short file content")
        for hash_value in hashes.values():
            hash_value.update(data)
    observed = {algorithm: hash_value.hexdigest() for algorithm, hash_value in hashes.items()}
    matches = args.lookup(observed)
    kinds = {match["kind"] for match in matches}
    status = "CONFLICTING" if len(kinds) > 1 else next(iter(kinds), "UNKNOWN")
    return status, {"hashes": observed, "matches": matches}


def yara_scan(rules, data: bytes, stamp: DetectionSet) -> tuple[str, dict]:
    import yara

    try:
        matches = rules.match(data=data, timeout=2)
    except yara.TimeoutError:
        return "TIMEOUT", {"rule_set_digest": stamp.digest}
    results = [
        {
            "rule": match.rule,
            "namespace": match.namespace,
            "meta": {key: str(value)[:200] for key, value in list(match.meta.items())[:16]},
            "offsets": [
                {
                    "identifier": string.identifier,
                    "offset": item.offset,
                    "length": item.matched_length,
                }
                for string in match.strings[:16]
                for item in string.instances[:16]
            ][:64],
        }
        for match in matches[:64]
    ]
    return ("MATCH" if results else "NO_MATCH"), {
        "matches": results,
        "rule_set_digest": stamp.digest,
        "rule_set_version": stamp.version,
        "truncated": len(matches) > 64,
    }


def examine(kind: str, ctx: AnalysisContext, args: Inputs) -> None:
    if kind == "RECOVERY":
        return recover(ctx, args)
    if kind == "CARVING":
        return carve(ctx, args)
    handles = {}
    selected = args.sets[0] if kind == "YARA_SCAN" else None
    rules = compile_rules(selected.rules or "") if selected else None
    data_budget = 256 * 1024**2
    for file, volume in args.files:
        ctx.check()
        details: dict = {"path": file.path}
        try:
            if file.size is None or file.size > min(MAX_FILE, data_budget):
                status = "UNSUPPORTED"
                details["reason"] = "FILE_SIZE_LIMIT"
                ctx.incomplete = True
            else:
                data_budget -= file.size
                read = file_reader(ctx, file, volume, handles, deleted=False)
                if kind == "SIGNATURE_SCAN":
                    status, found = signature(read, file, ctx)
                elif kind == "HASH_SCAN":
                    status, found = hash_file(read, file.size, ctx, args)
                else:
                    assert selected is not None
                    status, found = yara_scan(rules, read_all(read, file.size, ctx.check), selected)
                details.update(found)
                ctx.incomplete |= status in ("ERROR", "TIMEOUT", "UNSUPPORTED")
        except (OSError, RuntimeError, ValueError, OverflowError):
            status = "ERROR"
            details["reason"] = "FILE_READ_OR_SCAN_ERROR"
            ctx.incomplete = True
        args.emit(file, volume, file.name, status, details, None)
        ctx.processed += 1
