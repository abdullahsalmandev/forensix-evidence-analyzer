"""Byte preservation on a trusted local volume. Paths from manifests are display data."""

import os
import re
import stat
import unicodedata
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from fcntl import LOCK_EX, LOCK_NB, flock
from hashlib import md5, sha256
from itertools import islice
from pathlib import Path
from typing import BinaryIO, Protocol
from uuid import UUID
from zlib import adler32

from app.forensic.integrity.canonical import canonical
from app.schemas.evidence import MAX_BYTES, IntakeManifest

CHUNK = 1024 * 1024
EWF_MAGIC = b"EVF\x09\x0d\x0a\xff\x00"


class InvalidIntake(ValueError):
    pass


class Busy(RuntimeError):
    pass


class ComponentFields(Protocol):
    path: str
    size: int
    md5: str
    sha256: str


@dataclass
class Digests:
    size: int
    md5: str
    sha256: str


@dataclass
class Part(Digests):
    path: str


class Hasher:
    def __init__(self) -> None:
        self.size = 0
        self.md5 = md5(usedforsecurity=False)
        self.sha256 = sha256()

    def update(self, block: bytes) -> None:
        self.size += len(block)
        self.md5.update(block)
        self.sha256.update(block)

    def finish(self) -> Digests:
        return Digests(self.size, self.md5.hexdigest(), self.sha256.hexdigest())


def hash_file(
    stream: BinaryIO,
    limit: int = MAX_BYTES,
    check: Callable[[], None] | None = None,
) -> Digests:
    hashes = Hasher()
    while block := stream.read(min(CHUNK, limit - hashes.size + 1)):
        if hashes.size + len(block) > limit:
            raise InvalidIntake("Unexpected stream size")
        hashes.update(block)
        if check is not None:
            check()
    return hashes.finish()


def normalize_path(value: str) -> str:
    value = unicodedata.normalize("NFC", value)
    parts = value.split("/")
    if (
        len(parts) > 32
        or any(c in "\\:" or unicodedata.category(c).startswith("C") for c in value)
        or any(part in ("", ".", "..") or len(part.encode("utf8")) > 255 for part in parts)
    ):
        raise InvalidIntake("Unsafe manifest path")
    return value


def validate_manifest(manifest: IntakeManifest) -> int:
    if "/" in normalize_path(manifest.name):
        raise InvalidIntake("Invalid evidence name")
    for value in (manifest.source, manifest.description):
        if any(unicodedata.category(c) in ("Cc", "Cf", "Cs") and c not in "\n\t" for c in value):
            raise InvalidIntake("Invalid evidence metadata")
    keys = set()
    for part in manifest.files:
        part.path = normalize_path(part.path)
        key = part.path.casefold()
        if key in keys or (manifest.kind != "LOGICAL" and "/" in part.path):
            raise InvalidIntake("Duplicate or nested component")
        keys.add(key)
    if any(any(key.startswith(other + "/") for other in keys) for key in keys):
        raise InvalidIntake("File and directory overlap")
    if manifest.kind in ("RAW", "FILE") and len(keys) != 1:
        raise InvalidIntake("Exactly one component is required")
    if manifest.kind == "RAW" and Path(manifest.files[0].path).suffix.lower() not in {
        ".dd",
        ".img",
        ".raw",
    }:
        raise InvalidIntake("Unsupported RAW extension")
    if manifest.kind == "E01":
        match = re.fullmatch(r"(.+)\.e01", manifest.files[0].path.casefold())
        if (
            match is None
            or len(keys) > 99
            or any(
                part.path.casefold() != f"{match[1]}.e{index:02d}"
                for index, part in enumerate(manifest.files, 1)
            )
        ):
            raise InvalidIntake("E01 segments must be ordered and contiguous")
    total = sum(part.size for part in manifest.files)
    if total > MAX_BYTES:
        raise InvalidIntake("Manifest exceeds byte limit")
    return total


def baseline(kind: str, parts: Sequence[ComponentFields]) -> Digests:
    size = sum(part.size for part in parts)
    if kind in ("RAW", "FILE") and len(parts) == 1:
        return Digests(size, parts[0].md5, parts[0].sha256)
    if kind == "LOGICAL":
        parts = sorted(parts, key=lambda part: part.path)
    hashes = Hasher()
    hashes.update(
        canonical(
            [
                "forensix.evidence.manifest",
                1,
                kind,
                [[part.path, part.size, part.md5, part.sha256] for part in parts],
            ]
        )
    )
    return Digests(size, hashes.md5.hexdigest(), hashes.sha256.hexdigest())


def directory(root: Path, storage_id: UUID, *, staging: bool = False) -> Path:
    root = root.resolve(strict=True)
    name = f".stage-{storage_id.hex}" if staging else storage_id.hex
    target = root / name
    if target.resolve() != target:
        raise InvalidIntake("Unsafe storage directory")
    return target


@contextmanager
def open_part(folder: Path, position: int) -> Iterator[BinaryIO]:
    dir_fd = os.open(folder, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fd = os.open(f"{position:04d}", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
        with os.fdopen(fd, "rb") as stream:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise InvalidIntake("Component is not a regular file")
            yield stream
    finally:
        os.close(dir_fd)


def flush_directory(path: Path) -> None:
    fd = os.open(path, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


@contextmanager
def io_slot(root: Path) -> Iterator[None]:
    for number in range(2):
        fd = os.open(root / f".io-{number}", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            try:
                flock(fd, LOCK_EX | LOCK_NB)
            except BlockingIOError:
                continue
            yield
            return
        finally:
            os.close(fd)
    raise Busy


def inspect_ewf_segment(stream: BinaryIO, size: int, position: int, final: bool) -> None:
    header = stream.read(13)
    if header[:8] != EWF_MAGIC or int.from_bytes(header[9:11], "little") != position + 1:
        raise InvalidIntake("Invalid E01 segment header")
    # EWF1 descriptors are 76 bytes. Follow their forward offsets to the terminal.
    offset = 13
    found_media = False
    for _ in range(262144):
        if offset + 76 > size:
            break
        stream.seek(offset)
        descriptor = stream.read(76)
        if len(descriptor) != 76 or int.from_bytes(descriptor[72:], "little") != adler32(
            descriptor[:72]
        ):
            break
        label = descriptor[:16].rstrip(b"\0")
        found_media |= label == b"table"
        following = int.from_bytes(descriptor[16:24], "little")
        if label in (b"next", b"done"):
            if found_media and label == (b"done" if final else b"next") and offset + 76 == size:
                return
            break
        if following < offset + 76:
            break
        offset = following
    raise InvalidIntake("Incomplete or unsupported E01 segment layout")


class StagedUpload:
    def __init__(self, folder: Path, manifest: IntakeManifest) -> None:
        self.folder = folder
        self.manifest = manifest
        self.position = 0
        self.parts: list[Part] = []
        self.stream: BinaryIO | None = None
        self.hashes = Hasher()

    def write(self, data: bytes) -> None:
        remainder = memoryview(data)
        while self.position < len(self.manifest.files):
            spec = self.manifest.files[self.position]
            needed = spec.size - self.hashes.size
            if needed and not remainder:
                return
            if self.stream is None:
                file = self.folder / f"{self.position:04d}"
                self.stream = file.open("xb")
            chunk = remainder[:needed]
            self.stream.write(chunk)
            self.hashes.update(chunk)
            remainder = remainder[len(chunk) :]
            if self.hashes.size == spec.size:
                self.stream.flush()
                os.fchmod(self.stream.fileno(), 0o440)
                os.fsync(self.stream.fileno())
                self.close()
                digests = self.hashes.finish()
                self.parts.append(Part(digests.size, digests.md5, digests.sha256, spec.path))
                self.position += 1
                self.hashes = Hasher()
        if remainder:
            raise InvalidIntake("Upload exceeds manifest size")

    def close(self) -> None:
        if self.stream is not None:
            self.stream.close()
            self.stream = None

    def verify(self) -> list[Part]:
        self.write(b"")
        if self.position != len(self.manifest.files):
            raise InvalidIntake("Incomplete upload")
        result = read_parts(self.folder, self.parts, self.manifest.kind, inspect_format=True)
        if result != self.parts:
            raise InvalidIntake("Staged copy failed verification")
        flush_directory(self.folder)
        flush_directory(self.folder.parent)
        return result


def read_parts(
    folder: Path,
    parts: Sequence[ComponentFields],
    kind: str,
    *,
    inspect_format: bool = False,
    check: Callable[[], None] | None = None,
) -> list[Part]:
    expected_names = {f"{position:04d}" for position in range(len(parts))}
    if (
        not parts
        or {item.name for item in islice(folder.iterdir(), len(parts) + 1)} != expected_names
    ):
        raise InvalidIntake("Unexpected component layout")
    result = []
    for position, part in enumerate(parts):
        with open_part(folder, position) as stream:
            hashes = hash_file(stream, part.size, check)
            if inspect_format and kind == "E01":
                stream.seek(0)
                inspect_ewf_segment(stream, hashes.size, position, position == len(parts) - 1)
        result.append(Part(hashes.size, hashes.md5, hashes.sha256, part.path))
    return result
