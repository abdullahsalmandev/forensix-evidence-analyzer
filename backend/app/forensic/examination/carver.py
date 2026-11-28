from collections.abc import Callable, Iterator
from struct import unpack_from

from app.forensic.examination.formats import SIGNATURES, candidate
from app.forensic.readers.preserved import Unsupported

CHUNK = 1024 * 1024
MAX_OUTPUT = 8 * CHUNK
MAX_SCAN = 256 * CHUNK
MAX_CANDIDATES = 128


def fat32_free(read: Callable[[int, int], bytes], extent: int, check: Callable) -> Iterator:
    header = read(0, 512)
    if len(header) != 512 or header[510:512] != b"\x55\xaa":
        raise Unsupported("INVALID_FAT32_LAYOUT")
    sector, cluster, reserved, copies, root, small, old_fat = unpack_from("<HBHBHH", header, 11) + (
        unpack_from("<H", header, 22)[0],
    )
    total, sectors_per_fat, flags = unpack_from("<IIH", header, 32)
    if (
        sector not in (512, 1024, 2048, 4096)
        or cluster not in (1, 2, 4, 8, 16, 32, 64, 128)
        or reserved < 1
        or copies not in (1, 2)
        or root
        or small
        or old_fat
        or not sectors_per_fat
        or total * sector > extent
        or flags & 0x80
    ):
        raise Unsupported("UNSUPPORTED_FAT32_LAYOUT")
    fat_bytes = sectors_per_fat * sector
    data_sector = reserved + copies * sectors_per_fat
    count = (total - data_sector) // cluster
    if count < 65525 or fat_bytes > 16 * CHUNK or (count + 2) * 4 > fat_bytes:
        raise Unsupported("FAT32_GEOMETRY_LIMIT")
    fat = read(reserved * sector, fat_bytes)
    if len(fat) != fat_bytes or (
        copies == 2 and fat != read((reserved + sectors_per_fat) * sector, fat_bytes)
    ):
        raise Unsupported("FAT32_COPY_DISAGREEMENT")
    root_cluster = unpack_from("<I", header, 44)[0]
    if (
        not 2 <= root_cluster < count + 2
        or not unpack_from("<I", fat, root_cluster * 4)[0] & 0x0FFFFFFF
    ):
        raise Unsupported("INVALID_FAT32_ROOT")
    start = None
    width = sector * cluster
    for index in range(count + 1):
        if index % 4096 == 0:
            check()
        free = index < count and not unpack_from("<I", fat, (index + 2) * 4)[0] & 0x0FFFFFFF
        if free and start is None:
            start = index
        elif not free and start is not None:
            yield data_sector * sector + start * width, (index - start) * width
            start = None


def scan(
    read: Callable[[int, int], bytes],
    start: int,
    size: int,
    formats: list[str],
    check: Callable,
    progress: Callable[[int], None] = lambda _: None,
) -> Iterator[tuple[int, str, str, bytes | None]]:
    overlap_size = max(map(len, SIGNATURES.values())) - 1
    previous = b""
    last = {kind: -1 for kind in formats}
    covered = -1
    for relative in range(0, size, CHUNK):
        check()
        fresh = read(start + relative, min(CHUNK, size - relative))
        if len(fresh) != min(CHUNK, size - relative):
            raise OSError("Short allocation read")
        progress(len(fresh))
        offset = start + relative - len(previous)
        data = previous + fresh
        # Commit each candidate once even when its header straddles a chunk boundary.
        while True:
            positions = [
                (
                    data.find(SIGNATURES[kind], max(0, last[kind] - offset + 1, covered - offset)),
                    kind,
                )
                for kind in formats
            ]
            matches = [(found, kind) for found, kind in positions if found >= 0]
            if not matches:
                break
            found, kind = min(matches)
            absolute = offset + found
            last[kind] = absolute
            if kind == "ZIP" and absolute < covered:
                continue
            blob = read(absolute, min(MAX_OUTPUT, start + size - absolute))
            outcome = candidate(kind, blob)
            if outcome:
                end, detected = outcome
                covered = absolute + end
                yield absolute, detected, "STRUCTURE_VALIDATED", blob[:end]
            else:
                yield absolute, kind, "UNVALIDATED", None
        previous = data[-overlap_size:]
