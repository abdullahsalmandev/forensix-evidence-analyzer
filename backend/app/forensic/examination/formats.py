"""Bounded format checks. ZIP inspection reads names and at most one small XML member."""

import io
import re
import struct
from itertools import islice
from zipfile import BadZipFile, ZipFile
from zlib import crc32

SIGNATURES = {
    "JPEG": b"\xff\xd8\xff",
    "PNG": b"\x89PNG\r\n\x1a\n",
    "PDF": b"%PDF-",
    "ZIP": b"PK\x03\x04",
}
OFFICE = {
    "DOCX": ("word/document.xml", b"wordprocessingml.document.main+xml"),
    "XLSX": ("xl/workbook.xml", b"spreadsheetml.sheet.main+xml"),
    "PPTX": ("ppt/presentation.xml", b"presentationml.presentation.main+xml"),
}


def archive_format(data: bytes) -> str | None:
    end = data.rfind(b"PK\x05\x06", max(0, len(data) - 65557))
    if end < 0 or end + 22 > len(data):
        return None
    _, disk, start_disk, local, total, _, _, comment = struct.unpack_from("<4s4H2IH", data, end)
    if (
        disk
        or start_disk
        or local != total
        or not 0 < total <= 1024
        or end + 22 + comment != len(data)
    ):
        return None
    try:
        with ZipFile(io.BytesIO(data)) as archive:
            entries = archive.infolist()
            if (
                not entries
                or len(entries) > 1024
                or any(
                    entry.header_offset < 0
                    or data[entry.header_offset : entry.header_offset + 4] != SIGNATURES["ZIP"]
                    for entry in entries
                )
            ):
                return None
            names = {entry.filename for entry in entries}
            if len(names) == len(entries) and {"[Content_Types].xml", "_rels/.rels"} <= names:
                item = archive.getinfo("[Content_Types].xml")
                if item.file_size <= 32768 and not item.flag_bits & 1:
                    with archive.open(item) as stream:
                        xml = stream.read(32769)
                    for name, (member, marker) in OFFICE.items():
                        if member in names and marker in xml:
                            return name
            return "ZIP"
    except (BadZipFile, OSError, ValueError, RuntimeError, NotImplementedError):
        return None


def png_end(data: bytes) -> int | None:
    offset = 8
    image = False
    for _ in range(4096):
        if offset + 12 > len(data):
            return None
        size, kind = struct.unpack_from(">I4s", data, offset)
        end = offset + size + 12
        if end > len(data) or (offset == 8 and (kind != b"IHDR" or size != 13)):
            return None
        if crc32(data[offset + 4 : end - 4]) != int.from_bytes(data[end - 4 : end], "big"):
            return None
        image |= kind == b"IDAT" and size > 0
        if kind == b"IEND":
            return end if size == 0 and image else None
        offset = end
    return None


def jpeg_end(data: bytes) -> int | None:
    offset = 2
    frame = scan = False
    for _ in range(4096):
        if offset + 2 > len(data) or data[offset] != 255:
            return None
        marker = data[offset + 1]
        offset += 2
        if marker == 0xD9:
            return offset if frame and scan else None
        if marker == 255:
            offset -= 1
            continue
        if offset + 2 > len(data):
            return None
        size = int.from_bytes(data[offset : offset + 2], "big")
        if size < 2 or offset + size > len(data):
            return None
        frame |= marker in (0xC0, 0xC1, 0xC2) and size >= 8
        offset += size
        if marker == 0xDA:
            scan = True
            match = re.search(b"\xff[^\x00\xff\xd0-\xd7]", data[offset:])
            if not match:
                return None
            offset += match.start()
    return None


def candidate(kind: str, data: bytes) -> tuple[int, str] | None:
    if kind in ("PNG", "JPEG"):
        end = png_end(data) if kind == "PNG" else jpeg_end(data)
        return (end, kind) if end else None
    if kind == "PDF":
        if not re.match(rb"%PDF-[12]\.[0-9](?:\r|\n)", data):
            return None
        for marker in islice(re.finditer(rb"startxref\s+(\d{1,10})\s+%%EOF", data), 32):
            offset = int(marker[1])
            if offset < marker.start() and (
                data[offset : offset + 4] == b"xref"
                or re.match(rb"\d+\s+\d+\s+obj", data[offset : offset + 80])
            ):
                end = marker.end()
                if data[end : end + 2] == b"\r\n":
                    end += 2
                elif data[end : end + 1] in (b"\n", b"\r"):
                    end += 1
                return end, kind
        return None
    minimum = 0
    for _ in range(32):
        position = data.find(b"PK\x05\x06", minimum)
        if position < 0 or position + 22 > len(data):
            return None
        end = position + 22 + int.from_bytes(data[position + 20 : position + 22], "little")
        if end <= len(data):
            found = archive_format(data[:end])
            if found:
                return end, found
        minimum = position + 4
    return None
