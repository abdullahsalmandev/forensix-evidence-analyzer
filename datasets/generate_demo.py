"""Generate fictional Operation Silent Transfer evidence in a new directory."""

import argparse
import json
import os
import sqlite3
import struct
import subprocess
from datetime import UTC, datetime
from hashlib import md5, sha256
from pathlib import Path

from PIL import Image

STAMP = datetime(2024, 1, 1, tzinfo=UTC)
SIZE = 40 * 1024**2
SENTINEL = b"Silent Transfer demo marker"
ROOT_FILES = (
    "History",
    "places.sqlite",
    "CAPTURE.JPG",
    "MOVED.TXT",
    "MARKER.TXT",
    "REMOVED.TXT",
)


def command(*args: str, script: str | None = None) -> None:
    env = os.environ | {"TZ": "UTC", "LC_ALL": "C", "MTOOLSRC": "/dev/null"}
    subprocess.run(
        args, check=True, env=env, input=script, text=True, stdout=subprocess.DEVNULL
    )


def browser(path: Path, chrome: bool) -> None:
    sql = (
        """
        CREATE TABLE urls(id INTEGER PRIMARY KEY,url TEXT,title TEXT,visit_count INTEGER);
        CREATE TABLE visits(id INTEGER PRIMARY KEY,url INTEGER,visit_time INTEGER,transition INTEGER);
        INSERT INTO urls VALUES(1,'https://transfer.example.test/chrome','Synthetic transfer',1);
        INSERT INTO visits VALUES(1,1,13348540800000000,1);
        """
        if chrome
        else """
        CREATE TABLE moz_places(id INTEGER PRIMARY KEY,url TEXT,title TEXT);
        CREATE TABLE moz_historyvisits(id INTEGER PRIMARY KEY,place_id INTEGER,
                                      visit_date INTEGER,visit_type INTEGER);
        INSERT INTO moz_places VALUES(1,'https://transfer.example.test/firefox','Synthetic review');
        INSERT INTO moz_historyvisits VALUES(1,1,1704067201000000,1);
        """
    )
    with sqlite3.connect(path) as db:
        db.executescript(sql)


def check_bytes(path: Path) -> dict:
    data = path.read_bytes()
    return {
        "bytes": len(data),
        "md5": md5(data, usedforsecurity=False).hexdigest(),
        "sha256": sha256(data).hexdigest(),
    }


def fat32(image: Path, source: Path) -> int:
    with image.open("xb") as stream:
        stream.truncate(SIZE)
    command("mkfs.vfat", "--invariant", "-F", "32", "-n", "SILENTXFER", str(image))
    for name in ROOT_FILES:
        command("mcopy", "-m", "-i", str(image), str(source / name), f"::/{name}")
    command("mdel", "-i", str(image), "::/REMOVED.TXT")
    candidate = (source / "CARVED.PNG").read_bytes()
    with image.open("r+b") as stream:
        bpb = stream.read(512)
        sector = struct.unpack_from("<H", bpb, 11)[0]
        cluster = sector * bpb[13]
        reserved = struct.unpack_from("<H", bpb, 14)[0]
        fat_sectors = struct.unpack_from("<I", bpb, 36)[0]
        root_cluster = struct.unpack_from("<I", bpb, 44)[0]
        data = (reserved + bpb[16] * fat_sectors) * sector
        root = data + (root_cluster - 2) * cluster
        stream.seek(root)
        entries = bytearray(stream.read(cluster))
        for index in range(0, len(entries), 32):
            if entries[index] == 0:
                break
            if entries[index + 11] == 15:
                continue
            # FAT creation, access and write fields are local clock values.
            entries[index + 13 : index + 20] = b"\0\0\0!X!X"
            entries[index + 22 : index + 26] = b"\0\0!X"
        stream.seek(root)
        stream.write(entries)
        free_cluster = 4096
        for copy in range(bpb[16]):
            stream.seek((reserved + copy * fat_sectors) * sector + free_cluster * 4)
            if stream.read(4) != b"\0" * 4:
                raise RuntimeError("The intended carving cluster is occupied")
        offset = data + (free_cluster - 2) * cluster + 13
        if offset + len(candidate) > SIZE or len(candidate) > cluster - 13:
            raise RuntimeError("Carving fixture exceeds its free cluster")
        stream.seek(offset)
        stream.write(candidate)
    return offset


def gpt(source: Path, target: Path) -> int:
    offset = 2048 * 512
    with target.open("xb") as stream:
        stream.truncate(SIZE + 2 * offset)
    command(
        "sfdisk",
        str(target),
        script=(
            "label: gpt\nlabel-id: F75BC644-8791-4EC1-9F9B-BC9B2F65F067\n"
            f"start=2048, size={SIZE // 512}, type=EBD0A0A2-B9E5-4433-87C0-68B6B72699C7, "
            'uuid=B7436E79-3756-4AE2-AE43-AE386540074C, name="Synthetic evidence"\n'
        ),
    )
    with target.open("r+b") as stream:
        stream.seek(offset)
        stream.write(source.read_bytes())
    return offset


def rotate_checksum(data: bytes, bits: int) -> int:
    value = 0
    mask = (1 << bits) - 1
    for byte in data:
        value = (((value << (bits - 1)) | (value >> 1)) + byte) & mask
    return value


def populated_exfat(image: Path, payload: bytes) -> None:
    # ExFAT specification sections 6 and 7 define these on-disk entry records.
    with image.open("xb") as stream:
        stream.truncate(16 * 1024**2)
    command("mkfs.exfat", "-L", "SILENTXFER", "-c", "4096", str(image))
    with image.open("r+b") as stream:
        boot = stream.read(512)
        sector = 1 << boot[108]
        cluster_size = sector << boot[109]
        heap, count, root_cluster = struct.unpack_from("<III", boot, 88)

        def offset(cluster: int) -> int:
            return heap * sector + (cluster - 2) * cluster_size

        stream.seek(offset(root_cluster))
        directory = stream.read(cluster_size)
        root_end = next(i for i in range(0, cluster_size, 32) if directory[i] == 0)
        bitmap_entry = next(i for i in range(0, root_end, 32) if directory[i] == 0x81)
        bitmap_cluster, bitmap_size = struct.unpack_from(
            "<IQ", directory, bitmap_entry + 20
        )
        stream.seek(offset(bitmap_cluster))
        bitmap = bytearray(stream.read(bitmap_size))
        bit = next(i for i in range(count) if not bitmap[i // 8] & (1 << (i % 8)))
        bitmap[bit // 8] |= 1 << (bit % 8)
        stream.seek(offset(bitmap_cluster))
        stream.write(bitmap)
        stream.seek(offset(bit + 2))
        stream.write(payload)

        label = "MARKER.TXT"
        name = label.encode("utf-16le")
        entries = bytearray(96)
        entries[0:2] = bytes((0x85, 2))
        struct.pack_into("<H", entries, 4, 0x20)
        struct.pack_into("<III", entries, 8, 0x58210000, 0x58210000, 0x58210000)
        entries[22:25] = bytes((0x80, 0x80, 0x80))
        entries[32:36] = bytes((0xC0, 3, 0, len(label)))
        struct.pack_into("<H", entries, 36, rotate_checksum(name, 16))
        struct.pack_into("<Q", entries, 40, len(payload))
        struct.pack_into("<IQ", entries, 52, bit + 2, len(payload))
        entries[64] = 0xC1
        entries[66 : 66 + len(name)] = name
        struct.pack_into(
            "<H", entries, 2, rotate_checksum(entries[:2] + entries[4:], 16)
        )
        stream.seek(offset(root_cluster) + root_end)
        stream.write(entries)
        # Replace the formatter's time-derived serial and refresh both boot checksums.
        for base in (0, 12 * sector):
            stream.seek(base)
            area = bytearray(stream.read(11 * sector))
            struct.pack_into("<I", area, 100, 0x20240101)
            area[112] = sum(byte.bit_count() for byte in bitmap) * 100 // count
            value = rotate_checksum(area[:106] + area[108:112] + area[113:], 32)
            stream.seek(base)
            stream.write(area + struct.pack("<I", value) * (sector // 4))
    command("fsck.exfat", "-n", str(image))


def generate(output: Path, *, exfat: bool = False) -> None:
    output.mkdir()
    source = output / "source"
    source.mkdir()
    browser(source / "History", True)
    browser(source / "places.sqlite", False)
    exif = Image.Exif()
    exif[271] = "ForensiX Demo Camera"
    exif[272] = "Synthetic A"
    exif[34665] = {36867: "2024:01:01 01:00:03", 36881: "+01:00"}
    Image.new("RGB", (4, 4), "#154554").save(source / "CAPTURE.JPG", exif=exif)
    Image.new("RGB", (2, 2), "#49c").save(source / "MOVED.TXT", format="PNG")
    Image.new("RGB", (2, 3), "#567").save(source / "CARVED.PNG")
    (source / "MARKER.TXT").write_bytes(SENTINEL + b"\nReceipt SYNTH-0042\n")
    (source / "REMOVED.TXT").write_bytes(b"Fictional draft receipt SYNTH-0041\n")
    for path in source.iterdir():
        os.utime(path, (STAMP.timestamp(), STAMP.timestamp()))

    disk = output / "silent-transfer.raw"
    free_offset = fat32(disk, source)
    gpt_disk = output / "silent-transfer-gpt.raw"
    partition = gpt(disk, gpt_disk)
    hashes = {path.name: check_bytes(path) for path in sorted(source.iterdir())}
    (output / "known-test-hash.txt").write_text(hashes["MARKER.TXT"]["sha256"] + "\n")
    (output / "silent-transfer.yar").write_text(
        'rule silent_transfer_fixture { strings: $marker = "Silent Transfer demo marker" condition: $marker }\n'
    )
    images = {disk.name: check_bytes(disk), gpt_disk.name: check_bytes(gpt_disk)}
    if exfat:
        extra = output / "silent-transfer-exfat.raw"
        populated_exfat(extra, (source / "MARKER.TXT").read_bytes())
        images[extra.name] = check_bytes(extra)
    truth = {
        "scenario": "Operation Silent Transfer",
        "allocated": list(ROOT_FILES[:-1]),
        "fixtures": hashes,
        "images": images,
        "gpt_partition_offset": partition,
        "deleted": "REMOVED.TXT",
        "carving": {"fixture": "CARVED.PNG", "offset": free_offset, "format": "PNG"},
        "signature": {"fixture": "MOVED.TXT", "format": "PNG"},
        "known_hash": "MARKER.TXT",
        "yara_rule": "silent_transfer_fixture",
        "keyword": "Silent Transfer demo marker",
        "regex": "SYNTH-[0-9]{4}",
        "browser_visits": [
            ["https://transfer.example.test/chrome", "2024-01-01T00:00:00Z"],
            ["https://transfer.example.test/firefox", "2024-01-01T00:00:01Z"],
        ],
        "exif": {"make": "ForensiX Demo Camera", "capture_utc": "2024-01-01T00:00:03Z"},
    }
    (output / "ground-truth.json").write_text(json.dumps(truth, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="New destination directory")
    parser.add_argument(
        "--exfat",
        action="store_true",
        help="Generate an additional exFAT validation image",
    )
    args = parser.parse_args()
    generate(args.output.resolve(), exfat=args.exfat)
