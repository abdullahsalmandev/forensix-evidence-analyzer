"""Read preserved components through validated, read-only descriptors."""

from collections.abc import Callable, Iterator, Sequence
from contextlib import ExitStack, contextmanager
from pathlib import Path
from typing import Any, BinaryIO

from app.forensic.intake.storage import CHUNK, Hasher, Part, open_part


class Unsupported(RuntimeError):
    pass


class PreservedReader:
    def __init__(self, kind: str, parts: Sequence[Part], streams: list[BinaryIO]):
        self.kind = kind
        self.parts = parts
        self.streams = streams
        self.ewf: Any = None
        self.media_size = parts[0].size if kind == "RAW" else None

    def open_media(self) -> None:
        if self.kind != "E01":
            return
        try:
            import pyewf
        except ImportError as exc:
            raise Unsupported("EWF_READER_UNAVAILABLE") from exc
        handle = pyewf.handle()
        handle.open_file_objects(self.streams)
        self.ewf = handle
        self.media_size = handle.get_media_size()
        if self.media_size > 32 * 1024**3:
            raise Unsupported("MEDIA_SIZE_LIMIT")

    def read(self, offset: int, count: int) -> bytes:
        size = self.media_size
        if size is None or offset < 0 or count < 0 or offset > size or count > 16 * 1024**2:
            raise OSError("Invalid media read")
        stream = self.ewf if self.kind == "E01" else self.streams[0]
        stream.seek(offset)
        return stream.read(min(count, size - offset))

    def component_preview(self, position: int, count: int) -> bytes:
        if self.kind not in ("LOGICAL", "FILE") or not 0 <= position < len(self.parts):
            raise OSError("Invalid component reference")
        stream = self.streams[position]
        stream.seek(0)
        return stream.read(min(count, self.parts[position].size))


@contextmanager
def open_reader(folder: Path, kind: str, parts: Sequence[Part]) -> Iterator[PreservedReader]:
    with ExitStack() as stack:
        streams = [stack.enter_context(open_part(folder, pos)) for pos in range(len(parts))]
        reader = PreservedReader(kind, parts, streams)
        try:
            reader.open_media()
            yield reader
        finally:
            if reader.ewf is not None:
                reader.ewf.close()


def tsk_image(tsk: Any, reader: PreservedReader, base: int, extent: int) -> Any:
    class Image(tsk.Img_Info):
        def __init__(self, base: int, extent: int):
            self.base = base
            self.extent = extent
            super().__init__(url="", type=tsk.TSK_IMG_TYPE_EXTERNAL)

        def get_size(self):
            return self.extent

        def read(self, offset, size):
            if offset < 0 or offset > self.extent:
                return b""
            return reader.read(self.base + offset, min(size, self.extent - offset))

        def close(self):
            pass

    return Image(base, extent)


def decoded_integrity(
    reader: PreservedReader, md5: str, sha256: str, check: Callable[[], None]
) -> bool:
    hashes = Hasher()
    size = reader.media_size or 0
    for offset in range(0, size, CHUNK):
        data = reader.read(offset, CHUNK)
        hashes.update(data)
        check()
    actual = hashes.finish()
    return actual.size == size and actual.md5 == md5 and actual.sha256 == sha256
