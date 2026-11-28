import os
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from uuid import UUID


def attempt_path(root: Path, job: UUID, attempt: int) -> Path:
    root = root.resolve(strict=True)
    path = root / f"{job.hex}-{attempt}"
    if path.resolve() != path:
        raise OSError("Unsafe derivative directory")
    return path


def write_output(root: Path, job: UUID, attempt: int, result: UUID, content: bytes) -> None:
    folder = attempt_path(root, job, attempt)
    folder.mkdir(mode=0o750, exist_ok=True)
    parent = os.open(folder, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        identity = result.hex
        fd = os.open(
            f".{identity}",
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o440,
            dir_fd=parent,
        )
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
            os.link(f".{identity}", identity, src_dir_fd=parent, dst_dir_fd=parent)
            os.fsync(parent)
        finally:
            os.unlink(f".{identity}", dir_fd=parent)
    finally:
        os.close(parent)


@contextmanager
def read_output(root: Path, job: UUID, attempt: int, result: UUID) -> Iterator:
    parent = os.open(attempt_path(root, job, attempt), os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fd = os.open(result.hex, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=parent)
        with os.fdopen(fd, "rb") as stream:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise OSError("Invalid derivative")
            yield stream
    finally:
        os.close(parent)
