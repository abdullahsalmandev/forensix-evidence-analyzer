"""Optional bounded EWF media hashing in a short-lived helper process."""

import importlib.util
import json
import os
import resource
import subprocess
import sys
from contextlib import ExitStack
from pathlib import Path

from app.forensic.intake.storage import Digests, hash_file, open_part


def decode(folder: Path, count: int) -> tuple[str, Digests | None]:
    if importlib.util.find_spec("pyewf") is None:
        return "UNAVAILABLE", None
    with ExitStack() as stack:
        fds = [stack.enter_context(open_part(folder, pos)).fileno() for pos in range(count)]
        try:
            output = subprocess.run(
                [sys.executable, "-m", "app.forensic.intake.ewf_media", *map(str, fds)],
                env={"TZ": "UTC", "PYTHONDONTWRITEBYTECODE": "1"},
                pass_fds=fds,
                stdin=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                timeout=180,
                check=True,
            ).stdout
            return "HASHED", Digests(*json.loads(output))
        except (OSError, ValueError, subprocess.SubprocessError):
            return "DECODE_ERROR", None


def main() -> None:
    resource.setrlimit(resource.RLIMIT_AS, (384 * 1024**2, 384 * 1024**2))
    resource.setrlimit(resource.RLIMIT_CPU, (150, 150))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    import pyewf

    with ExitStack() as stack:
        files = [stack.enter_context(os.fdopen(int(fd), "rb")) for fd in sys.argv[1:]]
        handle = pyewf.handle()
        handle.open_file_objects(files)
        try:
            digests = hash_file(handle, min(handle.get_media_size(), 32 * 1024**3))
            if digests.size != handle.get_media_size():
                raise ValueError("Decoded media size mismatch")
            print(json.dumps([digests.size, digests.md5, digests.sha256]))
        finally:
            handle.close()


if __name__ == "__main__":
    main()
