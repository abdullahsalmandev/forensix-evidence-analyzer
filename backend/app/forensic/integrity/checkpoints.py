import os
import stat
from hashlib import sha256
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from app.forensic.integrity.canonical import canonical, utc_text
from app.models.evidence import CustodyCheckpoint
from app.schemas.evidence import SignedAnchor


def payload(row: CustodyCheckpoint | SignedAnchor) -> bytes:
    return canonical(
        [
            "forensix.custody.checkpoint",
            row.version,
            str(row.case_id),
            row.sequence,
            row.head_hash,
            utc_text(row.occurred_at),
            row.key_id,
        ]
    )


def public_id(key: Ed25519PublicKey) -> str:
    return sha256(key.public_bytes_raw()).hexdigest()


def load_key(path: Path) -> Ed25519PrivateKey:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        metadata = os.fstat(fd)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_mode & 0o077:
            raise ValueError("Signing key permissions")
        return Ed25519PrivateKey.from_private_bytes(stream.read(33))


def initialize(path: Path) -> None:
    key = Ed25519PrivateKey.generate()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(key.private_bytes_raw())
        stream.flush()
        os.fsync(stream.fileno())


if __name__ == "__main__":
    initialize(Path(os.environ.get("FORENSIX_CUSTODY_KEY", "/custody/signing.key")))
