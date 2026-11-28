import secrets
from threading import BoundedSemaphore

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError

HASHER = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2, type=Type.ID)
SLOTS = BoundedSemaphore(2)
PASSWORD_MAX = 256

# Small offline list of predictable passwords and phrases. Compare without affecting stored casing.
BLOCKLIST = frozenset(
    {
        "passwordpassword",
        "password12345678",
        "123456789012345",
        "1234567890123456",
        "12345678901234567890",
        "qwertyuiopasdfgh",
        "letmeinletmein123",
        "adminadminadmin",
        "correcthorsebatterystaple",
        "forensixpassword",
        "forensix12345678",
        "iloveyouiloveyou",
    }
)


def password_allowed(value: str) -> bool:
    return (
        15 <= len(value) <= PASSWORD_MAX
        and value.strip().casefold() not in BLOCKLIST
        and len(set(value)) > 1
        and not any(0xD800 <= ord(char) <= 0xDFFF for char in value)
    )


def hash_password(value: str) -> str:
    with SLOTS:
        return HASHER.hash(value)


def verify_password(value: str, digest: str) -> bool:
    with SLOTS:
        try:
            return HASHER.verify(digest, value)
        except (VerificationError, InvalidHashError, UnicodeError):
            return False


def needs_rehash(digest: str) -> bool:
    return HASHER.check_needs_rehash(digest)


def create_dummy_hash() -> str:
    return hash_password(secrets.token_urlsafe(32))
