"""Version 1 canonical records shared by custody and evidence manifests."""

import json
from datetime import UTC, datetime
from hashlib import sha256
from uuid import UUID


def canonical(value: object) -> bytes:
    return json.dumps(
        value, ensure_ascii=True, allow_nan=False, sort_keys=True, separators=(",", ":")
    ).encode("ascii")


def utc_text(value: datetime) -> str:
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def genesis(case_id: UUID) -> str:
    return sha256(canonical(["forensix.custody.genesis", 1, str(case_id)])).hexdigest()
