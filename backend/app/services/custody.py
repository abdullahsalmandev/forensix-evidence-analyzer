from collections.abc import Iterable
from hashlib import sha256
from itertools import chain
from pathlib import Path
from uuid import UUID

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from sqlalchemy.orm import Session

from app.forensic.integrity.canonical import canonical, genesis, utc_text
from app.forensic.integrity.checkpoints import load_key, payload, public_id
from app.models.evidence import CustodyCheckpoint, CustodyEntry
from app.repositories.evidence import checkpoints, entries, lock_chain
from app.schemas.evidence import ChainResult, SignedAnchor
from app.services.authentication import now_utc


def entry_hash(row: CustodyEntry) -> str:
    return sha256(
        canonical(
            [
                "forensix.custody.entry",
                row.version,
                str(row.case_id),
                row.sequence,
                str(row.actor_id) if row.actor_id else None,
                row.system_actor,
                utc_text(row.occurred_at),
                row.action,
                str(row.evidence_id) if row.evidence_id else None,
                row.details,
                row.previous_hash,
            ]
        )
    ).hexdigest()


def append(
    db: Session,
    case_id: UUID,
    actor_id: UUID,
    action: str,
    details: dict[str, str | int | None],
    *,
    evidence_id: UUID | None = None,
) -> None:
    lock_chain(db, case_id)
    head = db.scalar(entries(case_id).order_by(CustodyEntry.sequence.desc()).limit(1))
    row = CustodyEntry(
        case_id=case_id,
        sequence=head.sequence + 1 if head else 1,
        actor_id=actor_id,
        occurred_at=now_utc(),
        action=action,
        evidence_id=evidence_id,
        details=details,
        version=1,
        previous_hash=head.entry_hash if head else genesis(case_id),
    )
    row.entry_hash = entry_hash(row)
    db.add(row)
    db.flush()


def validate_structure(
    case_id: UUID,
    rows: Iterable[CustodyEntry],
    anchors: dict[int, set[str]],
) -> tuple[int, str | None, str | None]:
    previous = genesis(case_id)
    sequence = 0
    for row in rows:
        sequence += 1
        if row.sequence != sequence or row.case_id != case_id:
            return sequence, "SEQUENCE", None
        if row.previous_hash != previous:
            return sequence, "GENESIS" if sequence == 1 else "PREVIOUS_HASH", None
        if (
            row.version != 1
            or (row.actor_id is None) == (row.system_actor is None)
            or not isinstance(row.details, dict)
            or any(type(value) not in (str, int, type(None)) for value in row.details.values())
            or row.entry_hash != entry_hash(row)
        ):
            return sequence, "ENTRY_HASH", None
        if sequence in anchors and anchors[sequence] != {row.entry_hash}:
            return sequence, "CHECKPOINT_HEAD", None
        previous = row.entry_hash
    if not sequence:
        return 1, "MISSING_GENESIS", None
    if max(anchors, default=0) > sequence:
        return sequence + 1, "TRUNCATED", None
    return sequence, None, previous


def check_chain(
    db: Session,
    case_id: UUID,
    key_path: Path,
    anchor: SignedAnchor | CustodyCheckpoint | None = None,
    *,
    stored: bool = True,
) -> ChainResult:
    anchors: dict[int, set[str]] = {}
    saved = (
        db.scalars(
            checkpoints(case_id).order_by(CustodyCheckpoint.sequence, CustodyCheckpoint.id)
        ).yield_per(100)
        if stored
        else ()
    )
    key: Ed25519PublicKey | None = None
    unavailable = False
    bad_signature: int | None = None
    for row in chain(saved, (anchor,) if anchor else ()):
        if key is None:
            try:
                key = load_key(key_path).public_key()
            except (OSError, ValueError):
                unavailable = True
                break
        try:
            verify_signature(row, key)
        except LookupError:
            unavailable = True
            continue
        except InvalidSignature:
            bad_signature = min(bad_signature, row.sequence) if bad_signature else row.sequence
            continue
        anchors.setdefault(row.sequence, set()).add(row.head_hash)
    rows = db.scalars(entries(case_id).order_by(CustodyEntry.sequence)).yield_per(100)
    sequence, reason, head = validate_structure(case_id, rows, anchors)
    if bad_signature is not None and (reason is None or bad_signature < sequence):
        return ChainResult(status="INVALID", first_invalid=bad_signature, reason="SIGNATURE")
    if reason:
        return ChainResult(status="INVALID", first_invalid=sequence, reason=reason)
    if unavailable:
        return ChainResult(status="VERIFICATION_ERROR", reason="KEY_UNAVAILABLE")
    return ChainResult(
        status="CHECKPOINT_VERIFIED" if anchors else "STRUCTURALLY_VALID",
        sequence=sequence,
        head_hash=head,
        trusted_through=max(anchors, default=None),
    )


def verify_signature(row: CustodyCheckpoint | SignedAnchor, public_key: Ed25519PublicKey) -> None:
    if row.key_id != public_id(public_key):
        raise LookupError
    if row.version != 1:
        raise InvalidSignature
    try:
        public_key.verify(bytes.fromhex(row.signature), payload(row))
    except ValueError as exc:
        raise InvalidSignature from exc
