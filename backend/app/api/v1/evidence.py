from pathlib import Path
from shutil import rmtree
from uuid import UUID, uuid4

from anyio import fail_after
from fastapi import APIRouter, HTTPException, Request
from pydantic import ValidationError
from sqlalchemy import func, select
from starlette.concurrency import run_in_threadpool
from starlette.requests import ClientDisconnect

from app.api.v1.cases import CSRF, PageNumber, PageSize, Reader, correlated, count_rows, paginate
from app.forensic.intake.ewf_media import decode
from app.forensic.intake.storage import (
    Busy,
    InvalidIntake,
    StagedUpload,
    directory,
    io_slot,
    validate_manifest,
)
from app.forensic.integrity.checkpoints import load_key, payload, public_id
from app.models.evidence import CustodyCheckpoint, CustodyEntry, Evidence, EvidenceVerification
from app.repositories.evidence import checkpoints, entries, inventory
from app.schemas.cases import Page
from app.schemas.evidence import (
    ChainResult,
    Checkpoint,
    CheckpointExport,
    Entry,
    EvidenceDetail,
    EvidenceTotals,
    EvidenceView,
    IntakeManifest,
    SignedAnchor,
    Verification,
)
from app.security.cases import authorized_case
from app.security.dependencies import Database, Unrestricted
from app.services.authentication import now_utc
from app.services.custody import append, check_chain
from app.services.evidence import details, investigation, lookup, publish, register, verify

router = APIRouter(prefix="/cases/{case_id}", tags=["Evidence and custody"])


def root(request: Request) -> Path:
    return request.app.state.settings.forensix_preserved_root


def key_path(request: Request) -> Path:
    return request.app.state.settings.forensix_custody_key


@router.get("/evidence")
def list_evidence(
    case_id: UUID,
    db: Database,
    actor: Reader,
    page: PageNumber = 1,
    page_size: PageSize = 20,
) -> Page[EvidenceView]:
    authorized_case(db, actor, case_id, content=True)
    query = inventory(case_id)
    return Page(
        items=[
            EvidenceView.model_validate(row)
            for row in paginate(
                db,
                query.order_by(Evidence.number.desc()),
                page,
                page_size,
            )
        ],
        total=count_rows(db, query.with_only_columns(Evidence.id)),
        page=page,
        page_size=page_size,
    )


@router.get("/evidence/totals")
def evidence_totals(case_id: UUID, db: Database, actor: Reader) -> EvidenceTotals:
    authorized_case(db, actor, case_id, content=True)
    count, size = db.execute(
        select(func.count(), func.coalesce(func.sum(Evidence.size), 0)).where(
            Evidence.case_id == case_id, Evidence.preservation == "PRESERVED"
        )
    ).one()
    return EvidenceTotals(count=count, size=size)


@router.post(
    "/evidence",
    dependencies=CSRF,
    status_code=201,
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {
                "application/octet-stream": {"schema": {"type": "string", "format": "binary"}}
            },
        },
        "parameters": [
            {
                "name": "X-Evidence-Manifest",
                "in": "header",
                "required": True,
                "schema": {"type": "string", "maxLength": 24576},
                "description": "IntakeManifest JSON serialized as an ASCII header. "
                "The request body concatenates the declared file streams in array order.",
            }
        ],
    },
)
async def intake(
    case_id: UUID, db: Database, principal: Unrestricted, request: Request
) -> EvidenceView:
    await run_in_threadpool(investigation, db, principal, case_id, write=False, intake=True)
    await run_in_threadpool(db.commit)
    if request.headers.get("content-type") != "application/octet-stream":
        raise HTTPException(415)
    header = request.headers.get("x-evidence-manifest", "")
    upload = None
    keep_staged = False
    try:
        if not header or len(header) > 24576 or not header.isascii():
            raise InvalidIntake("Invalid manifest header")
        manifest = IntakeManifest.model_validate_json(header)
        total = validate_manifest(manifest)
        length = request.headers.get("content-length")
        if length is not None and (not length.isdecimal() or int(length) != total):
            raise InvalidIntake("Upload length does not match manifest")
        volume = root(request)
        storage_id = uuid4()
        with io_slot(volume):
            staging = directory(volume, storage_id, staging=True)
            staging.mkdir(mode=0o750)
            upload = StagedUpload(staging, manifest)
            try:
                with fail_after(900):
                    async for block in request.stream():
                        await run_in_threadpool(upload.write, block)
                parts = await run_in_threadpool(upload.verify)
                status, media = (
                    await run_in_threadpool(decode, staging, len(parts))
                    if manifest.kind == "E01"
                    else ("NOT_APPLICABLE", None)
                )
                keep_staged = True
                try:
                    record_id = await run_in_threadpool(
                        register,
                        db,
                        principal,
                        case_id,
                        storage_id,
                        manifest,
                        parts,
                        status,
                        media,
                        correlated(request),
                    )
                except HTTPException:
                    keep_staged = False
                    raise
                return await run_in_threadpool(
                    publish,
                    db,
                    principal,
                    case_id,
                    record_id,
                    volume,
                    correlated(request),
                )
            finally:
                upload.close()
                if not keep_staged:
                    rmtree(staging)
    except (InvalidIntake, ValidationError):
        raise HTTPException(422) from None
    except (ClientDisconnect, TimeoutError):
        raise HTTPException(408) from None
    except (Busy, OSError):
        raise HTTPException(503) from None


@router.get("/evidence/{evidence_id}")
def evidence_detail(
    case_id: UUID, evidence_id: UUID, db: Database, actor: Reader
) -> EvidenceDetail:
    authorized_case(db, actor, case_id, content=True)
    return details(db, lookup(db, case_id, evidence_id))


@router.post("/evidence/{evidence_id}/reconcile", dependencies=CSRF)
def reconcile(
    case_id: UUID,
    evidence_id: UUID,
    db: Database,
    principal: Unrestricted,
    request: Request,
) -> EvidenceView:
    investigation(db, principal, case_id, write=False)
    db.commit()
    try:
        with io_slot(root(request)):
            return publish(
                db,
                principal,
                case_id,
                evidence_id,
                root(request),
                correlated(request),
                recovery=True,
            )
    except InvalidIntake:
        raise HTTPException(409) from None
    except (Busy, OSError):
        raise HTTPException(503) from None


@router.post("/evidence/{evidence_id}/verify", dependencies=CSRF)
def verify_evidence(
    case_id: UUID,
    evidence_id: UUID,
    db: Database,
    principal: Unrestricted,
    request: Request,
) -> Verification:
    investigation(db, principal, case_id, write=False)
    db.commit()
    try:
        with io_slot(root(request)):
            return verify(db, principal, case_id, evidence_id, root(request), correlated(request))
    except (Busy, OSError):
        raise HTTPException(503) from None


@router.get("/evidence/{evidence_id}/verifications")
def verification_history(
    case_id: UUID,
    evidence_id: UUID,
    db: Database,
    actor: Reader,
    page: PageNumber = 1,
    page_size: PageSize = 20,
) -> Page[Verification]:
    authorized_case(db, actor, case_id, content=True)
    lookup(db, case_id, evidence_id)
    query = select(EvidenceVerification).where(EvidenceVerification.evidence_id == evidence_id)
    return Page(
        items=[
            Verification.model_validate(row)
            for row in paginate(
                db,
                query.order_by(EvidenceVerification.occurred_at.desc(), EvidenceVerification.id),
                page,
                page_size,
            )
        ],
        total=count_rows(db, query.with_only_columns(EvidenceVerification.id)),
        page=page,
        page_size=page_size,
    )


@router.get("/custody")
def list_entries(
    case_id: UUID,
    db: Database,
    actor: Reader,
    page: PageNumber = 1,
    page_size: PageSize = 20,
    evidence_id: UUID | None = None,
) -> Page[Entry]:
    authorized_case(db, actor, case_id, content=True)
    query = entries(case_id)
    if evidence_id is not None:
        lookup(db, case_id, evidence_id)
        query = query.where(CustodyEntry.evidence_id == evidence_id)
    return Page(
        items=[
            Entry.model_validate(row)
            for row in paginate(
                db,
                query.order_by(CustodyEntry.sequence),
                page,
                page_size,
            )
        ],
        total=count_rows(db, query.with_only_columns(CustodyEntry.sequence)),
        page=page,
        page_size=page_size,
    )


@router.post("/custody/verify", dependencies=CSRF)
def verify_chain(
    case_id: UUID,
    db: Database,
    actor: Reader,
    request: Request,
    anchor: SignedAnchor | None = None,
) -> ChainResult:
    authorized_case(db, actor, case_id, content=True)
    if anchor and anchor.case_id != case_id:
        raise HTTPException(422)
    return check_chain(db, case_id, key_path(request), anchor)


@router.get("/custody/checkpoints")
def list_checkpoints(
    case_id: UUID,
    db: Database,
    actor: Reader,
    page: PageNumber = 1,
    page_size: PageSize = 20,
) -> Page[Checkpoint]:
    authorized_case(db, actor, case_id, content=True)
    query = checkpoints(case_id)
    return Page(
        items=[
            Checkpoint.model_validate(row)
            for row in paginate(
                db,
                query.order_by(
                    CustodyCheckpoint.sequence.desc(),
                    CustodyCheckpoint.occurred_at.desc(),
                    CustodyCheckpoint.id,
                ),
                page,
                page_size,
            )
        ],
        total=count_rows(db, query.with_only_columns(CustodyCheckpoint.id)),
        page=page,
        page_size=page_size,
    )


def checkpoint_for(db: Database, case_id: UUID, checkpoint_id: UUID) -> CustodyCheckpoint:
    row = db.scalar(checkpoints(case_id).where(CustodyCheckpoint.id == checkpoint_id))
    if row is None:
        raise HTTPException(404)
    return row


@router.post("/custody/checkpoints", dependencies=CSRF, status_code=201)
def create_checkpoint(
    case_id: UUID,
    db: Database,
    principal: Unrestricted,
    request: Request,
) -> Checkpoint:
    actor, _ = investigation(db, principal, case_id, write=True)
    path = key_path(request)
    result = check_chain(db, case_id, path)
    if result.status == "VERIFICATION_ERROR":
        raise HTTPException(503)
    if result.sequence is None or result.head_hash is None:
        raise HTTPException(409)
    try:
        key = load_key(path)
    except (OSError, ValueError):
        raise HTTPException(503) from None
    identity = uuid4()
    append(
        db,
        case_id,
        actor.id,
        "CHECKPOINT_CREATED",
        {
            "checkpoint_id": str(identity),
            "request_id": str(correlated(request)),
        },
    )
    head = db.scalar(entries(case_id).order_by(CustodyEntry.sequence.desc()).limit(1))
    row = CustodyCheckpoint(
        id=identity,
        case_id=case_id,
        sequence=head.sequence,
        head_hash=head.entry_hash,
        occurred_at=now_utc(),
        key_id=public_id(key.public_key()),
        version=1,
    )
    row.signature = key.sign(payload(row)).hex()
    db.add(row)
    db.flush()
    response = Checkpoint.model_validate(row)
    db.commit()
    return response


@router.post("/custody/checkpoints/{checkpoint_id}/verify", dependencies=CSRF)
def verify_checkpoint(
    case_id: UUID,
    checkpoint_id: UUID,
    db: Database,
    actor: Reader,
    request: Request,
) -> ChainResult:
    authorized_case(db, actor, case_id, content=True)
    row = checkpoint_for(db, case_id, checkpoint_id)
    return check_chain(db, case_id, key_path(request), row, stored=False)


@router.get("/custody/checkpoints/{checkpoint_id}/export")
def export_checkpoint(
    case_id: UUID,
    checkpoint_id: UUID,
    db: Database,
    actor: Reader,
    request: Request,
) -> CheckpointExport:
    authorized_case(db, actor, case_id, content=True)
    row = checkpoint_for(db, case_id, checkpoint_id)
    try:
        key = load_key(key_path(request)).public_key()
    except (OSError, ValueError):
        raise HTTPException(503) from None
    if public_id(key) != row.key_id:
        raise HTTPException(503)
    return CheckpointExport(
        checkpoint=Checkpoint.model_validate(row), public_key=key.public_bytes_raw().hex()
    )
