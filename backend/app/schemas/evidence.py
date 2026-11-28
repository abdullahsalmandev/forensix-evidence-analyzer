from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

Kind = Literal["RAW", "E01", "LOGICAL", "FILE"]
MAX_BYTES = 8 * 1024**3
MAX_FILES = 128


class UploadComponent(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    path: str = Field(min_length=1, max_length=500)
    size: int = Field(ge=0, le=MAX_BYTES)


class IntakeManifest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    kind: Kind
    name: str = Field(min_length=1, max_length=255)
    source: str = Field(max_length=1000)
    description: str = Field(max_length=2000)
    files: list[UploadComponent] = Field(min_length=1, max_length=MAX_FILES)


class Record(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class Component(Record):
    position: int
    path: str
    size: int
    md5: str
    sha256: str


class EvidenceView(Record):
    id: UUID
    case_id: UUID
    number: int
    name: str
    kind: Kind
    source: str
    description: str
    size: int
    md5: str
    sha256: str
    media_md5: str | None
    media_sha256: str | None
    media_status: str
    ingested_by: UUID
    ingested_at: datetime
    preservation: str
    integrity: str
    analysis: str


class EvidenceDetail(EvidenceView):
    components: list[Component]


class EvidenceTotals(BaseModel):
    count: int
    size: int


class Verification(Record):
    id: UUID
    actor_id: UUID
    occurred_at: datetime
    expected_md5: str
    expected_sha256: str
    calculated_md5: str | None
    calculated_sha256: str | None
    result: str
    reason: str | None


class Entry(Record):
    case_id: UUID
    sequence: int
    actor_id: UUID | None
    system_actor: str | None
    occurred_at: datetime
    action: str
    evidence_id: UUID | None
    details: dict[str, str | int | None]
    previous_hash: str
    entry_hash: str
    version: int


class ChainResult(BaseModel):
    status: Literal["STRUCTURALLY_VALID", "CHECKPOINT_VERIFIED", "INVALID", "VERIFICATION_ERROR"]
    sequence: int | None = None
    first_invalid: int | None = None
    reason: str | None = None
    head_hash: str | None = None
    trusted_through: int | None = None


class Checkpoint(Record):
    id: UUID
    case_id: UUID
    sequence: int
    head_hash: str
    occurred_at: datetime
    key_id: str
    version: int
    signature: str


Hex64 = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]


class SignedAnchor(BaseModel):
    case_id: UUID
    sequence: int = Field(gt=0)
    head_hash: Hex64
    occurred_at: AwareDatetime
    key_id: Hex64
    version: Literal[1]
    signature: str = Field(pattern=r"^[0-9a-f]{128}$")


class CheckpointExport(BaseModel):
    checkpoint: Checkpoint
    public_key: Hex64
    algorithm: Literal["Ed25519"] = "Ed25519"
