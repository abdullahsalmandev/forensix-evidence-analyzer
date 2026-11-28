from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

JobState = Literal["QUEUED", "RUNNING", "COMPLETED", "PARTIAL", "FAILED", "CANCELLED"]


class IndexRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    max_entries: int = Field(default=50000, ge=1, le=50000)


class JobView(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: UUID
    case_id: UUID
    evidence_id: UUID
    actor_id: UUID
    retry_of: UUID | None
    kind: str
    state: JobState
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    lease_until: datetime | None
    attempts: int
    processed: int
    total: int | None
    cancel_requested: bool
    config: dict[str, int]
    versions: dict[str, str]
    error: str | None
    pre_verification: UUID | None
    post_verification: UUID | None


class VolumeView(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: UUID
    ordinal: int
    offset: int
    size: int
    sector_size: int | None
    start_sector: int | None
    sector_count: int | None
    label: str | None
    filesystem: str | None
    partition_table: str | None


class FileView(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: UUID
    volume_id: UUID
    parent_id: UUID | None
    name: str
    path: str
    inode: int | None
    component: int | None
    source_name_hex: str | None
    kind: str
    allocation: str
    size: int | None
    created: datetime | None
    modified: datetime | None
    accessed: datetime | None
    changed: datetime | None


class PreviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    mode: Literal["hex", "text", "binary"]
    offset: int = Field(default=0, ge=0, le=4095)
    length: int = Field(default=512, ge=1, le=4096)


class Preview(BaseModel):
    status: Literal["AVAILABLE", "UNSUPPORTED"]
    offset: int
    length: int
    truncated: bool
    content: str | None
