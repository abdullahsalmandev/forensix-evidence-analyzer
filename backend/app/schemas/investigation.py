from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

ArtifactCategory = Literal["BROWSER", "REGISTRY", "EXIF"]


class ArtifactRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    index_id: UUID
    categories: list[ArtifactCategory] = Field(min_length=1, max_length=3)
    timezone_offset_minutes: int | None = Field(default=None, ge=-840, le=840)
    timezone_reason: str | None = Field(default=None, min_length=1, max_length=240)


class SearchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    index_id: UUID
    mode: Literal["KEYWORD", "REGEX", "PATTERN"]
    query: str = Field(default="", max_length=256)
    pattern: Literal["EMAIL", "URL", "IPV4", "PHONE"] | None = None
    scope: Literal["ALLOCATED", "DERIVED", "BOTH"] = "ALLOCATED"
    derivative_ids: list[UUID] = Field(default_factory=list, max_length=32)


class RecordView(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: UUID
    case_id: UUID
    evidence_id: UUID
    job_id: UUID
    attempt: int
    file_id: UUID | None
    volume_id: UUID | None
    derivative_id: UUID | None
    source_index: UUID | None = None
    category: str
    subtype: str
    application: str
    parser_version: str
    source_ref: str
    description: str
    raw_time: str | None
    occurred_at: datetime | None
    interpretation: str
    precision: str | None
    status: str
    values: dict
    warnings: list[str]


class LookupRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    mode: Literal["FILENAME", "PATH", "EXTENSION", "METADATA", "ARTIFACT", "HASH"]
    query: str = Field(default="", max_length=256)
    evidence_id: UUID | None = None
    allocation: Literal["ALLOCATED", "DELETED", "UNKNOWN"] | None = None
    min_size: int | None = Field(default=None, ge=0, le=32 * 1024**3)
    page: int = Field(default=1, ge=1, le=10000)


class LookupRow(BaseModel):
    source: str
    id: UUID
    evidence_id: UUID
    job_id: UUID | None = None
    volume_id: UUID | None = None
    description: str


class TimelineRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    evidence_id: UUID | None = None
    category: Literal["FILESYSTEM", "BROWSER", "REGISTRY", "EXIF", "INVESTIGATION"] | None = None
    view: Literal["HISTORICAL", "INVESTIGATION", "UNCERTAIN"] = "HISTORICAL"
    event_type: str | None = Field(default=None, max_length=40)
    query: str = Field(default="", max_length=160)
    start: AwareDatetime | None = None
    end: AwareDatetime | None = None
    order: Literal["asc", "desc"] = "desc"
    page: int = Field(default=1, ge=1, le=10000)


class TimelineEvent(BaseModel):
    case_id: UUID
    evidence_id: UUID
    source_id: UUID
    file_id: UUID | None
    volume_id: UUID | None
    job_id: UUID
    category: str
    event_type: str
    raw_time: str | None
    occurred_at: datetime | None
    interpretation: str
    precision: str | None
    description: str
    warnings: list[str]


class TimelinePage(BaseModel):
    items: list[TimelineEvent]
    total: int
    counts: dict[str, int]
    page: int
    page_size: int


class DerivedChoice(BaseModel):
    id: UUID
    name: str
    size: int | None
    job_id: UUID
