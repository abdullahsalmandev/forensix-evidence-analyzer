from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

Kind = Literal["RECOVERY", "CARVING", "SIGNATURE_SCAN", "HASH_SCAN", "YARA_SCAN"]
Format = Literal["JPEG", "PNG", "PDF", "ZIP"]
SetKind = Literal["KNOWN_GOOD", "KNOWN_BAD", "YARA"]


class StartExamination(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: Kind
    index_id: UUID
    file_ids: list[UUID] = Field(default_factory=list, max_length=64)
    set_ids: list[UUID] = Field(default_factory=list, max_length=16)
    formats: list[Format] = Field(default_factory=list, max_length=4)


class ImportSet(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    kind: SetKind
    layout: Literal["TEXT", "CSV", "NSRL", "YARA"]
    name: str = Field(min_length=1, max_length=120)
    version: str = Field(min_length=1, max_length=60)
    source: str = Field(min_length=1, max_length=300)
    content: str = Field(min_length=1, max_length=512000)


class SetView(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: UUID
    kind: SetKind
    name: str
    version: str
    source: str
    digest: str
    created_at: datetime
    count: int


class ResultView(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: UUID
    job_id: UUID
    file_id: UUID | None
    volume_id: UUID | None
    name: str
    status: str
    details: dict
    size: int | None
    md5: str | None
    sha256: str | None
    stored: bool
    created_at: datetime
