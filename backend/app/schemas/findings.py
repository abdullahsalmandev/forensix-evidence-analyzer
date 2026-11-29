from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

Severity = Literal["INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
Status = Literal["OPEN", "UNDER_REVIEW", "CONFIRMED", "DISMISSED"]


class ReferenceInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    source: Literal["EVIDENCE", "FILE", "EXAMINATION", "ARTIFACT", "TIMELINE"]
    id: UUID
    event_type: str | None = Field(default=None, max_length=40)


class ReferenceView(ReferenceInput):
    evidence_id: UUID
    label: str
    job_id: UUID | None = None
    volume_id: UUID | None = None
    attempt: int | None = None
    category: str | None = None
    warning: str | None = None


class FindingInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    title: str = Field(min_length=1, max_length=200)
    observation: str = Field(min_length=1, max_length=5000)
    interpretation: str = Field(default="", max_length=5000)
    severity: Severity
    references: list[ReferenceInput] = Field(default_factory=list, max_length=24)


class FindingEdit(FindingInput):
    revision: int = Field(ge=1)


class AttachReference(BaseModel):
    model_config = ConfigDict(extra="forbid")
    revision: int = Field(ge=1)
    reference: ReferenceInput


class ReviewInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    revision: int = Field(ge=1)
    action: Literal["SUBMIT", "CONFIRM", "DISMISS", "RETURN", "COMMENT"]
    comment: str | None = Field(default=None, min_length=1, max_length=2000)


class FindingView(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: UUID
    case_id: UUID
    author_id: UUID
    title: str
    observation: str
    interpretation: str
    severity: Severity
    status: Status
    references: list[ReferenceView]
    revision: int
    created_at: datetime
    updated_at: datetime


class RevisionView(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    revision: int
    actor_id: UUID
    occurred_at: datetime
    action: str
    comment: str | None
    snapshot: FindingView
