from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

Section = Literal[
    "FILESYSTEM_INDEX",
    "RECOVERY",
    "CARVING",
    "SIGNATURE_SCAN",
    "HASH_SCAN",
    "YARA_SCAN",
    "ARTIFACT_EXTRACT",
    "CONTENT_SEARCH",
    "TIMELINE",
]
ReportMode = Literal["DIAGNOSTIC", "FINAL"]


class ReportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    title: str = Field(min_length=1, max_length=200)
    scope: str = Field(min_length=1, max_length=3000)
    executive_summary: str = Field(default="", max_length=4000)
    conclusion: str = Field(default="", max_length=4000)
    limitations: str = Field(default="", max_length=3000)
    mode: ReportMode = "DIAGNOSTIC"
    finding_ids: list[UUID] = Field(default_factory=list, max_length=32)
    evidence_ids: list[UUID] = Field(default_factory=list, max_length=16)
    sections: list[Section] = Field(default_factory=list, max_length=9)


class ReportView(BaseModel):
    id: UUID
    case_id: UUID
    version: int
    job_id: UUID
    actor_id: UUID
    requested_at: datetime
    generated_at: datetime | None
    mode: ReportMode
    status: str
    title: str
    template: str
    verified: bool
    covered_sequence: int
    custody_status: str
    chain_head: str | None
    trusted_through: int | None
    html_sha256: str | None
    pdf_sha256: str | None
    snapshot_sha256: str | None
    warnings: list[str]


class ReportVerification(BaseModel):
    snapshot_valid: bool
    html_valid: bool
    pdf_valid: bool
