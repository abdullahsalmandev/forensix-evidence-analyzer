from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

from app.models.case_history import CaseEvent
from app.models.common import CaseStatus, Classification, Priority, UserRole
from app.schemas.auth import Payload

Title = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=240)]
Description = Annotated[str, StringConstraints(strip_whitespace=True, max_length=10000)]
NoteText = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=20000)]
Reason = Annotated[str, StringConstraints(strip_whitespace=True, min_length=5, max_length=1000)]
Version = Annotated[int, Field(ge=1, strict=True)]


class CaseCreate(Payload):
    title: Title
    description: Description = ""
    priority: Priority
    classification: Classification
    lead_investigator_id: UUID | None = None


class CaseEdit(Payload):
    version: Version
    title: Title | None = None
    priority: Priority | None = None
    classification: Classification | None = None
    description: Description | None = None

    @model_validator(mode="after")
    def has_changes(self):
        fields = self.model_fields_set - {"version"}
        if not fields or any(getattr(self, field) is None for field in fields):
            raise ValueError("Provide non-null fields to update")
        return self


class MemberInput(Payload):
    user_id: UUID


class LeadInput(Payload):
    user_id: UUID | None
    version: Version


class TransitionInput(Payload):
    status: CaseStatus
    version: Version
    reason: Reason | None = None


class NoteInput(Payload):
    content: NoteText


class NoteEdit(NoteInput):
    revision: Version


class Person(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: UUID
    username: str
    display_name: str
    role: UserRole


class CaseSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: UUID
    case_number: str
    title: str
    status: CaseStatus
    priority: Priority
    classification: Classification
    created_at: datetime
    updated_at: datetime
    lead_investigator: Person | None


class CaseMetadata(CaseSummary):
    version: int
    closed_at: datetime | None
    archived_at: datetime | None
    content_access: Literal[False] = False
    can_edit: bool
    can_manage_members: bool
    can_add_note: bool = False
    transitions: list[CaseStatus]


class CaseDetail(CaseMetadata):
    content_access: Literal[True] = True
    description: str | None


class Membership(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: UUID
    member: Person
    assigned_at: datetime
    revoked_at: datetime | None


class Note(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: UUID
    author: Person
    content: str
    created_at: datetime
    updated_at: datetime
    revision: int
    can_edit: bool


class Revision(BaseModel):
    revision: int
    content: str
    saved_at: datetime
    replaced_at: datetime
    changed_by: Person


class Activity(BaseModel):
    id: UUID
    actor: Person
    target_user: Person | None
    event_type: CaseEvent
    occurred_at: datetime
    from_status: CaseStatus | None
    to_status: CaseStatus | None


class ActivityDetail(Activity):
    reason: str | None


class Page[T](BaseModel):
    items: list[T]
    total: int
    page: int
    page_size: int


class WorkflowJob(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    case_id: UUID
    kind: str
    state: str
    created_at: datetime


class WorkflowSummary(BaseModel):
    findings: int
    findings_by_status: dict[str, int]
    findings_by_severity: dict[str, int]
    reports: int
    integrity_warnings: int
    evidence: int
    jobs: int
    jobs_by_status: dict[str, int]
    recent_jobs: list[WorkflowJob]
    checkpoints: int


class DashboardSummary(BaseModel):
    total: int
    counts: dict[CaseStatus, int]
    recent: list[CaseSummary]
    evidence_count: int
    evidence_size: int
    analysis_counts: dict[str, int]
    workflow: WorkflowSummary | None = None
