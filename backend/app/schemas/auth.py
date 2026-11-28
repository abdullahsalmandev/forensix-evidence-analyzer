from datetime import datetime
from typing import Annotated
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, SecretStr, StringConstraints, model_validator

from app.models.common import UserRole

Username = Annotated[
    str, StringConstraints(strip_whitespace=True, pattern=r"^[A-Za-z0-9._-]{3,64}$")
]
Email = Annotated[
    str, StringConstraints(strip_whitespace=True, max_length=254, pattern=r"^[!-?A-~]+@[!-?A-~]+$")
]
DisplayName = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=160)]
Password = Annotated[SecretStr, Field(min_length=1, max_length=256)]
NewPassword = Annotated[SecretStr, Field(min_length=15, max_length=256)]


class Payload(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)


class LoginInput(Payload):
    username: Username
    password: Password


class PasswordChange(Payload):
    current_password: Password
    new_password: NewPassword


class PasswordReset(Payload):
    password: NewPassword


class UserCreate(Payload):
    username: Username
    email: Email
    display_name: DisplayName
    role: UserRole
    password: NewPassword


class UserEdit(Payload):
    username: Username | None = None
    email: Email | None = None
    display_name: DisplayName | None = None
    role: UserRole | None = None

    @model_validator(mode="after")
    def nonempty(self):
        if not self.model_fields_set or any(
            getattr(self, key) is None for key in self.model_fields_set
        ):
            raise ValueError("Provide non-null fields to update")
        return self


class UserProfile(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: UUID
    username: str
    email: str
    display_name: str
    role: UserRole
    is_active: bool
    must_change_password: bool


class UserPage(BaseModel):
    items: list[UserProfile]
    total: int
    page: int
    page_size: int


class SessionProfile(BaseModel):
    id: UUID
    created_at: datetime
    expires_at: datetime
    last_used_at: datetime | None
    current: bool
