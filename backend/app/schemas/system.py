from typing import Literal

from pydantic import BaseModel


class Health(BaseModel):
    status: Literal["healthy"] = "healthy"
    service: Literal["forensix-api"] = "forensix-api"
    version: str


class Readiness(BaseModel):
    status: Literal["ready"] = "ready"


class SystemInfo(BaseModel):
    name: str
    version: str


class ErrorDetail(BaseModel):
    code: str
    message: str
    request_id: str


class ErrorResponse(BaseModel):
    error: ErrorDetail
