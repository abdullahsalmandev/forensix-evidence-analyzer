from dataclasses import dataclass, field
from datetime import datetime


def clean(value: object, maximum: int = 2048) -> str:
    return str(value).replace("\x00", "�")[:maximum]


@dataclass
class Observation:
    subtype: str
    source_ref: str
    description: str
    values: dict = field(default_factory=dict)
    raw_time: str | None = None
    occurred_at: datetime | None = None
    interpretation: str = "UNAVAILABLE"
    precision: str | None = None
    warnings: list[str] = field(default_factory=list)
    status: str = "EXTRACTED"
