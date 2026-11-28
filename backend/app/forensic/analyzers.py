"""Execution contract shared by forensic analyzers."""

from collections.abc import Callable
from dataclasses import dataclass
from uuid import UUID

from app.forensic.readers.preserved import PreservedReader
from app.models.analysis import IndexedFile, IndexedVolume

PREVIEW_BYTES = 4096
PREVIEW_BUDGET = 8 * 1024**2


class IndexLimit(RuntimeError):
    pass


@dataclass
class AnalysisContext:
    case_id: UUID
    evidence_id: UUID
    job_id: UUID
    actor_id: UUID
    reader: PreservedReader
    config: dict[str, int]
    save: Callable[[IndexedVolume | IndexedFile], None]
    check: Callable[[], None]
    processed: int = 0
    preview_budget: int = PREVIEW_BUDGET
    incomplete: bool = False

    def entry(self, row: IndexedFile, read: Callable[[int], bytes] | None = None) -> None:
        if self.processed >= self.config["max_entries"]:
            raise IndexLimit
        if read is not None and self.preview_budget and row.size is not None:
            limit = min(self.preview_budget, PREVIEW_BYTES, row.size)
            try:
                row.preview = read(limit) if limit else b""
                self.preview_budget -= len(row.preview)
            except (OSError, RuntimeError, ValueError, OverflowError):
                self.incomplete = True
        self.save(row)
        self.processed += 1
        self.check()


Analyzer = Callable[[AnalysisContext], None]
