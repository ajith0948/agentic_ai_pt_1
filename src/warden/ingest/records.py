"""Raw records as the loaders emit them, before provenance tiers are assigned (ARCHITECTURE §4.1).

A loader turns one source file into :class:`RawRecord` objects. Each record keeps its original
bytes, and every field it extracts carries a byte span into those bytes when the value can be
located unambiguously. Malformed input is counted in :class:`LoadResult`, never raised.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Literal

Source = Literal["evtx", "json", "apache", "ssh"]


@dataclass(frozen=True)
class RawField:
    path: str  # dotted field path, for example "EventData.CommandLine" or "cs-uri-query"
    value: str
    span: tuple[int, int] | None  # [start, end) in the raw record, or None if not unambiguous


@dataclass(frozen=True)
class RawRecord:
    source: Source
    source_file: str
    index: int  # position of the record in its source file, starting at 0
    raw: bytes
    ts: datetime
    host: str
    channel: str | None
    event_code: str | None
    fields: dict[str, RawField] = field(default_factory=dict)

    @property
    def event_id(self) -> str:
        return f"{self.source_file}:{self.index}"


@dataclass(frozen=True)
class LoadResult:
    records: list[RawRecord]
    malformed: int  # looked like a record but could not be parsed or had no timestamp
    skipped: int  # lines that are not records of this kind (for example other sshd messages)
