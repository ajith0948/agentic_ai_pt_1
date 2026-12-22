"""Events and provenance (ARCHITECTURE §4.1)."""

from __future__ import annotations

import hashlib
from datetime import datetime
from enum import IntEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator


class Tier(IntEnum):
    """Provenance tier. Lower is more trusted; unknown fields default to T2."""

    T0 = 0  # sensor/system-generated values the attacker cannot choose
    T1 = 1  # observed by the sensor, content is attacker-influenceable
    T2 = 2  # claimed by an external party or directly attacker-supplied


HANDLE_PATTERN = r"^\$[FHUPI]\d+$"


class FieldValue(BaseModel):
    """One extracted field of one event, with its trust tier and byte span."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    handle: str = Field(pattern=HANDLE_PATTERN)  # stable per case, e.g. "$F12"
    path: str  # "EventData.CommandLine"
    value: str  # exact string value; never sent raw to a privileged LLM if T1/T2
    tier: Tier
    span: tuple[int, int] | None = None  # byte offsets in raw record, [start, end)


class NormalizedEvent(BaseModel):
    """A raw record plus its extracted fields. ``raw`` is kept byte-exact (FR-ING-03)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    event_id: str  # f"{source_id}:{record_index}"
    source: Literal["evtx", "json", "apache", "ssh"]
    source_file: str
    source_sha256: str
    raw: bytes
    raw_sha256: str
    ts: datetime  # T0
    host: str  # T0 for local sensors; T1 for remote syslog
    channel: str | None = None
    event_code: str | None = None
    fields: dict[str, FieldValue]

    @model_validator(mode="after")
    def _check_integrity(self) -> NormalizedEvent:
        if hashlib.sha256(self.raw).hexdigest() != self.raw_sha256:
            raise ValueError("raw_sha256 does not match the raw record bytes")
        for key, value in self.fields.items():
            if key != value.path:
                raise ValueError(f"field key {key!r} does not match its path {value.path!r}")
        return self
