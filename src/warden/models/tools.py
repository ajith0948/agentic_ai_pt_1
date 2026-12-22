"""Tool results and the asset inventory (ARCHITECTURE §10, TASKS T5.1).

Results carry handles, counts, enums, timestamps and T0 metadata. No field holds a raw value from a
log. An untrusted string therefore cannot reach a privileged prompt through a tool result.
"""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from warden.models.kb import KBHit

Criticality = Literal["low", "medium", "high", "critical"]
Country = Annotated[str, Field(pattern=r"^[A-Z]{2}$")]  # ISO 3166-1 alpha-2
Verdict = Literal["malicious", "suspicious", "benign"]


class AssetEntry(BaseModel):
    """One host or user in ``config/assets.yaml``. Trusted configuration, never case data."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str = Field(min_length=1)
    role: str = Field(min_length=1)  # workstation, server, domain_controller, database, ...
    criticality: Criticality
    owner: str = Field(min_length=1)
    crown_jewel: bool = False


class AssetInventory(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    hosts: list[AssetEntry]
    users: list[AssetEntry]

    @model_validator(mode="after")
    def _names_are_unique(self) -> AssetInventory:
        for label, entries in (("host", self.hosts), ("user", self.users)):
            names = [entry.name.casefold() for entry in entries]
            if len(names) != len(set(names)):
                raise ValueError(f"duplicate {label} names in the asset inventory")
        return self


class AssetRecord(BaseModel):
    """The assets answer. ``handle`` is the input; ``name`` comes from the inventory only."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    handle: str
    kind: Literal["host", "user"]
    found: bool
    name: str | None  # set only from the inventory, so a case string is never echoed
    role: str | None
    criticality: Literal["low", "medium", "high", "critical", "unknown"]
    owner: str | None
    crown_jewel: bool


class EventSummary(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    event_id: str
    ts: datetime
    source: str
    channel: str | None
    event_code: str | None


class SearchEventsResult(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    host_handle: str
    window_start: datetime
    window_end: datetime
    events: list[EventSummary]
    total: int
    truncated: bool


class LinkedProcess(BaseModel):
    """One event in a process tree. A GUID with no handle in the case is withheld and counted."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    event_id: str
    ts: datetime
    event_code: str | None
    process_handle: str | None
    parent_handle: str | None
    unresolved_links: int


class ProcessTreeResult(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    process_handle: str
    processes: list[LinkedProcess]
    total: int
    truncated: bool


class PriorAlertsResult(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    host_handle: str
    rule_id: str
    lookback_days: int
    as_of: datetime
    verdict_counts: dict[str, int]


class LogonHistoryResult(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    user_handle: str
    host_handle: str
    window_start: datetime
    window_end: datetime
    total: int
    by_logon_type: dict[str, int]
    by_outcome: dict[str, int]


class KBSearchResult(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    hits: list[KBHit]


class VirusTotalResult(BaseModel):
    """VirusTotal's report for a file hash, an IP address or a domain: counts and a date only.

    The provider's tags, names and other text are dropped by the client before this is built.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    kind: Literal["file", "ip", "domain"]
    found: bool
    malicious: int = Field(ge=0)
    suspicious: int = Field(ge=0)
    harmless: int = Field(ge=0)
    undetected: int = Field(ge=0)
    last_analysis_date: datetime | None


class AbuseIPDBResult(BaseModel):
    """AbuseIPDB's numbers for one address. The ISP and usage type are free text, so dropped."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    abuse_confidence: int = Field(ge=0, le=100)
    total_reports: int = Field(ge=0)
    country: Country | None
    is_tor: bool


class LocalTIResult(BaseModel):
    """A local threat-intel lookup: a verdict and a score, never the record's text."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    found: bool
    verdict: Verdict | None
    score: int | None = Field(default=None, ge=0, le=100)


class LocalTIRecord(BaseModel):
    """One indicator in ``data/ti/local_ti.json``. A verdict and a score only: no free text."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    verdict: Verdict
    score: int = Field(ge=0, le=100)


class ToolCall(BaseModel):
    """A call that passed the tool policy and every argument check (TASKS T5.2).

    Arguments are handles, validated IOC values or typed scalars. Raw case text never appears here.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    node: str
    tool: str
    arguments: dict[str, str | int | list[str]]
