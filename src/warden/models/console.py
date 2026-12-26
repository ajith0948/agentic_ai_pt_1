"""What the web dashboard shows (ARCHITECTURE §12.9). ``ConsoleItem`` holds text from logs and
is for people only: no model ever reads these objects."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from warden.models.bench_v2 import BinaryLabel

LogKind = Literal["web", "windows", "servers"]
Verdict = Literal["attack", "benign", "person"]  # person: no answer, somebody must look
Priority = Literal["critical", "high", "medium", "low"]
IncidentStatus = Literal["open", "in_progress", "resolved"]
AttackGroup = Literal[
    "web_injection", "file_access", "program", "sign_in", "scan", "persistence", "other"
]


class _Model(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class ConsoleItem(_Model):
    """One alert or web request with the answer of each layer."""

    item_id: str
    kind: LogKind
    source: str
    system: str
    title: str
    attack_type: str
    group: AttackGroup
    verdict: Verdict
    rules: BinaryLabel | None  # "attack" when a known sign was found; else None, never "benign"
    ml: BinaryLabel | None  # None: ML cannot read this kind or was not asked
    agents: BinaryLabel | None
    truth: BinaryLabel | None  # only for public recordings
    score: int = Field(ge=0, le=100)
    priority: Priority | None  # None for harmless
    rule_level: str | None = None
    when: datetime | None = None
    source_ip: str = ""
    user: str = ""
    evidence: str = ""
    tactics: list[str] = []
    techniques: list[str] = []
    why: str = ""
    incident: str | None = None


class ConsoleIncident(_Model):
    """Alerts of one system that belong together. ``status`` is set by a person."""

    incident_id: str
    title: str
    system: str
    source: str
    kind: LogKind
    verdict: Verdict
    priority: Priority
    score: int
    first: datetime | None
    last: datetime | None
    items: list[str]
    status: IncidentStatus = "open"


class ConsoleFile(_Model):
    name: str
    status: str
    records: int
    reason: str = ""


class ConsoleRun(_Model):
    run_id: str
    title: str
    kind: Literal["test", "own"]
    made: datetime | None
    events: int  # log events read
    alerts: int  # alerts raised; ``items`` may be a sample of them
    files: list[ConsoleFile]
    notes: list[str]
    items: list[ConsoleItem]
    incidents: list[ConsoleIncident]


class ConsoleRunName(_Model):
    run_id: str
    title: str
    kind: Literal["test", "own"]


class SourceResult(_Model):
    """How each layer did on one public source: right answers out of ``alerts``."""

    kind: LogKind
    test: str
    source: str
    alerts: int
    ml: int
    agents: int
    combined: int
    attacks: int
    attacks_found: int
    false_alarms: int


class HealthCheck(_Model):
    name: str
    ok: bool
    detail: str


class PcLoad(_Model):
    cpu: float | None  # percent; None where it cannot be measured
    memory: float | None
    memory_used_gb: float | None
    memory_total_gb: float | None


class StatusChange(_Model):
    run_id: str = Field(max_length=80)
    incident_id: str = Field(pattern=r"^[0-9a-f]{16}$")
    status: IncidentStatus
