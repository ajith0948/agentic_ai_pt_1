"""Human-reviewer evidence for one WARDEN-Bench candidate alert (REQUIREMENTS §6.2, TASKS T9.1,
docs/labeling_guide.md).

This is a *different* boundary from ARCHITECTURE §6's "T1/T2 never raw in a privileged prompt": it
never reaches an LLM at all, only a human reviewer's own reading of `data/bench/review_evidence.md`
alongside `review_candidates.csv`. So, unlike `models/evidence.py`'s `EvidenceItem` (built for a
privileged prompt, deliberately "structured, enum/numeric only"), these models carry the actual
field values a reviewer needs to judge intent -- command lines, file paths, registry targets --
after a best-effort scan for obvious credential-like substrings (`eval/review_evidence.py:redact`).
Nothing here assigns or implies a label; that stays a human's call per REQUIREMENTS §6.2.
"""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field

from warden.models.events import Tier


class ReviewField(BaseModel):
    """One field of one stored event, after redaction. Mirrors ``FieldValue`` minus the internal
    handle/span, which carry no meaning for a human reading a one-off report."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    path: str
    value: str
    tier: Tier


class ReviewEvent(BaseModel):
    """One stored event, every field it carries included (after redaction)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    event_id: str
    ts: datetime
    source: str
    source_file: str
    channel: str | None
    event_code: str | None
    fields: list[ReviewField]


class ReviewChildProcess(BaseModel):
    """One process-create event recorded as a direct child of the alert's triggering process,
    reduced to the few fields that matter for "what did it spawn" -- the full event is always
    still in the store under ``event_id`` if a reviewer wants more."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    event_id: str
    ts: datetime
    image: str | None
    command_line: str | None
    user: str | None


class ReviewContextBreakdown(BaseModel):
    """How many further context events exist beyond what is shown in full, grouped by
    ``(source, channel, event_code)`` -- a count, never raw field text, so a Sysmon-heavy context
    window (ARCHITECTURE §15's process-tree context can run into the hundreds) stays readable."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    source: str
    channel: str | None
    event_code: str | None
    count: int = Field(ge=1)


class AlertReviewEvidence(BaseModel):
    """Everything retrievable for one candidate alert: its own safe summary fields (identical to
    what `export_review_candidates` already writes), the full triggering event(s), its immediate
    process lineage, and an honest count of what else exists in its recorded context window."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    alert_id: str
    rule_id: str
    rule_title: str
    rule_level: str
    rule_tags: list[str]
    family: str
    host: str
    first_seen: datetime
    last_seen: datetime
    auto_label_reason: str

    trigger_events: list[ReviewEvent]
    parent_processes: list[ReviewEvent] = Field(default_factory=list)
    self_process_events: list[ReviewEvent] = Field(default_factory=list)
    child_processes: list[ReviewChildProcess] = Field(default_factory=list)
    child_processes_omitted: int = Field(ge=0, default=0)
    context_breakdown: list[ReviewContextBreakdown] = Field(default_factory=list)

    missing_trigger_event_ids: list[str] = Field(default_factory=list)
    missing_context_event_ids: list[str] = Field(default_factory=list)
