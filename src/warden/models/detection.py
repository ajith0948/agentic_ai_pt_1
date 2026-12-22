"""Detection result models (TASKS T1.7, FR-DET-01).

A rule result is data that crosses from the detection package to the CLI and, later, to the alert
builder, so it is a frozen Pydantic model. A rule that could not run carries an ``error`` and no
hits. That keeps a broken rule from looking like a rule that found nothing.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from warden.models.alerts import Alert


class RuleResult(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    rule_id: str
    title: str
    level: str | None = None
    family: str | None = None
    tags: list[str] = Field(default_factory=list)
    hits: int = Field(ge=0)
    event_ids: list[str] = Field(default_factory=list)
    error: str | None = None


class Hit(BaseModel):
    """One event that a rule matched. Alerts are built by grouping hits (TASKS T1.8)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    rule_id: str
    title: str
    level: str | None
    tags: list[str]
    family: str | None
    event_id: str
    host: str
    source: str
    ts: datetime


class ThresholdDetector(BaseModel):
    """A count-in-a-window rule: at least ``threshold`` matching events per ``key`` in ``window``.

    ``where`` keeps only events whose projection column holds one of the listed values. ``key`` is
    the projection column that groups events, such as the source address.

    ``contains`` also requires each listed column to hold one of the substrings, ignoring case.
    ``followed_by`` turns the rule into a sequence: at least ``threshold`` ``where`` events, then,
    within the window, one event of the same key that matches ``followed_by``.

    ``skip_missing_key`` leaves a matching event without ``key`` out of the count and logs how many,
    so the others are still counted. Without it such an event makes the rule report an error.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    rule_id: str = Field(pattern=r"^WARDEN-CUSTOM-[A-Z0-9-]+$")
    title: str
    level: Literal["informational", "low", "medium", "high", "critical"]
    tags: list[str]
    family: str
    source: Literal["evtx", "json", "apache", "ssh"]
    where: dict[str, list[str]]
    contains: dict[str, list[str]] = Field(default_factory=dict)
    followed_by: dict[str, list[str]] = Field(default_factory=dict)
    skip_missing_key: bool = False
    key: str
    threshold: int = Field(ge=1)
    window_seconds: int = Field(gt=0)


class DetectionRun(BaseModel):
    """Everything one ``warden detect`` pass produced, before anything is written.

    A pass that hands its alerts to a sink returns none here, and its results list no event ids.
    ``bench detect`` then sets ``alerts`` to the sequence that reads them back from the store.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    results: list[RuleResult]
    hits: int = Field(ge=0)
    alerts: Sequence[Alert]
