"""Learning rows and test answers for Windows and server alerts (ARCHITECTURE §17.14)."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict

from warden.models.bench_v2 import BinaryLabel


class HostRow(BaseModel):
    """One event to learn from. The text is untrusted and goes to scikit-learn only."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    source: str
    group: str  # the rule of its alert, or the kind of event
    alert_id: str | None  # None: any event of a harmless computer
    label: BinaryLabel
    heading: str
    fields: tuple[tuple[str, str], ...]
    rules: tuple[str, ...]  # ids of the matching expert rules


class HostResult(BaseModel):
    """The answers for one alert of the sealed test. ``None`` is no answer, never "benign"."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    suite: Literal["windows", "servers"]
    source: str
    recording: str
    group: str
    alert_id: str
    label: BinaryLabel
    ml: BinaryLabel | None
    team: BinaryLabel | None
    guess: BinaryLabel | None
    why: str
