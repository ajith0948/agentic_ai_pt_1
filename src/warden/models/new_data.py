"""Rows of the test on recordings the project had never used (ARCHITECTURE §17.12)."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict

from warden.models.alerts import Alert
from warden.models.bench_v2 import BinaryLabel

NewSuite = Literal["windows_new", "server_new", "web_new"]


class NewAlert(BaseModel):
    """One labelled alert. ``part`` is the event store it lives in."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    part: str
    recording: str  # untrusted: a file, folder or site name; never shown to a model
    group: str  # untrusted: what a sample is capped by and an interval is resampled over
    label: BinaryLabel
    alert: Alert


class NewResult(BaseModel):
    """The three answers for one alert. ``None`` is no answer, never "benign"."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    alert_id: str
    part: str
    recording: str
    group: str
    label: BinaryLabel
    ml: BinaryLabel | None
    team: BinaryLabel | None
    guess: BinaryLabel | None
    why: str
