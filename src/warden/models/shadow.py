"""Own-environment shadow run and its two-reviewer score (ARCHITECTURE §17.9, FR-RWD-07)."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from warden.models.bench_v2 import BinaryLabel


class ShadowFile(BaseModel):
    """What happened to one entry of the logs directory. ``name`` is relative to it."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str
    status: Literal["loaded", "skipped", "failed"]
    kind: Literal["apache", "ssh", "evtx"] | None = None
    reason: str | None = None  # set for skipped and failed
    records: int = Field(default=0, ge=0)
    malformed: int = Field(default=0, ge=0)
    skipped_lines: int = Field(default=0, ge=0)


class ShadowML(BaseModel):
    """The alert model's score of one sampled alert. A score, not a verdict."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    probability: float = Field(ge=0, le=1)  # calibrated P(attack)
    attack: bool  # at or above the model's decision threshold
    model_version: str


class ShadowGuess(BaseModel):
    """The triage team's answer for one sampled alert and the best guess with ML (§17.11)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    team: BinaryLabel | None  # None: no accepted answer
    guess: BinaryLabel | None  # §17.11; None: a person looks
    why: str  # fixed words only
    pattern: str | None = None  # §17.13, a hash; None: people's answers are not kept


class ShadowReport(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    run_id: str
    run_dir: Path
    sheet_path: Path
    seed: int
    sample: int = Field(ge=1)
    files: list[ShadowFile]
    events: int = Field(ge=0)
    alerts: int = Field(ge=0)
    alerts_by_level: dict[str, int]
    sampled_by_level: dict[str, int]
    sampled_ids: list[str]  # the alert ids in the review sheet, in sheet order
    web_raised: list[str] = Field(default_factory=list)  # those of them the web layer raised
    rule_errors: list[str]  # rules that could not run, so their silence means nothing
    notes: list[str]
    ml: dict[str, ShadowML] = Field(default_factory=dict)  # alert id; absent: not scored
    guesses: dict[str, ShadowGuess] = Field(default_factory=dict)  # only with --agents


class MethodAccuracy(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    method: str
    n: int = Field(ge=0)
    correct: int = Field(ge=0)
    accuracy: float | None  # None when n is 0


class ShadowScore(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    run_id: str
    n_rows: int = Field(ge=0)
    n_unsure: int = Field(ge=0)  # rows either reviewer marked unsure, left out of everything
    n_compared: int = Field(ge=0)
    n_agreed: int = Field(ge=0)
    kappa: float | None
    kappa_reason: str | None  # set exactly when kappa is None
    accuracy: list[MethodAccuracy]  # against the labels both reviewers agreed on
