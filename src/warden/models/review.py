"""The two-reviewer sample of ``real_web`` (TASKS V6.2)."""

from __future__ import annotations

from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field


class ReviewSheetSummary(BaseModel):
    """What ``bench review-sheet`` wrote. Counts and paths only, nothing from an alert."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    method: str  # whose decisions the sample is drawn from
    sheets: list[Path]
    escalated_available: int = Field(ge=0)
    closed_available: int = Field(ge=0)
    escalated_sampled: int = Field(ge=0)
    closed_sampled: int = Field(ge=0)
    notes: list[str]
