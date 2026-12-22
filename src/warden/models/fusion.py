"""Fusion and deferral contracts (ARCHITECTURE §17.7)."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

DeferralDecision = Literal["auto_close", "escalate", "human"]


class DeferralThresholds(BaseModel):
    """Conformal thresholds. A value that is not a finite score in [0, 1] is rejected."""

    model_config = ConfigDict(frozen=True, extra="forbid", strict=True, allow_inf_nan=False)

    lower: float | None = Field(ge=0.0, le=1.0)  # None = auto-close disabled
    upper: float | None = Field(ge=0.0, le=1.0)  # None = auto-escalate disabled
    alpha_miss: float = Field(ge=0.0, lt=1.0)
    alpha_false_escalation: float = Field(ge=0.0, lt=1.0)
    n_cal_attack: int = Field(ge=0)
    n_cal_benign: int = Field(ge=0)
