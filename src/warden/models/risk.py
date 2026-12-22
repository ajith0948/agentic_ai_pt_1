"""Rule risk score models and the schema of config/risk_score.yaml (ARCHITECTURE §17.4)."""

from __future__ import annotations

from typing import Annotated, Literal, get_args

from pydantic import BaseModel, ConfigDict, Field, field_validator

RuleLevel = Literal["informational", "low", "medium", "high", "critical"]
UnitFloat = Annotated[float, Field(ge=0.0, le=1.0, allow_inf_nan=False)]


class RiskWeights(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    level_weights: dict[RuleLevel, UnitFloat]
    rule_bonus: UnitFloat
    tactic_bonus: UnitFloat
    window_minutes: int = Field(gt=0)
    decision_threshold: UnitFloat

    @field_validator("level_weights")
    @classmethod
    def _every_level(cls, value: dict[RuleLevel, float]) -> dict[RuleLevel, float]:
        missing = set(get_args(RuleLevel)) - set(value)
        if missing:
            raise ValueError(f"level_weights is missing {sorted(missing)}")
        return value


class RuleRisk(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    alert_id: str
    score: UnitFloat
    level_weight: UnitFloat
    distinct_rules: int = Field(ge=1)  # on the entity in the window, this alert included
    distinct_tactics: int = Field(ge=0)  # distinct "attack.<tactic>" tags, same scope
    repeats: int = Field(ge=1)  # alerts of this rule in the same scope, this one included
