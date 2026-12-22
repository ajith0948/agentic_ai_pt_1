"""Fusion and deferral contracts (ARCHITECTURE §17.7)."""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from warden.models.agents_v2 import MAX_MENU_OPTIONS, VerdictV2
from warden.models.bench_v2 import BinaryLabel
from warden.models.config_models import MAX_CHECKLIST_ITEMS
from warden.models.ml import TrainingSuite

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


class FusionRow(BaseModel):
    """The signals on one alert. Errors never quote the input, which may come from log data."""

    model_config = ConfigDict(
        frozen=True, extra="forbid", strict=True, allow_inf_nan=False, hide_input_in_errors=True
    )

    alert_id: str
    risk: float | None = Field(ge=0.0, le=1.0)  # None = no rule risk score for this suite
    ml_probability: float = Field(ge=0.0, le=1.0)
    agent_verdict: VerdictV2 | None  # None when agents did not run or failed
    agents_agree: bool | None
    n_attack_options: int = Field(ge=0, le=MAX_MENU_OPTIONS)
    n_benign_options: int = Field(ge=0, le=MAX_MENU_OPTIONS)
    checklist_high_risk: int = Field(ge=0, le=MAX_CHECKLIST_ITEMS)


# The stacker's inputs, in order. A stored stacker with any other list is rejected.
FUSION_FEATURES: tuple[str, ...] = (
    "risk",
    "risk_missing",
    "ml_probability",
    "agent_missing",
    "agent_malicious",
    "agent_suspicious",
    "agent_benign",
    "agent_insufficient_evidence",
    "agents_agree_yes",
    "agents_agree_no",
    "n_attack_options",
    "n_benign_options",
    "checklist_high_risk",
)


class Stacker(BaseModel):
    """A fitted logistic regression as plain numbers, one per feature, stored as JSON.

    ``score = sigmoid(sum(coefficients * (x - means) / scales) + intercept)``
    """

    model_config = ConfigDict(
        frozen=True, extra="forbid", strict=True, allow_inf_nan=False, hide_input_in_errors=True
    )

    version: Literal[1]
    features: list[str]
    means: list[float]
    scales: list[Annotated[float, Field(gt=0.0)]]
    coefficients: list[float]
    intercept: float
    n_rows: int = Field(ge=2)
    n_groups: int = Field(ge=1)

    @model_validator(mode="after")
    def _matches_the_features(self) -> Stacker:
        if tuple(self.features) != FUSION_FEATURES:
            raise ValueError("the stacker was fitted on other features")
        if any(
            len(v) != len(FUSION_FEATURES) for v in (self.means, self.scales, self.coefficients)
        ):
            raise ValueError("one mean, scale and coefficient is needed per feature")
        return self


_Score = Annotated[float, Field(ge=0.0, le=1.0)]


class _Record(BaseModel):
    model_config = ConfigDict(
        frozen=True, extra="forbid", strict=True, allow_inf_nan=False, hide_input_in_errors=True
    )


class MLProbabilities(_Record):
    """What ``ml`` says about the alerts of one split. None: it could not score the alert."""

    probabilities: dict[str, _Score | None]
    reasons: dict[str, str]  # alerts that have no score for a reason of their own
    missing: str  # why any other alert has none
    model_version: str


class AlertSignals(_Record):
    """One labelled alert as the fit sees it."""

    alert_id: str
    label: BinaryLabel
    group: str
    risk: _Score | None  # None = no rule risk score for this suite
    ml_probability: _Score | None  # None = `ml` could not score it; it is left out of the fit
    opinion: BinaryLabel | None  # the agents' view before the closing rule; None = no result


class AgentCoverage(_Record):
    """Which agent results the fit had. ``mode`` is None when it had none (an agent-free fit)."""

    mode: Literal["blind", "informed"] | None
    coverage: Literal["none", "partial", "all"]
    dev_opinions: int = Field(ge=0)
    dev_alerts: int = Field(ge=0)
    calibration_opinions: int = Field(ge=0)
    calibration_alerts: int = Field(ge=0)

    @model_validator(mode="after")
    def _none_means_no_mode(self) -> AgentCoverage:
        if (self.coverage == "none") != (self.mode is None):
            raise ValueError("a mode is named exactly when there are agent results")
        return self


class DecisionCounts(_Record):
    """Deferral decisions on the alerts of one label. Alerts without a score count as human."""

    auto_close: int = Field(default=0, ge=0)
    escalate: int = Field(default=0, ge=0)
    human: int = Field(default=0, ge=0)


class FusionArtifact(_Record):
    """``<suite root>/ml/fusion.json``: everything the hybrid method and the gate need."""

    version: Literal[1]
    suite: TrainingSuite
    manifest_sha256: str  # of the manifest it was fitted on
    ml_model_version: str  # of the alert model whose probabilities it was fitted on
    uses_risk: bool  # fitted with a rule risk score
    agents: AgentCoverage
    stacker: Stacker
    thresholds: DeferralThresholds  # on the stacker's score, from `calibration`
    ml_thresholds: DeferralThresholds  # on the ML probability alone: the cascade band
    dev_scores: dict[str, _Score]  # cross-fitted: the only honest scores of the `dev` alerts
    n_dev_without_ml: int = Field(ge=0)
    n_calibration_without_ml: int = Field(ge=0)
    calibration_counts: dict[BinaryLabel, DecisionCounts]
    ml_calibration_counts: dict[BinaryLabel, DecisionCounts]
