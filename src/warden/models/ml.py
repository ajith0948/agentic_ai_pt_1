"""ML detection result models (WARDEN -- Complete the Three Core Detection Methods, section 6/C).

``anomaly_score`` is the trained IsolationForest's own ``score_samples`` output, negated so a
*higher* number reads as "more anomalous" on a dashboard (sklearn's native convention is the
opposite: more negative is more anomalous, which reads backwards next to every other method's
severity scale in this project). It is a model-internal path-length statistic, not a calibrated
probability of maliciousness, and must never be presented, stored or reported as one.
``is_anomaly`` is the model's own ``predict() == -1`` decision at its trained ``contamination``
rate -- never a second, independently chosen threshold recomputed outside the model.
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from warden.models.outcomes import MethodOutcome


class MLEventScore(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    event_id: str
    host: str
    source: str
    ts: str  # ISO 8601
    anomaly_score: float
    is_anomaly: bool
    top_features: list[tuple[str, str]] = Field(default_factory=list)


class MLDetectionResult(BaseModel):
    """One alert's ML outcome: every trigger event scored, never a recomputed/guessed summary."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    alert_id: str
    outcome: MethodOutcome
    model_version: str | None  # the training run_id that produced the model used, if any
    event_scores: list[MLEventScore]
    flagged_event_count: int = Field(ge=0)
    error: str | None = None
