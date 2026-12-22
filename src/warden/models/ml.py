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

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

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


class MLAlertScore(BaseModel):
    """The alert-level model's answer for one alert (ARCHITECTURE §17.5)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    alert_id: str
    probability: float = Field(ge=0, le=1)  # calibrated P(attack)
    model_version: str
    novelty_max: float = Field(allow_inf_nan=False)
    top_facts: list[str] = Field(max_length=5)  # fact_ids with the largest contribution


ModelKind = Literal["logreg", "hgb"]
ModelVariant = Literal["full", "portable"]  # `real_alerts` only
TrainingSuite = Literal["windows", "real_alerts"]  # the only suites a model may learn from
TrainingSplit = Literal["dev", "calibration"]
_Unit = Annotated[float, Field(ge=0, le=1)]


class _Record(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class FoldReport(_Record):
    """One cross-validation fold. A metric is None when the fold cannot support it."""

    fold: int
    n_train: int
    n_test: int
    train_attack: int
    test_attack: int
    status: Literal["ok", "test_one_class", "train_one_class", "empty"]
    precision: _Unit | None = None
    recall: _Unit | None = None
    f1: _Unit | None = None


class CVReport(_Record):
    """Cross-validation of one kind. Pooled metrics are at probability 0.5, uncalibrated."""

    scheme: Literal["grouped", "stratified"]
    kind: ModelKind
    n_splits: int
    n_items: int
    n_attack: int
    n_groups: int | None
    n_scored: int  # items with an out-of-fold score
    folds: list[FoldReport]
    precision: _Unit | None
    recall: _Unit | None
    f1: _Unit | None
    balanced_accuracy: _Unit | None
    # Raw decision values in the order of the items; None where the fold could not train.
    oof_decisions: list[Annotated[float, Field(allow_inf_nan=False)] | None]
    data_sha256: str  # of the frame and labels, to tie a threshold to its training set


class CalibrationBin(_Record):
    lower: _Unit
    upper: _Unit
    count: int = Field(ge=0)
    mean_probability: _Unit | None
    attack_share: _Unit | None


class DevEvaluation(_Record):
    """The threshold and calibration quality, from calibrated `dev` out-of-fold scores."""

    decision_threshold: _Unit
    brier_score: _Unit
    calibration_table: list[CalibrationBin]


class ModelCardEntry(_Record):
    kind: ModelKind
    variant: ModelVariant | None
    model_version: str
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")  # of the joblib file
    sklearn_version: str
    calibration_method: Literal["isotonic", "sigmoid"]
    columns: list[str]
    training_suites: list[TrainingSuite] = Field(min_length=1)
    split_sizes: dict[TrainingSplit, dict[Literal["attack", "benign"], int]]
    cv_report: list[CVReport] = Field(min_length=1)
    calibration_table: list[CalibrationBin]
    brier_score: _Unit
    probe_result: _Unit | None  # shortcut probe balanced accuracy; None = not run
    decision_threshold: _Unit


class ModelChoice(_Record):
    """The kind to use for one variant, and why (grouped cross-validation on `dev`)."""

    kind: ModelKind
    reason: str
    cv_f1: dict[ModelKind, _Unit | None]


class TransferAlert(_Record):
    """One attack alert of the transfer check: numbers and rule metadata only."""

    probability: _Unit | None  # None: the model gave no score
    flagged: bool | None  # probability at or above the decision threshold; None without a score
    family: str
    trigger_events: int = Field(ge=1)
    web_facts: bool  # False: the alert holds no web request, so the model gives no score

    @model_validator(mode="after")
    def _no_score_is_no_answer(self) -> TransferAlert:
        if (self.probability is None) != (self.flagged is None):
            raise ValueError("an alert has a probability and a flag, or neither")
        return self


class TransferCheck(_Record):
    """The chosen `portable` model on a log suite it was not trained on (counts only)."""

    suite: Literal["ait_rm"]
    kind: ModelKind
    model_version: str
    decision_threshold: _Unit
    attack: list[TransferAlert]
    n_benign: int = Field(ge=0)
    benign_flagged: int = Field(ge=0)
    n_benign_web: int = Field(ge=0)  # benign alerts with web facts
    benign_web_flagged: int = Field(ge=0)
    benign_unscored: int = Field(default=0, ge=0)  # no score: neither flagged nor cleared
    no_score_reason: str | None = None  # why the alerts without a score have none


class ModelCard(_Record):
    """``<suite root>/ml/model_card.json``; keys of ``models`` are "<kind>[_<variant>]"."""

    version: Literal[1] = 1
    models: dict[str, ModelCardEntry]
    chosen: dict[Literal["default", "full", "portable"], ModelChoice] = Field(default_factory=dict)
    transfer: dict[Literal["ait_rm"], TransferCheck] = Field(default_factory=dict)
