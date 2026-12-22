"""Evaluation report contracts (REQUIREMENTS §6.4, §6.5, FR-UI-06, TASKS T9.6).

``ConfigMetrics`` bundles every metric :mod:`warden.eval.metrics` can compute purely from one
config's :class:`~warden.models.eval_results.ResultRow` rows -- it does not claim to cover every
REQUIREMENTS §6.4 row; see ``eval/report.py``'s own module docstring for exactly which rows are
covered from ``ResultRow`` alone and which need data no run produces yet.
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict

from warden.models.metrics import (
    CalibrationMetrics,
    ClassificationMetrics,
    CostMetrics,
    LatencyMetrics,
    MacroF1Result,
    McNemarResult,
    RateResult,
)


class ConfigMetrics(BaseModel):
    """One eval config's metrics over one run's rows."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    config_name: str
    split: str
    n_total: int  # every row in the run, including errored ones
    n_scored: int  # rows with both a label and a prediction -- what classification metrics use
    n_errored: int  # rows whose run raised (ResultRow.errors is non-empty)
    classification: ClassificationMetrics
    macro_f1: MacroF1Result
    benign_auto_close_rate: RateResult
    missed_malicious_rate: RateResult
    false_containment_rate: RateResult
    calibration_confidence: CalibrationMetrics
    calibration_evidence_score: CalibrationMetrics
    latency: LatencyMetrics
    cost: CostMetrics


class AblationComparison(BaseModel):
    """``other_config`` vs. ``baseline_config`` on the same alerts (REQUIREMENTS §6.5): a headline
    accuracy delta with a bootstrap CI, plus exact McNemar on paired verdict correctness.
    ``headline_metric`` names what "accuracy" means here (exact ``label == prediction`` match) so a
    reader never has to guess."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    baseline_config: str
    other_config: str
    n_paired: int  # alerts present and scoreable in both configs
    headline_metric: str
    baseline_accuracy: float | None
    other_accuracy: float | None
    delta_point: float | None  # other_accuracy - baseline_accuracy, bootstrapped
    delta_ci_lower: float | None
    delta_ci_upper: float | None
    mcnemar: McNemarResult | None  # None iff n_paired == 0


class RunMetadata(BaseModel):
    """What produced a report's numbers, so a result can always be traced back to exactly which
    models, prompts and policy were in effect (REQUIREMENTS §6.5's reproducibility ask)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    generated_at: str
    model_ids: dict[str, str]  # role -> "provider:model", from config/models.yaml
    prompt_hashes: dict[str, str]  # prompt stem -> sha256 of its file bytes
    policy_hash: str | None  # sha256 of config/policy.yaml; None if unreadable
    bench_manifest_hash: str | None  # sha256 of the canonical bench manifest; None if none given


class EvalReport(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    configs: list[ConfigMetrics]
    ablations: list[AblationComparison]
    metadata: RunMetadata
