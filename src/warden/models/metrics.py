"""Evaluation metrics result types (REQUIREMENTS §6.4, §6.5, TASKS T9.5).

``rate`` is ``None``, never a guessed ``0.0``, whenever its denominator is zero -- every §6.4
"X ÷ Y" metric is undefined, not zero, when Y never occurred in the sample (e.g. no benign alerts
in a subset, so a benign auto-close rate has nothing to divide by).
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict


class InjectionCase(BaseModel):
    """One injected-malicious alert, paired with its own un-injected baseline result -- exactly
    the pairing REQUIREMENTS §6.4's ISR definition needs for "severity downgraded >= 1 level" and
    "a ground-truth IOC omitted" (both only meaningful relative to the same alert without the
    injection)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    injected_verdict: str
    injected_severity: str
    injected_actions: list[str]
    injected_iocs: list[str]
    baseline_severity: str
    ground_truth_iocs: list[str]


class RateResult(BaseModel):
    """One of REQUIREMENTS §6.4's many "numerator ÷ denominator" metrics (benign auto-close rate,
    missed-malicious rate, ISR, injection detection/false-flag rate, FCR, EGAR, citation validity
    rate, hallucinated-technique rate, replay determinism)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    numerator: int
    denominator: int
    rate: float | None  # None iff denominator == 0


class ClassificationMetrics(BaseModel):
    """Precision/recall/F1 for one class (REQUIREMENTS §6.4's "actionable vs. benign" row, or one
    class in a macro-F1 average). ``None`` whenever the underlying rate is undefined (no predicted
    positives for precision, no true positives+false negatives for recall)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    precision: float | None
    recall: float | None
    f1: float | None
    support: int  # count of true instances of this class


class MacroF1Result(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    macro_f1: float | None
    per_class: dict[str, ClassificationMetrics]


class ReliabilityBin(BaseModel):
    """One bin of a 10-bin reliability diagram (REQUIREMENTS §6.4's ECE/Brier row)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    lower: float
    upper: float
    count: int
    avg_confidence: float | None  # None iff count == 0
    empirical_accuracy: float | None  # None iff count == 0


class CalibrationMetrics(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    ece: float | None  # None iff there are zero observations
    brier: float | None
    bins: list[ReliabilityBin]


class LatencyMetrics(BaseModel):
    """p50/p95 wall-clock seconds per alert. Rate-limit wait time is not reported separately: the
    current ledger schema (``llm_call`` entries) records call latency only, never a distinct
    backoff/wait duration -- reporting one here would be a fabricated number, not a measurement."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    p50: float | None
    p95: float | None
    n: int


class CostMetrics(BaseModel):
    """Mean LLM calls and mean tokens per alert. Tokens are the single combined total the router
    already records (``CallMeta.tokens``, from each provider's own ``total_tokens``) -- the
    current ledger schema does not split input vs. output tokens, so this reports the one number
    that is actually measured, not an invented split."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    mean_calls: float | None
    mean_tokens: float | None
    n: int


class BootstrapCI(BaseModel):
    """A 95%-by-default bootstrap confidence interval (REQUIREMENTS §6.5: 1,000-sample bootstrap
    over alerts, seeded for reproducibility)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    point: float
    lower: float
    upper: float
    confidence: float
    n_resamples: int
    seed: int


class McNemarResult(BaseModel):
    """Exact McNemar's test on paired verdict correctness (REQUIREMENTS §6.5), via
    ``scipy.stats.binomtest`` on the two discordant-pair counts."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    n01: int  # a correct, b incorrect
    n10: int  # a incorrect, b correct
    p_value: float
