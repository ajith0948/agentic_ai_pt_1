"""Split conformal, class-conditional deferral thresholds (ARCHITECTURE §17.7, FR-FUS-02).

These thresholds decide when an alert may be closed without a human. Every doubtful input
raises ``ValueError`` (the caller turns that into ``needs_human``) or ends at ``human``.
Error messages never repeat an input value, because labels and scores may come from log data.
"""

from __future__ import annotations

import math
from collections.abc import Sequence
from fractions import Fraction
from numbers import Real

from warden.models.bench_v2 import BinaryLabel
from warden.models.fusion import DeferralDecision, DeferralThresholds


def _unit_value(value: object, what: str) -> float:
    """``value`` as a float, if it is a real number in [0, 1]. NaN fails the range test."""
    if isinstance(value, Real) and not isinstance(value, bool):
        try:
            number = float(value)
        except OverflowError:
            number = math.inf
        if 0.0 <= number <= 1.0:
            return number
    raise ValueError(f"{what} must be a finite number in [0, 1]")


def _exact_alpha(alpha: object, what: str) -> Fraction:
    """The decimal the caller wrote (0.02 is 1/50), not the nearest binary float."""
    value = _unit_value(alpha, what)
    if value == 1.0:
        raise ValueError(f"{what} must be below 1")
    return Fraction(repr(value))


def _attack_rank(alpha_miss: float, n: int) -> int:
    """``k = floor(alpha_miss * (n + 1))``; 0 means the data cannot support auto-close."""
    return math.floor(_exact_alpha(alpha_miss, "alpha_miss") * (n + 1))


def _benign_rank(alpha_false_escalation: float, m: int) -> int:
    """``j = ceil((1 - alpha) * (m + 1))``; above ``m`` means no auto-escalation."""
    alpha = _exact_alpha(alpha_false_escalation, "alpha_false_escalation")
    return math.ceil((1 - alpha) * (m + 1))


def fit_thresholds(
    scores: Sequence[float],
    labels: Sequence[BinaryLabel],
    *,
    alpha_miss: float = 0.02,
    alpha_false_escalation: float = 0.10,
) -> DeferralThresholds:
    """Fit ``lower`` on the calibration attacks and ``upper`` on the calibration benign.

    A class with too few scores gets ``None``. No data at all, a length mismatch, an unknown
    label or a score outside [0, 1] raises ``ValueError``.
    """
    if len(scores) != len(labels):
        raise ValueError("scores and labels differ in length")
    if len(scores) == 0:
        raise ValueError("the calibration set is empty")

    attacks: list[float] = []
    benign: list[float] = []
    for score, label in zip(scores, labels, strict=True):
        value = _unit_value(score, "a calibration score")
        if not isinstance(label, str) or label not in ("attack", "benign"):
            raise ValueError("unknown calibration label")
        (attacks if label == "attack" else benign).append(value)
    attacks.sort()
    benign.sort()

    k = _attack_rank(alpha_miss, len(attacks))
    j = _benign_rank(alpha_false_escalation, len(benign))
    return DeferralThresholds(
        lower=attacks[k - 1] if k >= 1 else None,
        upper=benign[j - 1] if j <= len(benign) else None,
        alpha_miss=float(alpha_miss),
        alpha_false_escalation=float(alpha_false_escalation),
        n_cal_attack=len(attacks),
        n_cal_benign=len(benign),
    )


def decide(score: float, thresholds: DeferralThresholds) -> DeferralDecision:
    """``escalate`` above ``upper``, else ``auto_close`` below ``lower``, else ``human``.

    A score equal to either threshold is never closed. A ``lower`` that its own calibration
    count cannot support is ignored.
    """
    value = _unit_value(score, "the score")
    lower, upper = thresholds.lower, thresholds.upper
    # Checked again here: ``model_copy`` and ``model_construct`` skip validation.
    if lower is not None:
        lower = _unit_value(lower, "the lower threshold")
    if upper is not None:
        upper = _unit_value(upper, "the upper threshold")

    if upper is not None and value > upper:
        return "escalate"
    if (
        lower is not None
        and value < lower
        and value != upper
        and _attack_rank(thresholds.alpha_miss, thresholds.n_cal_attack) >= 1
    ):
        return "auto_close"
    return "human"
