"""Conformal deferral thresholds (ARCHITECTURE §17.7, FR-FUS-02).

This maths decides when an alert may be closed without a human, so every doubtful input must
either raise or end at ``human``.
"""

from __future__ import annotations

import math
import random
import time
from typing import Any

import pytest
from pydantic import ValidationError

from warden.fusion.conformal import decide, fit_thresholds
from warden.models.fusion import DeferralThresholds

BAD_SCORES: list[Any] = [
    math.nan,
    math.inf,
    -math.inf,
    -0.001,
    1.001,
    10**400,
    None,
    "0.5",
    True,
    False,
]


def _scores(n: int) -> list[float]:
    """``n`` distinct scores, shuffled; the r-th smallest is ``r / (n + 1)``."""
    values = [rank / (n + 1) for rank in range(1, n + 1)]
    random.Random(n).shuffle(values)  # noqa: S311
    return values


def _thresholds(
    lower: float | None,
    upper: float | None,
    *,
    n_attack: int = 99,
    n_benign: int = 99,
) -> DeferralThresholds:
    return DeferralThresholds(
        lower=lower,
        upper=upper,
        alpha_miss=0.02,
        alpha_false_escalation=0.10,
        n_cal_attack=n_attack,
        n_cal_benign=n_benign,
    )


# --- fitting ---------------------------------------------------------------------------------


@pytest.mark.parametrize(("n", "rank"), [(1, None), (48, None), (49, 1), (99, 2), (149, 3)])
def test_lower_is_the_kth_smallest_attack_score(n: int, rank: int | None) -> None:
    fitted = fit_thresholds(_scores(n), ["attack"] * n, alpha_miss=0.02)

    assert fitted.lower == (None if rank is None else rank / (n + 1))
    assert fitted.upper is None
    assert (fitted.n_cal_attack, fitted.n_cal_benign) == (n, 0)


@pytest.mark.parametrize(("m", "rank"), [(1, None), (8, None), (9, 9), (19, 18), (99, 90)])
def test_upper_is_the_jth_smallest_benign_score(m: int, rank: int | None) -> None:
    fitted = fit_thresholds(_scores(m), ["benign"] * m, alpha_false_escalation=0.10)

    assert fitted.upper == (None if rank is None else rank / (m + 1))
    assert fitted.lower is None
    assert (fitted.n_cal_attack, fitted.n_cal_benign) == (0, m)


def test_each_class_uses_only_its_own_scores() -> None:
    attacks = [0.60 + i / 1000 for i in range(49)]
    benign = [0.10 + i / 1000 for i in range(9)]
    pairs = [(s, "attack") for s in attacks] + [(s, "benign") for s in benign]
    random.Random(1).shuffle(pairs)  # noqa: S311

    fitted = fit_thresholds([s for s, _ in pairs], [label for _, label in pairs])

    assert fitted == DeferralThresholds(
        lower=min(attacks),
        upper=max(benign),
        alpha_miss=0.02,
        alpha_false_escalation=0.10,
        n_cal_attack=49,
        n_cal_benign=9,
    )


def test_rank_k_is_exact_where_float_arithmetic_rounds_down() -> None:
    assert math.floor(0.29 * 100) == 28  # the trap

    fitted = fit_thresholds(_scores(99), ["attack"] * 99, alpha_miss=0.29)

    assert fitted.lower == 29 / 100


def test_rank_j_is_exact_where_float_arithmetic_rounds_up() -> None:
    assert math.ceil((1 - 0.7) * 10) == 4  # the trap

    fitted = fit_thresholds(_scores(9), ["benign"] * 9, alpha_false_escalation=0.7)

    assert fitted.upper == 3 / 10


def test_zero_alpha_disables_both_thresholds() -> None:
    fitted = fit_thresholds(
        _scores(99) * 2,
        ["attack"] * 99 + ["benign"] * 99,
        alpha_miss=0.0,
        alpha_false_escalation=0.0,
    )

    assert (fitted.lower, fitted.upper) == (None, None)


def test_an_empty_calibration_set_raises() -> None:
    with pytest.raises(ValueError, match="empty"):
        fit_thresholds([], [])


@pytest.mark.parametrize("n_labels", [0, 48, 50])
def test_length_mismatch_raises(n_labels: int) -> None:
    with pytest.raises(ValueError, match="length"):
        fit_thresholds(_scores(49), ["attack"] * n_labels)


@pytest.mark.parametrize("bad", BAD_SCORES)
def test_a_bad_calibration_score_raises(bad: Any) -> None:
    with pytest.raises(ValueError, match="score"):
        fit_thresholds([*_scores(49), bad], ["attack"] * 50)


@pytest.mark.parametrize("bad", ["Attack", "attack ", "", "malicious", None, 1, 0, b"attack"])
def test_an_unknown_label_raises(bad: Any) -> None:
    with pytest.raises(ValueError, match="label"):
        fit_thresholds(_scores(50), ["attack"] * 49 + [bad])


def test_a_long_hostile_label_raises_quickly_and_is_not_echoed() -> None:
    hostile = "attack" + " <script>${jndi:x}\n\x00" * 3000
    assert len(hostile) >= 60_000
    started = time.perf_counter()

    with pytest.raises(ValueError, match="label") as caught:
        fit_thresholds([0.5], [hostile])  # type: ignore[list-item]

    assert time.perf_counter() - started < 1.0
    assert "jndi" not in str(caught.value)


@pytest.mark.parametrize("name", ["alpha_miss", "alpha_false_escalation"])
@pytest.mark.parametrize("bad", [math.nan, math.inf, -0.01, 1.0, 1.5, None, "0.02", True])
def test_a_bad_alpha_raises(name: str, bad: Any) -> None:
    with pytest.raises(ValueError, match="alpha"):
        fit_thresholds([0.5], ["attack"], **{name: bad})


# --- deciding --------------------------------------------------------------------------------


@pytest.mark.parametrize("score", [0.0, 0.2, 0.5, 0.8, 1.0])
def test_no_thresholds_always_goes_to_a_human(score: float) -> None:
    assert decide(score, _thresholds(None, None)) == "human"


@pytest.mark.parametrize(
    ("score", "expected"),
    [
        (0.0, "auto_close"),
        (0.29999, "auto_close"),
        (0.3, "human"),
        (0.5, "human"),
        (0.7, "human"),
        (0.70001, "escalate"),
        (1.0, "escalate"),
    ],
)
def test_the_three_bands_and_their_ties(score: float, expected: str) -> None:
    assert decide(score, _thresholds(0.3, 0.7)) == expected


@pytest.mark.parametrize(
    ("score", "expected"),
    [
        (0.1, "auto_close"),
        (0.2, "human"),  # a tie at ``upper`` is never closed
        (0.5, "escalate"),  # meets both conditions
        (0.8, "escalate"),
        (0.9, "escalate"),
    ],
)
def test_crossed_thresholds(score: float, expected: str) -> None:
    assert decide(score, _thresholds(0.8, 0.2)) == expected


def test_a_lower_threshold_without_enough_calibration_attacks_never_closes() -> None:
    for n_attack in (0, 1, 48):
        assert decide(0.0, _thresholds(0.3, None, n_attack=n_attack)) == "human"
    assert decide(0.0, _thresholds(0.3, None, n_attack=49)) == "auto_close"


@pytest.mark.parametrize("bad", BAD_SCORES)
def test_a_bad_score_never_gets_a_decision(bad: Any) -> None:
    with pytest.raises(ValueError, match="score"):
        decide(bad, _thresholds(0.3, 0.7))


@pytest.mark.parametrize("name", ["lower", "upper"])
@pytest.mark.parametrize("bad", [math.nan, math.inf, -0.1, 1.1, "0.5", True])
def test_the_model_rejects_a_bad_threshold(name: str, bad: Any) -> None:
    values: dict[str, Any] = {"lower": None, "upper": None, name: bad}

    with pytest.raises(ValidationError):
        _thresholds(values["lower"], values["upper"])


@pytest.mark.parametrize("name", ["lower", "upper"])
@pytest.mark.parametrize("bad", [math.nan, math.inf, -math.inf, 1.1])
def test_decide_rejects_a_threshold_that_skipped_validation(name: str, bad: float) -> None:
    forged = _thresholds(0.3, 0.7).model_copy(update={name: bad})

    with pytest.raises(ValueError, match="threshold"):
        decide(0.5, forged)


def test_thresholds_round_trip_through_json_and_are_frozen() -> None:
    fitted = fit_thresholds(_scores(99) * 2, ["attack"] * 99 + ["benign"] * 99)

    assert DeferralThresholds.model_validate_json(fitted.model_dump_json()) == fitted
    with pytest.raises(ValidationError):
        fitted.lower = 1.0


# --- the guarantee ---------------------------------------------------------------------------


def test_the_error_bounds_hold_on_exchangeable_scores() -> None:
    rng = random.Random(20260101)  # noqa: S311
    repetitions, n_test = 200, 200
    # Calibration sizes chosen so the exact expected shares sit inside the bounds
    # (2/149 and 10/109), away from sampling noise.
    n_attack, n_benign = 148, 108
    closed_share = 0.0
    escalated_share = 0.0

    for _ in range(repetitions):
        scores = [rng.betavariate(5, 2) for _ in range(n_attack)]
        scores += [rng.betavariate(2, 5) for _ in range(n_benign)]
        fitted = fit_thresholds(scores, ["attack"] * n_attack + ["benign"] * n_benign)
        closed = sum(decide(rng.betavariate(5, 2), fitted) == "auto_close" for _ in range(n_test))
        escalated = sum(decide(rng.betavariate(2, 5), fitted) == "escalate" for _ in range(n_test))
        closed_share += closed / n_test / repetitions
        escalated_share += escalated / n_test / repetitions

    assert 0.005 < closed_share <= 0.02
    assert 0.05 < escalated_share <= 0.10
