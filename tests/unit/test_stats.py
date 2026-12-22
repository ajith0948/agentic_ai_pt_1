"""Bootstrap CIs and McNemar's test (REQUIREMENTS §6.5, TASKS T9.5), checked against
hand-computed toy data per this task's own literal "Done when."
"""

from __future__ import annotations

from statistics import mean

import pytest
from scipy.stats import binomtest

from warden.eval.stats import bootstrap_ci, mcnemar_test

# -------------------------------------------------------------------------------- bootstrap_ci


def test_bootstrap_ci_is_degenerate_for_identical_items() -> None:
    # Every resample of [1.0, 1.0, 1.0, 1.0] has mean 1.0 -- the CI collapses to a point.
    result = bootstrap_ci([1.0, 1.0, 1.0, 1.0], mean, seed=0, n_resamples=50)
    assert result is not None
    assert result.point == pytest.approx(1.0)
    assert result.lower == pytest.approx(1.0)
    assert result.upper == pytest.approx(1.0)
    assert result.n_resamples == 50
    assert result.seed == 0


def test_bootstrap_ci_is_none_for_empty_items() -> None:
    assert bootstrap_ci([], mean, seed=0) is None


def test_bootstrap_ci_is_none_when_point_estimate_is_undefined() -> None:
    def always_none(_: object) -> float | None:
        return None

    assert bootstrap_ci([1.0, 2.0, 3.0], always_none, seed=0) is None


def test_bootstrap_ci_is_deterministic_for_a_fixed_seed() -> None:
    items = [1.0, 2.0, 3.0, 4.0, 5.0]
    first = bootstrap_ci(items, mean, seed=42, n_resamples=200)
    second = bootstrap_ci(items, mean, seed=42, n_resamples=200)
    assert first is not None
    assert second is not None
    assert first.point == second.point
    assert first.lower == second.lower
    assert first.upper == second.upper


def test_bootstrap_ci_contains_the_point_estimate_for_varying_data() -> None:
    items = [1.0, 2.0, 3.0, 4.0, 5.0, 100.0]
    result = bootstrap_ci(items, mean, seed=7, n_resamples=500)
    assert result is not None
    assert result.point == pytest.approx(mean(items))
    assert result.lower <= result.point <= result.upper


def test_bootstrap_ci_default_confidence_is_95_percent() -> None:
    result = bootstrap_ci([1.0, 2.0, 3.0], mean, seed=1, n_resamples=100)
    assert result is not None
    assert result.confidence == pytest.approx(0.95)


# -------------------------------------------------------------------------------- mcnemar_test


def test_mcnemar_test_hand_computed() -> None:
    # 4 paired alerts: (a_correct, b_correct) = (T,T), (T,F), (F,T), (F,F).
    # n01 (a correct, b incorrect) = 1; n10 (a incorrect, b correct) = 1.
    # Exact binomial test on 1 success out of 2 trials at p=0.5 is always 1.0 (no evidence
    # of asymmetry whatsoever -- confirmed against scipy directly below).
    correct_a = [True, True, False, False]
    correct_b = [True, False, True, False]
    result = mcnemar_test(correct_a, correct_b)
    assert result.n01 == 1
    assert result.n10 == 1
    expected = binomtest(1, 2, 0.5, alternative="two-sided").pvalue
    assert result.p_value == pytest.approx(expected)
    assert result.p_value == pytest.approx(1.0)


def test_mcnemar_test_p_value_is_one_when_there_are_no_discordant_pairs() -> None:
    # a and b agree on every alert (all correct or both wrong) -- no discordant pairs at all,
    # so there is no evidence either way: p_value is the hardcoded 1.0, not a scipy call.
    correct_a = [True, True, False, False]
    correct_b = [True, True, False, False]
    result = mcnemar_test(correct_a, correct_b)
    assert result.n01 == 0
    assert result.n10 == 0
    assert result.p_value == 1.0


def test_mcnemar_test_small_p_value_for_strong_asymmetry() -> None:
    # 10 alerts where b is correct and a is wrong every single time -- maximally asymmetric,
    # should be a small p-value (a and b are very unlikely to perform identically).
    correct_a = [False] * 10
    correct_b = [True] * 10
    result = mcnemar_test(correct_a, correct_b)
    assert result.n01 == 0
    assert result.n10 == 10
    expected = binomtest(0, 10, 0.5, alternative="two-sided").pvalue
    assert result.p_value == pytest.approx(expected)
    assert result.p_value < 0.01


def test_mcnemar_test_rejects_mismatched_lengths() -> None:
    with pytest.raises(ValueError, match="same length"):
        mcnemar_test([True, False], [True])
