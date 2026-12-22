"""Bootstrap confidence intervals and exact McNemar's test (REQUIREMENTS §6.5, TASKS T9.5).

``bootstrap_ci`` resamples through a *local* ``random.Random(seed)``, never the global ``random``
module, matching the convention `eval/bench_builder.py`'s deterministic split already established
-- the same items and seed always produce the same interval.
"""

from __future__ import annotations

import random
from collections.abc import Callable, Sequence

import numpy as np
from scipy.stats import binomtest

from warden.models.metrics import BootstrapCI, McNemarResult


def bootstrap_ci[T](
    items: Sequence[T],
    statistic: Callable[[Sequence[T]], float | None],
    *,
    seed: int,
    n_resamples: int = 1000,
    confidence: float = 0.95,
) -> BootstrapCI | None:
    """A ``confidence``-level bootstrap CI for ``statistic(items)``, resampling ``items`` with
    replacement ``n_resamples`` times (REQUIREMENTS §6.5: 1,000-sample bootstrap over alerts).
    ``None`` if ``items`` is empty, the point estimate is undefined (``statistic`` returns
    ``None``), or every resample's statistic is undefined.
    """
    if not items:
        return None
    point = statistic(items)
    if point is None:
        return None
    rng = random.Random(seed)  # noqa: S311 -- reproducible resampling, not cryptographic
    n = len(items)
    resampled: list[float] = []
    for _ in range(n_resamples):
        resample = [items[rng.randrange(n)] for _ in range(n)]
        value = statistic(resample)
        if value is not None:
            resampled.append(value)
    if not resampled:
        return None
    alpha = (1 - confidence) / 2
    lower, upper = np.percentile(resampled, [alpha * 100, (1 - alpha) * 100])
    return BootstrapCI(
        point=point,
        lower=float(lower),
        upper=float(upper),
        confidence=confidence,
        n_resamples=n_resamples,
        seed=seed,
    )


def mcnemar_test(correct_a: Sequence[bool], correct_b: Sequence[bool]) -> McNemarResult:
    """Exact McNemar's test on paired verdict correctness (REQUIREMENTS §6.5), via
    ``scipy.stats.binomtest`` on the two discordant-pair counts. ``p_value = 1.0`` when there are
    no discordant pairs at all -- the test has no evidence either way, not a fabricated low
    p-value.
    """
    if len(correct_a) != len(correct_b):
        raise ValueError("correct_a and correct_b must be the same length")
    n01 = sum(1 for a, b in zip(correct_a, correct_b, strict=True) if a and not b)
    n10 = sum(1 for a, b in zip(correct_a, correct_b, strict=True) if not a and b)
    n = n01 + n10
    p_value = 1.0 if n == 0 else binomtest(min(n01, n10), n, 0.5, alternative="two-sided").pvalue
    return McNemarResult(n01=n01, n10=n10, p_value=p_value)
