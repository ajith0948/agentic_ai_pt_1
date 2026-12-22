"""Binary metrics and the cluster bootstrap for benchmark v2 (ARCHITECTURE §17.8)."""

from __future__ import annotations

import math
from collections import Counter
from collections.abc import Callable, Hashable, Sequence

import numpy as np

from warden.models.bench_v2 import BinaryLabel
from warden.models.metrics_v2 import BinaryReport

_LABELS = ("attack", "benign")


def _ratio(numerator: float, denominator: float) -> float | None:
    return numerator / denominator if denominator else None


def binary_report(
    labels: Sequence[BinaryLabel],
    predictions: Sequence[BinaryLabel | None],
    *,
    strict: bool,
) -> BinaryReport:
    """Confusion counts and metrics. A ``None`` prediction is an abstention: left out when not
    ``strict``, counted as wrong when ``strict`` (a missed attack, or a false positive).
    ``missed_attack_rate`` is ``fn / (tp + fn)`` of those counts.
    """
    if not labels or len(labels) != len(predictions):
        raise ValueError("labels and predictions must be non-empty and of equal length")
    counts = Counter(zip(labels, predictions, strict=True))
    if any(a not in _LABELS or (p is not None and p not in _LABELS) for a, p in counts):
        raise ValueError("a label or prediction is not 'attack' or 'benign'")

    n = len(labels)
    missed, false_alarm = counts["attack", None], counts["benign", None]
    decided = n - missed - false_alarm
    tp = counts["attack", "attack"]
    tn = counts["benign", "benign"]
    fn = counts["attack", "benign"] + (missed if strict else 0)
    fp = counts["benign", "attack"] + (false_alarm if strict else 0)

    precision = _ratio(tp, tp + fp)
    recall = _ratio(tp, tp + fn)
    specificity = _ratio(tn, tn + fp)
    balanced = None if recall is None or specificity is None else (recall + specificity) / 2
    return BinaryReport(
        n=n,
        decided=decided,
        coverage=decided / n,
        tp=tp,
        fp=fp,
        fn=fn,
        tn=tn,
        accuracy=_ratio(tp + tn, tp + fp + fn + tn),
        balanced_accuracy=balanced,
        precision=precision,
        recall=recall,
        f1=None if precision is None or recall is None else _ratio(2 * tp, 2 * tp + fp + fn),
        mcc=_ratio(tp * tn - fp * fn, math.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))),
        missed_attack_rate=_ratio(fn, tp + fn),
    )


def cluster_bootstrap_ci(
    labels: Sequence[BinaryLabel],
    predictions: Sequence[BinaryLabel | None],
    groups: Sequence[Hashable],
    metric: Callable[..., float | None],
    *,
    n: int = 1000,
    seed: int = 0,
) -> tuple[float, float] | None:
    """95% percentile interval of ``metric(labels, predictions)`` over ``n`` resamples. Each
    resample draws whole groups with replacement, as many as there are groups. ``None`` if there
    are no rows, the metric is undefined on the data, or it is undefined on every resample.
    """
    if not len(labels) == len(predictions) == len(groups) or n < 1:
        raise ValueError("labels, predictions and groups must be of equal length, and n >= 1")
    if not labels or metric(list(labels), list(predictions)) is None:
        return None

    ids: dict[Hashable, int] = {}
    codes = np.array([ids.setdefault(group, len(ids)) for group in groups])
    rows = np.argsort(codes, kind="stable")  # row numbers, group by group
    sizes = np.bincount(codes)
    starts = np.cumsum(sizes) - sizes
    label_array = np.array(labels, dtype=object)
    prediction_array = np.array(predictions, dtype=object)

    rng = np.random.default_rng(seed)
    values: list[float] = []
    for _ in range(n):
        drawn = rng.integers(len(sizes), size=len(sizes))
        drawn_sizes = sizes[drawn]
        total = int(drawn_sizes.sum())
        # Position in `rows` of every row of every drawn group, without a Python loop.
        shift = starts[drawn] - (np.cumsum(drawn_sizes) - drawn_sizes)
        picked = rows[np.repeat(shift, drawn_sizes) + np.arange(total)]
        value = metric(label_array[picked].tolist(), prediction_array[picked].tolist())
        if value is not None:
            values.append(value)
    if not values:
        return None
    lower, upper = np.percentile(values, [2.5, 97.5])
    return float(lower), float(upper)
