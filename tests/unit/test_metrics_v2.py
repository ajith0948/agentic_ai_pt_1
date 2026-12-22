"""Benchmark v2 metrics (ARCHITECTURE §17.8). Expected values are worked out by hand."""

from __future__ import annotations

import math
import time
from collections import Counter
from collections.abc import Sequence

import pytest

from warden.eval.metrics_v2 import binary_report, cluster_bootstrap_ci
from warden.models.bench_v2 import BinaryLabel

A: BinaryLabel = "attack"
B: BinaryLabel = "benign"
# attack x4, benign x6; TP 3, FN 1, FP 2, TN 4
LABELS = [A] * 4 + [B] * 6
PREDS: list[BinaryLabel | None] = [A, A, A, B, A, A, B, B, B, B]


def _accuracy(labels: Sequence[BinaryLabel], preds: Sequence[BinaryLabel | None]) -> float | None:
    return binary_report(labels, preds, strict=True).accuracy


@pytest.mark.parametrize("strict", [False, True])
def test_hand_calculated_report(strict: bool) -> None:
    r = binary_report(LABELS, PREDS, strict=strict)
    assert (r.n, r.decided, r.coverage) == (10, 10, 1.0)
    assert (r.tp, r.fp, r.fn, r.tn) == (3, 2, 1, 4)
    assert r.accuracy == pytest.approx(0.70)
    assert r.precision == pytest.approx(0.60)  # 3 / 5
    assert r.recall == pytest.approx(0.75)  # 3 / 4
    assert r.f1 == pytest.approx(2 / 3)  # 6 / 9
    assert r.balanced_accuracy == pytest.approx((3 / 4 + 4 / 6) / 2)
    assert r.mcc == pytest.approx(10 / math.sqrt(600))  # (12 - 2) / sqrt(5*4*6*5)
    assert r.missed_attack_rate == pytest.approx(0.25)


# Row 0 (attack, was TP) and row 9 (benign, was TN) abstain.
ABSTAINING: list[BinaryLabel | None] = [None, *PREDS[1:9], None]


def test_abstentions_left_out_when_not_strict() -> None:
    r = binary_report(LABELS, ABSTAINING, strict=False)
    assert (r.n, r.decided, r.coverage) == (10, 8, 0.8)
    assert (r.tp, r.fp, r.fn, r.tn) == (2, 2, 1, 3)
    assert r.accuracy == pytest.approx(5 / 8)
    assert r.recall == pytest.approx(2 / 3)
    assert r.missed_attack_rate == pytest.approx(1 / 3)


def test_abstentions_count_as_wrong_when_strict() -> None:
    r = binary_report(LABELS, ABSTAINING, strict=True)
    assert (r.n, r.decided, r.coverage) == (10, 8, 0.8)
    assert (r.tp, r.fp, r.fn, r.tn) == (2, 3, 2, 3)
    assert r.accuracy == pytest.approx(0.5)
    assert r.precision == pytest.approx(2 / 5)
    assert r.recall == pytest.approx(0.5)
    assert r.missed_attack_rate == pytest.approx(0.5)


def test_zero_denominators_give_none_not_zero() -> None:
    r = binary_report(["benign", "benign"], ["benign", "benign"], strict=False)
    assert r.accuracy == 1.0
    assert r.precision is None
    assert r.recall is None
    assert r.f1 is None
    assert r.balanced_accuracy is None
    assert r.mcc is None
    assert r.missed_attack_rate is None


def test_nothing_decided() -> None:
    r = binary_report(["attack", "benign"], [None, None], strict=False)
    assert (r.n, r.decided, r.coverage) == (2, 0, 0.0)
    assert r.accuracy is None
    assert r.missed_attack_rate is None


def test_a_real_zero_stays_zero() -> None:
    r = binary_report(["attack", "benign"], ["benign", "attack"], strict=False)
    assert (r.precision, r.recall, r.f1) == (0.0, 0.0, 0.0)
    assert r.mcc == pytest.approx(-1.0)


@pytest.mark.parametrize(
    ("labels", "preds"),
    [
        ([], []),
        (["attack"], []),
        (["x" * 60_000], ["attack"]),
        (["attack"], ["x" * 60_000]),
        (["unlabelled"], ["benign"]),
        ([None], ["benign"]),
    ],
)
def test_bad_input_is_refused_without_echoing_it(labels: list[str], preds: list[str]) -> None:
    with pytest.raises(ValueError, match="label") as caught:
        binary_report(labels, preds, strict=True)  # type: ignore[arg-type]
    assert len(str(caught.value)) < 200


def test_bootstrap_resamples_whole_groups() -> None:
    labels = [A] * 3 + [B] * 5 + [A] * 7
    preds: list[BinaryLabel | None] = [*[A] * 3, *[B] * 5, *[None] * 7]
    groups = ["a"] * 3 + ["b"] * 5 + ["c"] * 7
    seen: list[tuple[int, int, int]] = []

    def record(lab: Sequence[BinaryLabel], pred: Sequence[BinaryLabel | None]) -> float:
        counts = Counter(zip(lab, pred, strict=True))
        rows = (counts["attack", "attack"], counts["benign", "benign"], counts["attack", None])
        seen.append(rows)
        return 1.0

    assert cluster_bootstrap_ci(labels, preds, groups, record, n=200) == (1.0, 1.0)
    for a, b, c in seen:
        assert (a % 3, b % 5, c % 7) == (0, 0, 0)
        assert a // 3 + b // 5 + c // 7 == 3  # as many groups drawn as there are
    assert len(set(seen)) > 3


def test_bootstrap_interleaved_groups_stay_together() -> None:
    labels: list[BinaryLabel] = ["attack", "benign", "attack", "benign"]
    preds: list[BinaryLabel | None] = ["attack", "benign", "attack", "benign"]

    def balance(lab: Sequence[BinaryLabel], pred: Sequence[BinaryLabel | None]) -> float:
        return float(lab.count("attack") % 2 + lab.count("benign") % 2)

    assert cluster_bootstrap_ci(labels, preds, ["a", "b", "a", "b"], balance) == (0.0, 0.0)


def test_bootstrap_hand_case() -> None:
    # One right and one wrong group: accuracy is 0, 0.5 or 1 with chance 1/4, 1/2, 1/4.
    interval = cluster_bootstrap_ci([A, A], [A, B], ["a", "b"], _accuracy)
    assert interval == (0.0, 1.0)


def test_bootstrap_same_seed_same_interval() -> None:
    groups = [f"g{i}" for i in range(10)]
    first = cluster_bootstrap_ci(LABELS, PREDS, groups, _accuracy, seed=7)
    assert first is not None
    assert 0.0 <= first[0] <= 0.7 <= first[1] <= 1.0
    assert first == cluster_bootstrap_ci(LABELS, PREDS, groups, _accuracy, seed=7)
    others = {
        cluster_bootstrap_ci(LABELS, PREDS, groups, _accuracy, n=37, seed=s) for s in range(8)
    }
    assert len(others) > 1


def test_bootstrap_undefined() -> None:
    def never(lab: Sequence[BinaryLabel], pred: Sequence[BinaryLabel | None]) -> None:
        return None

    assert cluster_bootstrap_ci(LABELS, PREDS, ["g"] * 10, never) is None
    assert cluster_bootstrap_ci([], [], [], _accuracy) is None


def test_bootstrap_skips_undefined_resamples() -> None:
    def recall(lab: Sequence[BinaryLabel], pred: Sequence[BinaryLabel | None]) -> float | None:
        return binary_report(lab, pred, strict=True).recall

    # A resample of only the benign group has no recall; the rest all have recall 1.
    got = cluster_bootstrap_ci(["attack", "benign"], ["attack", "benign"], ["a", "b"], recall)
    assert got == (1.0, 1.0)


@pytest.mark.parametrize(
    ("preds", "groups", "n"),
    [(PREDS[:9], ["g"] * 10, 10), (PREDS, ["g"] * 9, 10), (PREDS, ["g"] * 10, 0)],
)
def test_bootstrap_refuses_bad_input(
    preds: list[BinaryLabel | None], groups: list[str], n: int
) -> None:
    with pytest.raises(ValueError, match="equal length"):
        cluster_bootstrap_ci(LABELS, preds, groups, _accuracy, n=n)


@pytest.mark.parametrize("group_count", [1700, 40])
def test_bootstrap_is_fast_at_benchmark_size(group_count: int) -> None:
    labels = (LABELS * 170)[:1700]
    preds = (ABSTAINING * 170)[:1700]
    groups = [f"g{i % group_count}" + "x" * 1000 for i in range(1700)]
    start = time.perf_counter()
    assert cluster_bootstrap_ci(labels, preds, groups, _accuracy, n=1000) is not None
    assert time.perf_counter() - start < 10.0
