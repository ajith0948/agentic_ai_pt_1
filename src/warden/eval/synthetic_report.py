"""Metrics and report rendering for the synthetic benchmark (FINAL LOCAL VS API EVALUATION).

Every method's per-alert result is mapped onto one of four *calls* so the same arithmetic serves
rule-based detection, ML, the multi-agent investigation and the combined decision:

* ``malicious`` -- the method flagged the alert (the project counts ``suspicious`` as actionable);
* ``benign`` -- the method concluded there is nothing to act on;
* ``undecided`` -- the method did not decide (needs_human, inconclusive, failed, not run). It is
  never counted as a benign verdict, and the strict view never counts it as a detection;
* ``no_alert`` -- the rule engine raised no alert, so nothing downstream ever saw the scenario.

Precision/recall/F1 come from :func:`warden.eval.metrics.precision_recall_f1` (actionable vs.
benign), so the benchmark and the main evaluation harness can never disagree about the formula.
Confidence intervals resample whole *scenarios*, not alerts: the alerts one scenario raises are
not independent observations.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Callable, Sequence
from typing import Literal

from pydantic import BaseModel, ConfigDict

from warden.eval.metrics import precision_recall_f1
from warden.eval.stats import bootstrap_ci
from warden.models.metrics import BootstrapCI
from warden.models.synthetic_bench import AlertOutcome

Call = Literal["malicious", "benign", "undecided", "no_alert"]
CALLS: tuple[Call, ...] = ("malicious", "benign", "undecided", "no_alert")
Metric = Literal["precision", "recall", "f1"]


def rule_call(_: AlertOutcome) -> Call:
    """Every alert exists because a rule fired, so the rule engine's call is always malicious."""
    return "malicious"


def ml_call(outcome: AlertOutcome) -> Call:
    if outcome.ml_outcome == "detected":
        return "malicious"
    if outcome.ml_outcome == "not_detected":
        return "benign"
    return "undecided"


def agent_call(outcome: AlertOutcome) -> Call:
    """The multi-agent investigation's own decision. A verdict whose citations failed
    verification, a pipeline error and a fast-path skip are all ``undecided``."""
    if outcome.crashed:
        return "undecided"
    if outcome.agent_outcome == "detected":
        return "malicious"
    if outcome.agent_outcome == "not_detected":
        return "benign"
    return "undecided"


def combined_call(outcome: AlertOutcome) -> Call:
    """The combined decision table's answer; only a definite final verdict is a decision."""
    if outcome.crashed:
        return "undecided"
    if outcome.final_verdict == "malicious":
        return "malicious"
    if outcome.final_verdict == "benign":
        return "benign"
    return "undecided"


class BinaryView(BaseModel):
    """One method's measured performance on one set of (label, call) pairs.

    Strict view (``precision``/``recall``/``f1``): only ``malicious`` is a detection; ``undecided``
    and ``no_alert`` are not. Decisive view (``decisive_*``): rows the method did not decide are
    dropped first, and ``coverage`` says how many rows remained."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    n: int
    tp: int
    fp: int
    fn: int
    tn: int
    undecided_malicious: int
    undecided_benign: int
    precision: float | None
    recall: float | None
    f1: float | None
    decisive_precision: float | None
    decisive_recall: float | None
    decisive_f1: float | None
    coverage: float | None


def binary_view(labels: Sequence[str], calls: Sequence[str]) -> BinaryView:
    if len(labels) != len(calls):
        raise ValueError("labels and calls must be the same length")
    pairs = list(zip(labels, calls, strict=True))
    strict = precision_recall_f1(labels, calls)
    decided = [(lab, call) for lab, call in pairs if call in ("malicious", "benign")]
    decisive = precision_recall_f1([lab for lab, _ in decided], [call for _, call in decided])
    return BinaryView(
        n=len(pairs),
        tp=sum(1 for lab, call in pairs if lab == "malicious" and call == "malicious"),
        fp=sum(1 for lab, call in pairs if lab == "benign" and call == "malicious"),
        fn=sum(1 for lab, call in pairs if lab == "malicious" and call != "malicious"),
        tn=sum(1 for lab, call in pairs if lab == "benign" and call != "malicious"),
        undecided_malicious=sum(
            1 for lab, call in pairs if lab == "malicious" and call == "undecided"
        ),
        undecided_benign=sum(1 for lab, call in pairs if lab == "benign" and call == "undecided"),
        precision=strict.precision,
        recall=strict.recall,
        f1=strict.f1,
        decisive_precision=decisive.precision,
        decisive_recall=decisive.recall,
        decisive_f1=decisive.f1,
        coverage=None if not pairs else len(decided) / len(pairs),
    )


def confusion(labels: Sequence[str], calls: Sequence[str]) -> dict[str, dict[str, int]]:
    """Rows are the ground-truth label, columns are the method's call."""
    if len(labels) != len(calls):
        raise ValueError("labels and calls must be the same length")
    matrix: dict[str, dict[str, int]] = {
        label: dict.fromkeys(CALLS, 0) for label in ("malicious", "benign")
    }
    for label, call in zip(labels, calls, strict=True):
        matrix[label][call] += 1
    return matrix


def paired_correctness(
    outcomes: Sequence[AlertOutcome], call_of: Callable[[AlertOutcome], Call]
) -> list[bool]:
    """Per-alert correctness for McNemar: an undecided call is incorrect (strict view)."""
    return [call_of(outcome) == outcome.label for outcome in outcomes]


def _metric(view: BinaryView, metric: Metric) -> float | None:
    return {"precision": view.precision, "recall": view.recall, "f1": view.f1}[metric]


def scenario_cluster_ci(
    outcomes: Sequence[AlertOutcome],
    call_of: Callable[[AlertOutcome], Call],
    metric: Metric,
    *,
    seed: int,
    n_resamples: int = 1000,
) -> BootstrapCI | None:
    """A 95% bootstrap CI for a strict-view metric, resampling whole scenarios."""
    groups: dict[str, list[AlertOutcome]] = defaultdict(list)
    for outcome in outcomes:
        groups[outcome.scenario_id].append(outcome)
    clusters = [groups[key] for key in sorted(groups)]

    def statistic(sample: Sequence[list[AlertOutcome]]) -> float | None:
        rows = [row for cluster in sample for row in cluster]
        view = binary_view([r.label for r in rows], [call_of(r) for r in rows])
        return _metric(view, metric)

    return bootstrap_ci(clusters, statistic, seed=seed, n_resamples=n_resamples)


def roc_auc(positives: Sequence[float], negatives: Sequence[float]) -> float | None:
    """P(a random positive scores above a random negative), ties counting half -- the
    threshold-free separation of a score, independent of where a detector's cut-off sits."""
    if not positives or not negatives:
        return None
    wins = sum(1.0 if p > n else 0.5 if p == n else 0.0 for p in positives for n in negatives)
    return wins / (len(positives) * len(negatives))


def fmt(value: float | None, digits: int = 3) -> str:
    return "n/a" if value is None else f"{value:.{digits}f}"


def fmt_ci(ci: BootstrapCI | None) -> str:
    return "n/a" if ci is None else f"{ci.point:.3f} [{ci.lower:.3f}, {ci.upper:.3f}]"


def processing_failures(outcomes: Sequence[AlertOutcome]) -> dict[str, int]:
    """Counts of how alerts ended without a clean automated decision."""
    tally: Counter[str] = Counter()
    for outcome in outcomes:
        if outcome.crashed:
            tally["crashed"] += 1
        elif outcome.agent_outcome == "error":
            tally["investigation_error"] += 1
        elif outcome.agent_outcome == "human_verification_required":
            tally["human_verification_required"] += 1
        elif outcome.agent_outcome == "not_run":
            tally["not_run"] += 1
        else:
            tally["completed"] += 1
    return dict(tally)
