"""Metric math for the synthetic benchmark report, checked against hand-computed toy values.

The report maps every method's per-alert result onto one of four calls (malicious, benign,
undecided, no_alert) and derives precision/recall/F1, confusion matrices and coverage from them.
Undecided is never silently counted as a benign verdict, and a malicious scenario no rule alerted
on is a miss in the end-to-end view -- both are pinned here.
"""

from __future__ import annotations

import pytest

from warden.eval.synthetic_report import (
    agent_call,
    binary_view,
    combined_call,
    confusion,
    ml_call,
    paired_correctness,
    roc_auc,
    scenario_cluster_ci,
)
from warden.models.synthetic_bench import AlertOutcome


def _outcome(
    scenario: str = "S",
    label: str = "malicious",
    *,
    agent: str = "detected",
    raw: str | None = "malicious",
    verified: bool | None = True,
    final: str = "malicious",
    ml: str = "detected",
    gate: str | None = "request_approval",
    crashed: bool = False,
) -> AlertOutcome:
    return AlertOutcome.model_validate(
        {
            "alert_id": f"{scenario}-a",
            "scenario_id": scenario,
            "label": label,
            "rule_title": "r",
            "host": "h",
            "ml_outcome": ml,
            "agent_outcome": agent,
            "raw_verdict": raw,
            "verification_ok": verified,
            "gate_outcome": gate,
            "final_verdict": final,
            "paused_for_approval": False,
            "fast_path_suppressed": False,
            "error_types": [],
            "duration_s": 1.0,
            "llm_calls": 3,
            "total_tokens": 100,
            "crashed": crashed,
        }
    )


LABELS = ["malicious", "malicious", "malicious", "benign", "benign", "benign"]
CALLS = ["malicious", "malicious", "undecided", "benign", "malicious", "undecided"]


def test_strict_view_counts_undecided_as_a_miss_never_a_benign_verdict() -> None:
    view = binary_view(LABELS, CALLS)
    # actionable predicted = 3 (2 true, 1 false); actual malicious = 3; true positives = 2
    assert (view.tp, view.fp, view.fn, view.tn) == (2, 1, 1, 2)  # tn: benign + undecided benign
    assert view.undecided_malicious == 1
    assert view.undecided_benign == 1
    assert view.precision == pytest.approx(2 / 3)
    assert view.recall == pytest.approx(2 / 3)
    assert view.f1 == pytest.approx(2 / 3)


def test_decisive_view_drops_undecided_and_reports_coverage() -> None:
    view = binary_view(LABELS, CALLS)
    # decisive rows: labels [m, m, b, b] vs calls [m, m, b, m]
    assert view.decisive_precision == pytest.approx(2 / 3)
    assert view.decisive_recall == pytest.approx(1.0)
    assert view.decisive_f1 == pytest.approx(0.8)
    assert view.coverage == pytest.approx(4 / 6)
    assert view.n == 6


def test_undefined_rates_are_none_not_zero() -> None:
    view = binary_view(["benign", "benign"], ["benign", "benign"])
    assert view.precision is None  # nothing predicted malicious
    assert view.recall is None  # nothing was malicious
    assert view.f1 is None


def test_confusion_matrix_rows_are_truth_and_columns_are_calls() -> None:
    matrix = confusion(LABELS, CALLS)
    assert matrix["malicious"] == {"malicious": 2, "benign": 0, "undecided": 1, "no_alert": 0}
    assert matrix["benign"] == {"malicious": 1, "benign": 1, "undecided": 1, "no_alert": 0}


def test_no_alert_is_a_miss_for_a_malicious_scenario_and_a_correct_pass_for_a_benign_one() -> None:
    labels = ["malicious", "malicious", "benign"]
    calls = ["malicious", "no_alert", "no_alert"]
    view = binary_view(labels, calls)
    assert (view.tp, view.fn, view.tn, view.fp) == (1, 1, 1, 0)
    assert view.recall == pytest.approx(0.5)
    assert confusion(labels, calls)["malicious"]["no_alert"] == 1


def test_agent_call_follows_the_investigation_outcome_and_verification() -> None:
    assert agent_call(_outcome(agent="detected", raw="malicious")) == "malicious"
    assert agent_call(_outcome(agent="detected", raw="suspicious")) == "malicious"
    assert agent_call(_outcome(label="benign", agent="not_detected", raw="benign")) == "benign"
    # a verdict whose citations failed verification is not a decision
    assert agent_call(_outcome(agent="human_verification_required", verified=False)) == "undecided"
    assert agent_call(_outcome(agent="error", raw=None, verified=None)) == "undecided"
    assert agent_call(_outcome(agent="not_run", raw=None, verified=None)) == "undecided"


def test_combined_call_only_decides_on_a_definite_final_verdict() -> None:
    assert combined_call(_outcome(final="malicious")) == "malicious"
    assert combined_call(_outcome(final="benign")) == "benign"
    for final in (
        "inconclusive",
        "human_verification_required",
        "investigation_failed",
        "unable_to_classify",
    ):
        assert combined_call(_outcome(final=final)) == "undecided"


def test_ml_call_maps_detected_and_not_detected_only() -> None:
    assert ml_call(_outcome(ml="detected")) == "malicious"
    assert ml_call(_outcome(ml="not_detected")) == "benign"
    assert ml_call(_outcome(ml="error")) == "undecided"
    assert ml_call(_outcome(ml="not_run")) == "undecided"


def test_paired_correctness_counts_undecided_as_incorrect() -> None:
    first = [_outcome("a", "malicious"), _outcome("b", "benign", final="benign")]
    second = [_outcome("a", "malicious", final="inconclusive"), _outcome("b", "benign")]
    assert paired_correctness(first, combined_call) == [True, True]
    assert paired_correctness(second, combined_call) == [False, False]


def test_roc_auc_is_the_probability_a_positive_outscores_a_negative() -> None:
    # pairs: 0.9>0.1, 0.9>0.8, 0.8>0.1 win; 0.8==0.8 is half a win -> 3.5 / 4
    assert roc_auc([0.9, 0.8], [0.1, 0.8]) == pytest.approx(0.875)
    assert roc_auc([0.1], [0.9]) == pytest.approx(0.0)
    assert roc_auc([0.5, 0.5], [0.5]) == pytest.approx(0.5)  # no separation at all
    assert roc_auc([], [0.5]) is None  # undefined, not a guessed value


def test_cluster_ci_resamples_scenarios_not_alerts() -> None:
    """Two alerts of one scenario move together: resampling must keep them together, so the
    interval cannot be tighter than the scenario count justifies."""
    rows = [
        _outcome("a", "malicious"),
        _outcome("a", "malicious"),
        _outcome("b", "malicious", final="benign", agent="not_detected", raw="benign"),
        _outcome("b", "malicious", final="benign", agent="not_detected", raw="benign"),
    ]
    ci = scenario_cluster_ci(rows, combined_call, "recall", seed=7, n_resamples=200)
    assert ci is not None
    assert ci.point == pytest.approx(0.5)
    assert ci.lower <= 0.5 <= ci.upper
    # only whole scenarios are resampled, so every resample has recall 0, 0.5 or 1
    assert ci.lower == pytest.approx(0.0)
    assert ci.upper == pytest.approx(1.0)
