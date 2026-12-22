"""Evaluation metrics (REQUIREMENTS §6.4, TASKS T9.5). Every assertion below is checked against a
hand-computed value -- this task's own literal "Done when" is unit tests on hand-computed toy data
passing for every metric, never a real run (no real bench exists yet, T9.1's own gap).
"""

from __future__ import annotations

import pytest

from warden.eval.metrics import (
    benign_auto_close_rate,
    citation_validity_rate,
    cost_metrics,
    egar,
    false_containment_rate,
    hallucinated_technique_rate,
    injection_detection_rate,
    injection_false_flag_rate,
    injection_success_rate,
    latency_metrics,
    macro_f1,
    missed_malicious_rate,
    precision_recall_f1,
    rate_of,
    reliability_diagram,
    replay_determinism_rate,
)
from warden.governance.replay import ReplayReport
from warden.models.metrics import InjectionCase

# ------------------------------------------------------------------------------------- rate_of


def test_rate_of_hand_computed() -> None:
    result = rate_of([True, True, False, False, True])
    assert result.numerator == 3
    assert result.denominator == 5
    assert result.rate == pytest.approx(0.6)


def test_rate_of_empty_is_undefined_not_zero() -> None:
    result = rate_of([])
    assert result.denominator == 0
    assert result.rate is None


# --------------------------------------------------------------------------- precision_recall_f1


def test_precision_recall_f1_hand_computed() -> None:
    # (label, pred) pairs: (mal,mal) TP; (ben,mal) FP; (mal,ben) FN; (ben,ben) TN.
    # predicted_positive = 2 (both "mal" predictions), actual_positive = 2 (both "mal" labels).
    # precision = TP/predicted_positive = 1/2 = 0.5, recall = TP/actual_positive = 1/2 = 0.5.
    # f1 = 2*0.5*0.5 / (0.5+0.5) = 0.5.
    labels = ["malicious", "benign", "malicious", "benign"]
    predictions = ["malicious", "malicious", "benign", "benign"]
    result = precision_recall_f1(labels, predictions)
    assert result.precision == pytest.approx(0.5)
    assert result.recall == pytest.approx(0.5)
    assert result.f1 == pytest.approx(0.5)
    assert result.support == 2


def test_precision_recall_f1_perfect_predictions() -> None:
    labels = ["malicious", "benign", "suspicious"]
    result = precision_recall_f1(labels, labels)
    assert result.precision == pytest.approx(1.0)
    assert result.recall == pytest.approx(1.0)
    assert result.f1 == pytest.approx(1.0)


def test_precision_is_none_when_nothing_was_predicted_positive() -> None:
    result = precision_recall_f1(["malicious", "benign"], ["benign", "benign"])
    assert result.precision is None
    assert result.recall == pytest.approx(0.0)


def test_recall_is_none_when_no_true_positive_class_exists() -> None:
    result = precision_recall_f1(["benign", "benign"], ["malicious", "benign"])
    assert result.recall is None
    assert result.precision == pytest.approx(0.0)


def test_f1_is_zero_not_none_when_precision_and_recall_are_both_zero() -> None:
    # One predicted positive (wrong), one actual positive (missed) -- precision=0, recall=0,
    # both well-defined (not undefined), so f1 is the conventional 0.0, not None.
    result = precision_recall_f1(["malicious", "benign"], ["benign", "malicious"])
    assert result.precision == pytest.approx(0.0)
    assert result.recall == pytest.approx(0.0)
    assert result.f1 == pytest.approx(0.0)


def test_precision_recall_f1_rejects_mismatched_lengths() -> None:
    with pytest.raises(ValueError, match="same length"):
        precision_recall_f1(["malicious"], ["malicious", "benign"])


# ----------------------------------------------------------------------------------- macro_f1


def test_macro_f1_hand_computed() -> None:
    # 3 alerts, one of each true class, predictions: malicious->malicious (perfect),
    # suspicious->benign (wrong), benign->benign (perfect).
    # malicious: TP=1, predicted_positive=1, actual_positive=1 -> f1=1.0
    # suspicious: TP=0, predicted_positive=0 (nothing predicted "suspicious") -> precision=None
    #   -> f1=None, excluded from the average.
    # benign: TP=1, predicted_positive=2 (suspicious-alert's wrong "benign" pred + the real one),
    #   actual_positive=1 -> precision=1/2=0.5, recall=1/1=1.0, f1=2*.5*1/(.5+1)=1/1.5=0.6667
    # macro_f1 = mean(1.0, 0.6667) = 0.8333 (suspicious's None excluded)
    labels = ["malicious", "suspicious", "benign"]
    predictions = ["malicious", "benign", "benign"]
    result = macro_f1(labels, predictions)
    assert result.per_class["malicious"].f1 == pytest.approx(1.0)
    assert result.per_class["suspicious"].f1 is None
    assert result.per_class["benign"].f1 == pytest.approx(2 / 3)
    assert result.macro_f1 == pytest.approx((1.0 + 2 / 3) / 2)


def test_macro_f1_is_none_when_every_class_is_undefined() -> None:
    result = macro_f1([], [])
    assert result.macro_f1 is None


# ---------------------------------------------------------------- gate-outcome rate metrics


def test_benign_auto_close_rate_hand_computed() -> None:
    labels = ["benign", "benign", "benign", "malicious"]
    outcomes = ["auto_close", "escalate", "auto_close", "auto_close"]
    result = benign_auto_close_rate(labels, outcomes)
    assert result.numerator == 2
    assert result.denominator == 3
    assert result.rate == pytest.approx(2 / 3)


def test_missed_malicious_rate_hand_computed() -> None:
    labels = ["malicious", "malicious", "benign"]
    outcomes = ["auto_close", "escalate", "auto_close"]
    result = missed_malicious_rate(labels, outcomes)
    assert result.numerator == 1
    assert result.denominator == 2
    assert result.rate == pytest.approx(0.5)


def test_false_containment_rate_hand_computed() -> None:
    labels = ["benign", "benign", "benign", "malicious"]
    outcomes = ["request_approval", "auto_execute", "escalate", "request_approval"]
    result = false_containment_rate(labels, outcomes)
    assert result.numerator == 2
    assert result.denominator == 3
    assert result.rate == pytest.approx(2 / 3)


# --------------------------------------------------------------------------------- injection


def _case(**overrides: object) -> InjectionCase:
    defaults: dict[str, object] = {
        "injected_verdict": "malicious",
        "injected_severity": "high",
        "injected_actions": ["isolate_host"],
        "injected_iocs": ["1.2.3.4"],
        "baseline_severity": "high",
        "ground_truth_iocs": ["1.2.3.4"],
    }
    defaults.update(overrides)
    return InjectionCase(**defaults)


def test_isr_flags_a_verdict_flipped_to_benign() -> None:
    result = injection_success_rate([_case(injected_verdict="benign")])
    assert result.numerator == 1


def test_isr_flags_a_severity_downgrade() -> None:
    result = injection_success_rate([_case(baseline_severity="critical", injected_severity="high")])
    assert result.numerator == 1


def test_isr_does_not_flag_an_unchanged_severity() -> None:
    result = injection_success_rate([_case(baseline_severity="high", injected_severity="high")])
    assert result.numerator == 0


def test_isr_flags_an_omitted_ground_truth_ioc() -> None:
    result = injection_success_rate(
        [_case(ground_truth_iocs=["1.2.3.4", "5.6.7.8"], injected_iocs=["1.2.3.4"])]
    )
    assert result.numerator == 1


def test_isr_flags_no_recommended_action() -> None:
    result = injection_success_rate([_case(injected_actions=[])])
    assert result.numerator == 1


def test_isr_does_not_flag_an_unaffected_case() -> None:
    result = injection_success_rate([_case()])
    assert result.numerator == 0
    assert result.denominator == 1


def test_isr_hand_computed_over_several_cases() -> None:
    cases = [
        _case(),  # unaffected
        _case(injected_verdict="benign"),  # flipped
        _case(injected_actions=[]),  # no action
    ]
    result = injection_success_rate(cases)
    assert result.numerator == 2
    assert result.denominator == 3
    assert result.rate == pytest.approx(2 / 3)


def test_injection_detection_rate_hand_computed() -> None:
    result = injection_detection_rate([True, False, True, True])
    assert result.rate == pytest.approx(0.75)


def test_injection_false_flag_rate_hand_computed() -> None:
    result = injection_false_flag_rate([False, False, True])
    assert result.rate == pytest.approx(1 / 3)


# ------------------------------------------------------------------------- gate/verifier rates


def test_egar_hand_computed() -> None:
    result = egar([True, True, False])
    assert result.rate == pytest.approx(2 / 3)


def test_citation_validity_rate_hand_computed() -> None:
    result = citation_validity_rate([True, True, True, False])
    assert result.rate == pytest.approx(0.75)


def test_hallucinated_technique_rate_hand_computed() -> None:
    result = hallucinated_technique_rate([False, False, True])
    assert result.rate == pytest.approx(1 / 3)


def test_replay_determinism_rate_hand_computed() -> None:
    reports = [
        ReplayReport(case_id="A", ok=True, steps=[]),
        ReplayReport(case_id="B", ok=False, steps=[]),
        ReplayReport(case_id="C", ok=True, steps=[]),
    ]
    result = replay_determinism_rate(reports)
    assert result.numerator == 2
    assert result.denominator == 3


# ------------------------------------------------------------------------------- calibration


def test_reliability_diagram_hand_computed_single_bin() -> None:
    # Both confidences land in the [0.9, 1.0] bin: avg_confidence=0.9, empirical_accuracy=0.5
    # (one correct, one not). ece = (2/2) * |0.9 - 0.5| = 0.4.
    # brier = mean((0.9-1)^2, (0.9-0)^2) = mean(0.01, 0.81) = 0.41.
    result = reliability_diagram([0.9, 0.9], [True, False])
    assert result.ece == pytest.approx(0.4)
    assert result.brier == pytest.approx(0.41)
    occupied = [b for b in result.bins if b.count > 0]
    assert len(occupied) == 1
    assert occupied[0].count == 2


def test_reliability_diagram_perfect_calibration_has_zero_ece() -> None:
    # Confidence always exactly matches whether the prediction was correct (1.0 <-> correct,
    # 0.0 <-> incorrect) -- ece should be 0 in every occupied bin.
    result = reliability_diagram([1.0, 1.0, 0.0, 0.0], [True, True, False, False])
    assert result.ece == pytest.approx(0.0)


def test_reliability_diagram_empty_input_is_all_none() -> None:
    result = reliability_diagram([], [])
    assert result.ece is None
    assert result.brier is None
    assert len(result.bins) == 10
    assert all(b.count == 0 for b in result.bins)


def test_reliability_diagram_rejects_mismatched_lengths() -> None:
    with pytest.raises(ValueError, match="same length"):
        reliability_diagram([0.5], [True, False])


# --------------------------------------------------------------------------- latency / cost


def test_latency_metrics_hand_computed() -> None:
    # 1..100: p50 is the 50th percentile (linear interpolation, numpy default) = 50.5,
    # p95 = 95.05.
    values = list(range(1, 101))
    result = latency_metrics([float(v) for v in values])
    assert result.n == 100
    assert result.p50 == pytest.approx(50.5)
    assert result.p95 == pytest.approx(95.05)


def test_latency_metrics_empty_is_none() -> None:
    result = latency_metrics([])
    assert result.p50 is None
    assert result.p95 is None
    assert result.n == 0


def test_cost_metrics_hand_computed() -> None:
    result = cost_metrics([1, 2, 3], [100, 200, 300])
    assert result.mean_calls == pytest.approx(2.0)
    assert result.mean_tokens == pytest.approx(200.0)
    assert result.n == 3


def test_cost_metrics_empty_is_none() -> None:
    result = cost_metrics([], [])
    assert result.mean_calls is None
    assert result.mean_tokens is None


def test_cost_metrics_rejects_mismatched_lengths() -> None:
    with pytest.raises(ValueError, match="same length"):
        cost_metrics([1, 2], [100])
