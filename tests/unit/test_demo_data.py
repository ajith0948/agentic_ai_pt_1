"""The dashboard fixture and the metrics computed from it (FINAL REALISTIC DEMO UI directive).

The demo dataset is 50 hand-authored, deterministic, SYNTHETIC cases. Every figure the console
shows is derived from those records, so these tests pin the arithmetic independently: they
recompute accuracy, precision, recall, F1 and the confusion matrix from the raw case records with
their own brute-force counting and compare, rather than trusting the module under test.
"""

from __future__ import annotations

import ipaddress
import json
import re
from collections import Counter

import pytest

from warden.models.demo import DemoCase, DemoDataset
from warden.ui.demo_data import (
    ANOMALY_THRESHOLD,
    FINAL_LABELS,
    build_dataset,
    compute_metrics,
    derive_agreement,
    derive_final_label,
    derive_supporters,
)

REQUIRED_FAMILIES = {
    "SSH brute force",
    "Suspicious PowerShell",
    "Encoded command",
    "Unusual outbound traffic",
    "Privilege escalation",
    "Prompt injection",
    "Normal administration",
    "Scheduled task",
    "Benign network activity",
}
FORBIDDEN_STATUSES = ("pending", "queued", "processing", "not evaluated", "not_evaluated")
DOC_NETS = [
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("10.0.0.0/8"),
]
IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


@pytest.fixture(scope="module")
def dataset() -> DemoDataset:
    return build_dataset()


def _correct(case: DemoCase) -> bool:
    expected = "Malicious" if case.ground_truth == "malicious" else "Benign"
    return case.combined.final_label == expected


def test_dataset_is_deterministic_and_identifies_itself_as_synthetic(dataset: DemoDataset) -> None:
    again = build_dataset()
    assert again == dataset
    assert json.dumps(again.model_dump(mode="json"), sort_keys=True) == json.dumps(
        dataset.model_dump(mode="json"), sort_keys=True
    )
    assert dataset.synthetic is True
    assert "synthetic" in dataset.name.lower()
    assert "synthetic" in dataset.disclaimer.lower()
    assert "not real-world" in dataset.disclaimer.lower()


def test_fifty_cases_split_evenly_with_unique_ids(dataset: DemoDataset) -> None:
    assert len(dataset.cases) == 50
    truth = Counter(case.ground_truth for case in dataset.cases)
    assert truth == {"malicious": 25, "benign": 25}
    ids = [case.case_id for case in dataset.cases]
    assert ids == [f"DEMO-{n:03d}" for n in range(1, 51)]
    refs = [e.ref for case in dataset.cases for e in case.evidence]
    assert len(refs) == len(set(refs))
    for case in dataset.cases:
        assert all(e.ref.startswith(case.case_id + "-E") for e in case.evidence)


def test_required_scenario_families_are_all_present(dataset: DemoDataset) -> None:
    assert {case.scenario for case in dataset.cases} >= REQUIRED_FAMILIES


def test_exactly_forty_of_fifty_are_correct_computed_from_the_records(
    dataset: DemoDataset,
) -> None:
    correct = sum(_correct(case) for case in dataset.cases)
    assert correct == 40
    metrics = compute_metrics(dataset)
    assert metrics.combined.accuracy.numerator == 40
    assert metrics.combined.accuracy.denominator == 50
    assert metrics.combined.accuracy.rate == pytest.approx(0.8)


def test_every_case_has_a_terminal_demo_outcome_and_no_pending_vocabulary(
    dataset: DemoDataset,
) -> None:
    assert set(FINAL_LABELS) == {"Malicious", "Benign", "Inconclusive", "Analyst review required"}
    assert all(case.combined.final_label in FINAL_LABELS for case in dataset.cases)
    blob = json.dumps(dataset.model_dump(mode="json")).lower()
    for word in FORBIDDEN_STATUSES:
        assert word not in blob, word


def test_outcome_mix_includes_errors_inconclusive_and_review(dataset: DemoDataset) -> None:
    matrix = compute_metrics(dataset).confusion
    assert matrix["benign"]["Malicious"] >= 1  # false positive exposed by the matrix
    assert matrix["malicious"]["Benign"] >= 1  # false negative exposed by the matrix
    labels = Counter(case.combined.final_label for case in dataset.cases)
    assert labels["Inconclusive"] >= 1
    assert labels["Analyst review required"] >= 1
    assert labels == {
        "Malicious": 21,
        "Benign": 23,
        "Inconclusive": 3,
        "Analyst review required": 3,
    }


def test_analyst_review_is_never_marked_completed_without_a_recorded_decision(
    dataset: DemoDataset,
) -> None:
    review = [c for c in dataset.cases if c.combined.final_label == "Analyst review required"]
    assert any(c.combined.analyst_decision is not None for c in review)
    assert any(c.combined.analyst_decision is None for c in review)
    for case in dataset.cases:
        if case.combined.final_label != "Analyst review required":
            assert case.combined.analyst_decision is None
        if case.combined.analyst_decision is None:
            text = case.combined.explanation.lower()
            assert "analyst decided" not in text
            assert "analyst confirmed" not in text
        assert case.combined.analyst_review_requested == (
            case.combined.final_label in ("Inconclusive", "Analyst review required")
        )


def test_confusion_matrix_arithmetic_is_consistent_with_the_records(dataset: DemoDataset) -> None:
    metrics = compute_metrics(dataset)
    brute: dict[str, Counter[str]] = {"malicious": Counter(), "benign": Counter()}
    for case in dataset.cases:
        brute[case.ground_truth][case.combined.final_label] += 1
    for truth in ("malicious", "benign"):
        assert metrics.confusion[truth] == {label: brute[truth][label] for label in FINAL_LABELS}
        assert sum(metrics.confusion[truth].values()) == 25  # row sum = class support
    for label in FINAL_LABELS:  # column sum = how many cases got that label
        column = sum(metrics.confusion[t][label] for t in metrics.confusion)
        assert column == metrics.label_counts[label]
    assert sum(metrics.label_counts.values()) == 50
    diagonal = metrics.confusion["malicious"]["Malicious"] + metrics.confusion["benign"]["Benign"]
    assert diagonal == 40 == metrics.combined.accuracy.numerator


def test_combined_precision_recall_f1_and_their_denominators(dataset: DemoDataset) -> None:
    metrics = compute_metrics(dataset)
    combined = metrics.combined
    assert (combined.tp, combined.fp, combined.fn, combined.tn) == (19, 2, 2, 21)
    assert (combined.precision.numerator, combined.precision.denominator) == (19, 21)
    assert (combined.recall.numerator, combined.recall.denominator) == (19, 25)
    precision, recall = 19 / 21, 19 / 25
    assert combined.f1 == pytest.approx(2 * precision * recall / (precision + recall))
    assert combined.abstained == 3 + 3  # Inconclusive + Analyst review required
    assert combined.tp + combined.fp + combined.fn + combined.tn + combined.abstained == 50
    assert (combined.decided.numerator, combined.decided.denominator) == (44, 50)
    assert metrics.decisive_accuracy.denominator == 44
    assert metrics.decisive_accuracy.numerator == 40


def test_per_method_metrics_match_an_independent_recount(dataset: DemoDataset) -> None:
    metrics = compute_metrics(dataset)
    calls = {
        "rule": [("Malicious" if c.rule.matched else "Benign", c) for c in dataset.cases],
        "ml": [
            ("Malicious" if c.ml.classification == "Anomalous" else "Benign", c)
            for c in dataset.cases
        ],
        "multi_agent": [(c.agents.conclusion, c) for c in dataset.cases],
    }
    for name, pairs in calls.items():
        tp = sum(1 for call, c in pairs if call == "Malicious" and c.ground_truth == "malicious")
        fp = sum(1 for call, c in pairs if call == "Malicious" and c.ground_truth == "benign")
        fn = sum(1 for call, c in pairs if call == "Benign" and c.ground_truth == "malicious")
        tn = sum(1 for call, c in pairs if call == "Benign" and c.ground_truth == "benign")
        abstained = sum(1 for call, _ in pairs if call not in ("Malicious", "Benign"))
        got = getattr(metrics, name)
        assert (got.tp, got.fp, got.fn, got.tn, got.abstained) == (tp, fp, fn, tn, abstained), name
        assert got.precision.denominator == tp + fp
        # recall is over every ground-truth malicious case, abstentions included
        assert got.recall.denominator == 25
        assert got.accuracy.denominator == 50
        correct = sum(
            1
            for call, c in pairs
            if call == ("Malicious" if c.ground_truth == "malicious" else "Benign")
        )
        assert got.accuracy.numerator == correct


def test_combined_label_is_derived_from_the_three_method_outputs(dataset: DemoDataset) -> None:
    for case in dataset.cases:
        rule_call = "Malicious" if case.rule.matched else "Benign"
        ml_call = "Malicious" if case.ml.classification == "Anomalous" else "Benign"
        assert case.ml.classification == (
            "Anomalous" if case.ml.score >= ANOMALY_THRESHOLD else "Normal"
        ), case.case_id
        final = derive_final_label(rule_call, ml_call, case.agents.conclusion)
        assert final == case.combined.final_label, case.case_id
        assert case.combined.supporting_methods == derive_supporters(
            rule_call, ml_call, case.agents.conclusion, final
        ), case.case_id
        assert case.combined.agreement == derive_agreement(
            rule_call, ml_call, case.agents.conclusion
        ), case.case_id


def test_evidence_references_are_consistent_inside_each_case(dataset: DemoDataset) -> None:
    for case in dataset.cases:
        known = {e.ref for e in case.evidence}
        assert known, case.case_id
        assert set(case.rule.evidence_refs) <= known, case.case_id
        assert set(case.agents.evidence_refs) <= known, case.case_id
        if case.rule.matched:
            assert case.rule.rule_id
            assert case.rule.rule_name
            assert case.rule.evidence_refs
        else:
            assert case.rule.rule_id is None
            assert case.rule.rule_name is None


def test_only_documentation_addresses_and_reserved_domains(dataset: DemoDataset) -> None:
    blob = json.dumps(dataset.model_dump(mode="json"))
    for token in IPV4.findall(blob):
        address = ipaddress.ip_address(token)
        assert any(address in net for net in DOC_NETS), token
    for domain in re.findall(r"https?://([A-Za-z0-9.\-]+)", blob):
        assert domain.endswith(".test") or IPV4.fullmatch(domain), domain


def test_every_metric_reports_its_denominator(dataset: DemoDataset) -> None:
    metrics = compute_metrics(dataset)
    for method in (metrics.rule, metrics.ml, metrics.multi_agent, metrics.combined):
        for rate in (method.accuracy, method.precision, method.recall, method.decided):
            assert rate.denominator >= 0
            if rate.denominator:
                assert rate.rate == pytest.approx(rate.numerator / rate.denominator)
            else:
                assert rate.rate is None  # undefined, never a fabricated zero
    assert (metrics.n_cases, metrics.n_malicious, metrics.n_benign) == (50, 25, 25)
