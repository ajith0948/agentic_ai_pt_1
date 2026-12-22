"""governance/human_review.py (WARDEN judge-ready UI pass): human-vs-AI review records, kept
separate from Approvals (action sign-off) and the benchmark manual-labels CSV (ground truth)."""

from __future__ import annotations

from pathlib import Path

from warden.governance.human_review import HumanReviewStore, new_review_id, record_review


def test_list_all_is_empty_with_no_file_yet(tmp_path: Path) -> None:
    store = HumanReviewStore(tmp_path / "human_review.jsonl")
    assert store.list_all() == []


def test_record_review_flags_agreement_correctly(tmp_path: Path) -> None:
    store = HumanReviewStore(tmp_path / "human_review.jsonl")
    record = record_review(
        store,
        case_id="case-1",
        reviewer_id="alice",
        ai_verdict="malicious",
        ai_severity="high",
        ai_confidence=0.9,
        ai_gate_outcome="escalate",
        human_decision="malicious",
        reviewer_notes="agree, clear brute force",
    )
    assert record.disagreement is False
    assert store.list_all() == [record]


def test_record_review_flags_disagreement_correctly(tmp_path: Path) -> None:
    store = HumanReviewStore(tmp_path / "human_review.jsonl")
    record = record_review(
        store,
        case_id="case-1",
        reviewer_id="bob",
        ai_verdict="benign",
        ai_severity="info",
        ai_confidence=0.6,
        ai_gate_outcome="auto_close",
        human_decision="suspicious",
        reviewer_notes="low confidence, worth a second look",
    )
    assert record.disagreement is True


def test_record_review_handles_a_case_with_no_ai_verdict_yet(tmp_path: Path) -> None:
    # A case still at needs_human (e.g. a PlaybookError) has no verdict at all -- disagreement
    # must still be computable (None != any real decision is always a disagreement) rather than
    # crashing on a missing comparison.
    store = HumanReviewStore(tmp_path / "human_review.jsonl")
    record = record_review(
        store,
        case_id="case-2",
        reviewer_id="alice",
        ai_verdict=None,
        ai_severity=None,
        ai_confidence=None,
        ai_gate_outcome="needs_human",
        human_decision="benign",
    )
    assert record.disagreement is True
    assert record.ai_verdict is None


def test_list_for_case_filters_to_only_that_case(tmp_path: Path) -> None:
    store = HumanReviewStore(tmp_path / "human_review.jsonl")
    record_review(
        store,
        case_id="case-1",
        reviewer_id="alice",
        ai_verdict="malicious",
        ai_severity="high",
        ai_confidence=0.9,
        ai_gate_outcome="escalate",
        human_decision="malicious",
    )
    record_review(
        store,
        case_id="case-2",
        reviewer_id="alice",
        ai_verdict="benign",
        ai_severity="info",
        ai_confidence=0.6,
        ai_gate_outcome="auto_close",
        human_decision="benign",
    )
    reviews = store.list_for_case("case-1")
    assert len(reviews) == 1
    assert reviews[0].case_id == "case-1"


def test_suitable_for_benchmark_defaults_false_and_is_never_set_by_this_module(
    tmp_path: Path,
) -> None:
    store = HumanReviewStore(tmp_path / "human_review.jsonl")
    record = record_review(
        store,
        case_id="case-1",
        reviewer_id="alice",
        ai_verdict="malicious",
        ai_severity="high",
        ai_confidence=0.9,
        ai_gate_outcome="escalate",
        human_decision="malicious",
    )
    assert record.suitable_for_benchmark is False


def test_each_new_review_id_is_distinct() -> None:
    assert new_review_id() != new_review_id()
