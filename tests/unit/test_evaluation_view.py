"""ui/evaluation_view.py (WARDEN judge-ready UI pass): bench-coverage preview (never writes, never
reads a reviewer CSV unless named explicitly) and the 3x3 confusion matrix / per-class TP-FP-FN-TN
derivation used by the Evaluation and Detection Accuracy page."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from warden.ingest.event_store import EventStore
from warden.models.alerts import Alert
from warden.models.eval_results import ResultRow
from warden.paths import WardenPaths, get_paths
from warden.ui.evaluation_view import (
    collect_evaluation_sources,
    compute_bench_preview,
    compute_confusion_matrix,
    per_class_counts,
)


def _alert(alert_id: str) -> Alert:
    when = datetime(2026, 10, 1, 12, 0, tzinfo=UTC)
    return Alert(
        alert_id=alert_id,
        rule_id="not-a-real-dataset-rule",
        rule_title="Synthetic test alert",
        rule_level="medium",
        rule_tags=[],
        family="auth_brute_force",
        host="LabSZ",
        first_seen=when,
        last_seen=when,
        trigger_event_ids=[],
        context_event_ids=[],
    )


def _row(label: str | None, prediction: str | None) -> ResultRow:
    return ResultRow(
        alert_id="x",
        config_name="w_full",
        label=label,
        prediction=prediction,
        severity=None,
        latency_s=0.0,
        tokens=0,
        calls=0,
    )


# --- compute_bench_preview -------------------------------------------------------------------


def test_compute_bench_preview_on_an_empty_store_is_empty_and_writes_nothing(
    tmp_data_dir: Path,
) -> None:
    EventStore(get_paths().warden_db)
    report = compute_bench_preview(get_paths())
    assert report.manifest.items == []
    assert report.missing_label_alert_ids == []
    assert not get_paths().bench_manifest_file.exists()


def test_compute_bench_preview_accounts_for_every_alert_either_labelled_or_missing(
    tmp_data_dir: Path,
) -> None:
    paths = get_paths()
    store = EventStore(paths.warden_db)
    store.store_alerts([_alert("alert-1" + "0" * 25), _alert("alert-2" + "0" * 25)])

    report = compute_bench_preview(paths)

    accounted = len(report.manifest.items) + len(report.missing_label_alert_ids)
    assert accounted == 2
    assert not paths.bench_manifest_file.exists()


def test_compute_bench_preview_never_defaults_to_a_reviewer_csv(tmp_data_dir: Path) -> None:
    # No manual_labels_csv is passed -- if this module ever silently picked a reviewer CSV off
    # disk, this call would behave differently depending on data/bench/'s real contents. It must
    # not: calling it twice with the same (empty) store gives the same (empty) result regardless
    # of whatever reviewer CSVs exist on the real filesystem.
    EventStore(get_paths().warden_db)
    first = compute_bench_preview(get_paths())
    second = compute_bench_preview(get_paths())
    assert first.manifest.items == second.manifest.items == []


# --- confusion matrix -------------------------------------------------------------------------


def test_confusion_matrix_on_no_rows_is_all_zero() -> None:
    matrix = compute_confusion_matrix([])
    assert matrix.n_scored == 0
    assert matrix.matrix == [[0, 0, 0], [0, 0, 0], [0, 0, 0]]
    counts = per_class_counts(matrix)
    assert all(c.tp == c.fp == c.fn == c.tn == 0 for c in counts)


def test_confusion_matrix_excludes_rows_missing_a_label_or_prediction() -> None:
    rows = [_row("malicious", None), _row(None, "benign"), _row("malicious", "malicious")]
    matrix = compute_confusion_matrix(rows)
    assert matrix.n_scored == 1


def test_confusion_matrix_and_per_class_counts_match_hand_computed_values() -> None:
    # 1 true malicious correctly predicted, 1 benign wrongly predicted malicious (a false
    # positive for "malicious"), 1 malicious wrongly predicted benign (a false negative).
    rows = [
        _row("malicious", "malicious"),
        _row("benign", "malicious"),
        _row("malicious", "benign"),
    ]
    matrix = compute_confusion_matrix(rows)
    assert matrix.n_scored == 3

    by_label = {c.label: c for c in per_class_counts(matrix)}
    malicious = by_label["malicious"]
    assert malicious.tp == 1
    assert malicious.fp == 1
    assert malicious.fn == 1
    assert malicious.tn == 0

    benign = by_label["benign"]
    assert benign.tp == 0
    assert benign.fp == 1  # predicted benign, actually malicious
    assert benign.fn == 1  # actually benign, predicted malicious
    assert benign.tn == 1  # the correctly-predicted malicious row

    suspicious = by_label["suspicious"]
    assert suspicious.tp == 0
    assert suspicious.fp == 0
    assert suspicious.fn == 0
    assert suspicious.tn == 3


# --- collect_evaluation_sources: every number says where it came from --------------------------


def _write_recall(directory: Path, *, recall: float, hits: int, queries: int, model: str) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "recall_at_5.json").write_text(
        json.dumps(
            {
                "k": 5,
                "queries": queries,
                "hits": hits,
                "recall_at_k": recall,
                "embedding_model": model,
                "results": [],
            }
        ),
        encoding="utf-8",
    )


@pytest.fixture
def isolated(tmp_path: Path) -> WardenPaths:
    """A fully temporary project root: ``paths.reports`` and ``paths.data`` both live under
    ``tmp_path`` (``paths.reports`` is NOT under the data dir), so none of these tests can read or
    write the real ``reports/`` or ``data/``."""
    return WardenPaths(root=tmp_path, data=tmp_path / "data", approver_key_dir=tmp_path / "keys")


def test_kb_retrieval_benchmarks_are_labelled_as_retrieval_never_as_detection_accuracy(
    isolated: WardenPaths,
) -> None:
    paths = isolated
    _write_recall(
        paths.kb_local_enriched_dir, recall=0.88, hits=44, queries=50, model="nomic-embed-text"
    )
    _write_recall(paths.kb_local_dir, recall=0.8, hits=40, queries=50, model="nomic-embed-text")

    sources = collect_evaluation_sources(paths, total_alerts=0, evaluated_cases=0)
    kb = [s for s in sources if s.kind == "kb_retrieval"]

    assert len(kb) == 2
    enriched = next(s for s in kb if "nriched" in s.name)
    assert "Recall@5 = 0.88" in enriched.result
    assert "44/50" in enriched.result
    assert "nomic-embed-text" in enriched.result
    assert "not attack-detection accuracy" in enriched.measures
    assert all(not s.supports_detection_accuracy for s in kb)


def test_an_unreadable_benchmark_file_is_reported_not_crashed_on(isolated: WardenPaths) -> None:
    paths = isolated
    paths.kb_dir.mkdir(parents=True, exist_ok=True)
    (paths.kb_dir / "recall_at_5.json").write_text("{not json", encoding="utf-8")

    (row,) = [
        s
        for s in collect_evaluation_sources(paths, total_alerts=0, evaluated_cases=0)
        if s.kind == "kb_retrieval"
    ]

    assert "unreadable" in row.result.lower()


def test_external_dataset_reports_are_listed_with_their_own_not_yet_measured_status(
    isolated: WardenPaths,
) -> None:
    paths = isolated
    report_dir = paths.reports / "loginject_20261016T192413677635Z"
    report_dir.mkdir(parents=True)
    (report_dir / "report.md").write_text(
        "## LogInject-1.0 external benchmark (T10.2)\n\n### ISR\n\nNot yet measured.\n",
        encoding="utf-8",
    )

    (row,) = [
        s
        for s in collect_evaluation_sources(paths, total_alerts=0, evaluated_cases=0)
        if s.kind == "labelled_dataset" and "LogInject" in s.name
    ]

    assert "not yet measured" in row.result.lower()
    assert row.supports_detection_accuracy is False


def test_without_a_frozen_manifest_no_source_supports_a_detection_accuracy_claim(
    isolated: WardenPaths,
) -> None:
    paths = isolated
    _write_recall(paths.kb_dir, recall=0.86, hits=43, queries=50, model="gemini-embedding-2")

    sources = collect_evaluation_sources(paths, total_alerts=46, evaluated_cases=4)

    assert [s for s in sources if s.supports_detection_accuracy] == []
    manifest_row = next(s for s in sources if "WARDEN-Bench" in s.name)
    assert "not frozen" in manifest_row.result.lower()


def test_real_event_processing_reports_coverage_not_accuracy(isolated: WardenPaths) -> None:
    sources = collect_evaluation_sources(isolated, total_alerts=46, evaluated_cases=4)

    (real,) = [s for s in sources if s.kind == "real_events"]

    assert "4 of 46" in real.result
    assert "no accuracy" in real.result.lower()
    assert real.supports_detection_accuracy is False


def test_the_synthetic_end_to_end_demonstration_is_described_as_a_demonstration_only(
    isolated: WardenPaths,
) -> None:
    sources = collect_evaluation_sources(isolated, total_alerts=0, evaluated_cases=0)

    (demo,) = [s for s in sources if s.kind == "synthetic_demo"]

    assert "not a detection rate" in demo.result
    assert demo.supports_detection_accuracy is False
