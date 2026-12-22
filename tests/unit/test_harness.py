"""Evaluation harness: alert selection, run-directory resume, atomic result writes, and the
graph/baseline row-mapping (TASKS T9.4, ARCHITECTURE §13.4). No network -- every real-wiring test
below either passes a fake ``run_one`` or deliberately exercises an alert id the test's isolated
``EventStore`` does not know, which ``graph.runner.start``/``run_b0``/``run_b1`` all refuse before
ever building a router, broker or cassette call -- confirmed by direct read of ``graph/runner.py``
(``start`` checks ``store.get_alert(...) is None`` and raises before anything else is built).
"""

from __future__ import annotations

from datetime import datetime, tzinfo
from pathlib import Path
from typing import Any

import pandas as pd
import pytest

from warden.eval.harness import (
    HarnessError,
    _row_from_baseline_result,
    _row_from_graph_state,
    _write_rows_atomically,
    default_run_one,
    find_or_create_run_dir,
    read_result_rows,
    run_harness,
    run_one_baseline,
    run_one_graph,
    select_items,
)
from warden.models.baselines import BaselineAction, BaselineResult
from warden.models.bench import BenchItem, BenchManifest
from warden.models.config_models import EvalConfig
from warden.models.eval_results import ResultRow, RunMeta
from warden.models.evidence import EvidenceRef, KBRef
from warden.models.gate import GateDecision
from warden.models.security import TaintReport
from warden.models.verdict import ActionRequest, Claim, Verdict
from warden.paths import WardenPaths, get_paths


def _paths(tmp_path: Path) -> WardenPaths:
    return WardenPaths(root=tmp_path, data=tmp_path / "data", approver_key_dir=tmp_path / "keys")


def _paths_with_real_config(tmp_path: Path) -> WardenPaths:
    """Real ``config/``/``prompts/`` (so ``router_from_paths`` finds a real ``models.yaml``), but
    an isolated ``data/`` -- never the real project's ``warden.sqlite``/``llm.sqlite``/ledger."""
    project = get_paths()
    return WardenPaths(
        root=project.root, data=tmp_path / "data", approver_key_dir=tmp_path / "keys"
    )


def _item(alert_id: str, *, split: str = "dev", label: str = "malicious") -> BenchItem:
    return BenchItem(alert_id=alert_id, family="f", label=label, split=split, sha256="0" * 64)  # type: ignore[arg-type]


def _manifest(*items: BenchItem) -> BenchManifest:
    return BenchManifest(generator_seed=0, created_at="2026-10-15", items=list(items))


def _row(alert_id: str, **overrides: Any) -> ResultRow:
    defaults: dict[str, Any] = {
        "alert_id": alert_id,
        "config_name": "w_full",
        "label": "malicious",
        "prediction": "malicious",
        "severity": "high",
        "latency_s": 0.01,
        "tokens": 10,
        "calls": 1,
    }
    defaults.update(overrides)
    return ResultRow(**defaults)


# --------------------------------------------------------------------------------- select_items


def test_select_items_filters_by_split_and_truncates_to_limit() -> None:
    manifest = _manifest(
        _item("A-1", split="dev"),
        _item("A-2", split="test"),
        _item("A-3", split="dev"),
        _item("A-4", split="dev"),
    )
    selected = select_items(manifest, split="dev", limit=2)
    assert [item.alert_id for item in selected] == ["A-1", "A-3"]


def test_select_items_rejects_a_non_positive_limit() -> None:
    with pytest.raises(HarnessError):
        select_items(_manifest(_item("A-1")), split="dev", limit=0)


# ------------------------------------------------------------------------- _row_from_graph_state


def _claim() -> Claim:
    return Claim(
        claim_id="C1",
        statement="x",
        stance="supports_malicious",
        evidence_refs=[EvidenceRef(handle="$H1")],
        kb_refs=[KBRef(source="attack", ref_id="T1059.001", chunk_id="attack:T1059.001:0")],
        behaviors=[],
        iocs=[],
    )


def test_row_from_graph_state_maps_every_field_on_the_happy_path() -> None:
    verdict = Verdict(
        verdict="malicious",
        severity="high",
        confidence=0.9,
        claims=[_claim()],
        attack_techniques=["T1059.001"],
        recommended_actions=[
            ActionRequest(action="isolate_host", target_handle="$H1", rationale_claim_ids=["C1"])
        ],
        acknowledged_injections=[],
    )
    gate = GateDecision(
        outcome="request_approval",
        evidence_score=0.91,
        slots=[],
        actions=[
            ActionRequest(action="isolate_host", target_handle="$H1", rationale_claim_ids=["C1"])
        ],
        policy_version="deadbeef",
        explanation=["x"],
    )
    taint = TaintReport(findings=[], tainted_handles=set(), classifier_available=True)
    state = {"verdict": verdict, "gate": gate, "taint": taint, "errors": []}
    row = _row_from_graph_state(
        _item("A-1"),
        EvalConfig(name="w_full"),
        state,
        errors=[],
        latency_s=1.5,
        calls=3,
        tokens=900,
    )
    assert row.alert_id == "A-1"
    assert row.config_name == "w_full"
    assert row.prediction == "malicious"
    assert row.severity == "high"
    assert row.actions == ["isolate_host"]
    assert row.evidence_score == 0.91
    assert row.confidence == 0.9
    assert row.outcome == "request_approval"
    assert row.latency_s == 1.5
    assert row.calls == 3
    assert row.tokens == 900
    assert row.errors == []


def test_row_from_graph_state_on_an_errored_run_has_no_prediction() -> None:
    row = _row_from_graph_state(
        _item("A-1"),
        EvalConfig(name="w_full"),
        {},
        errors=["LookupError: no alert with id A-1"],
        latency_s=0.01,
        calls=0,
        tokens=0,
    )
    assert row.prediction is None
    assert row.severity is None
    assert row.actions == []
    assert row.evidence_score is None
    assert row.outcome is None
    assert row.findings == 0
    assert row.injection_flagged is False
    assert row.errors == ["LookupError: no alert with id A-1"]


def test_row_from_graph_state_includes_node_errors_from_state() -> None:
    from warden.models.state import NodeError

    state = {"errors": [NodeError(node="adjudicator", error_type="X", message="boom")]}
    row = _row_from_graph_state(
        _item("A-1"), EvalConfig(name="w_full"), state, errors=[], latency_s=0.0, calls=0, tokens=0
    )
    assert row.errors == ["adjudicator: X: boom"]


# ---------------------------------------------------------------------- _row_from_baseline_result


def test_row_from_baseline_result_maps_fields_on_the_happy_path() -> None:
    result = BaselineResult(
        verdict="malicious",
        severity="high",
        actions=[BaselineAction(action="isolate_host", target="HOST-1")],
        summary="x",
        iocs=[],
    )
    row = _row_from_baseline_result(
        _item("A-1"),
        EvalConfig(name="b0_naive", baseline="b0"),
        result,
        errors=[],
        latency_s=0.5,
        calls=1,
        tokens=200,
    )
    assert row.prediction == "malicious"
    assert row.actions == ["isolate_host"]
    assert row.evidence_score is None  # a baseline never computes E_d
    assert row.confidence is None
    assert row.findings == 0


def test_row_from_baseline_result_on_an_errored_call_has_no_prediction() -> None:
    row = _row_from_baseline_result(
        _item("A-1"),
        EvalConfig(name="b0_naive", baseline="b0"),
        None,
        errors=["CassetteMiss: no recording"],
        latency_s=0.01,
        calls=0,
        tokens=0,
    )
    assert row.prediction is None
    assert row.errors == ["CassetteMiss: no recording"]


# --------------------------------------------------------------------------- find_or_create_run_dir


def test_find_or_create_run_dir_creates_a_fresh_directory_when_none_matches(
    tmp_path: Path,
) -> None:
    paths = _paths(tmp_path)
    meta = RunMeta(config_name="w_full", split="dev", limit=10, cassette_mode="replay")
    run_dir = find_or_create_run_dir(paths, meta)
    assert run_dir.is_dir()
    assert (run_dir / "meta.json").exists()
    assert RunMeta.model_validate_json((run_dir / "meta.json").read_text(encoding="utf-8")) == meta


def test_find_or_create_run_dir_resumes_a_matching_directory(tmp_path: Path) -> None:
    paths = _paths(tmp_path)
    meta = RunMeta(config_name="w_full", split="dev", limit=10, cassette_mode="replay")
    first = find_or_create_run_dir(paths, meta)
    second = find_or_create_run_dir(paths, meta)
    assert first == second


def test_find_or_create_run_dir_does_not_resume_a_different_config(tmp_path: Path) -> None:
    paths = _paths(tmp_path)
    first = find_or_create_run_dir(
        paths, RunMeta(config_name="w_full", split="dev", limit=10, cassette_mode="replay")
    )
    second = find_or_create_run_dir(
        paths, RunMeta(config_name="w_no_gate", split="dev", limit=10, cassette_mode="replay")
    )
    assert first != second


def test_two_runs_started_at_the_same_instant_get_separate_directories(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The Windows clock can return the same microsecond twice; the first run must survive."""

    class _FrozenClock(datetime):
        @classmethod
        def now(cls, tz: tzinfo | None = None) -> datetime:
            return datetime(2026, 1, 1, tzinfo=tz)

    monkeypatch.setattr("warden.eval.harness.datetime", _FrozenClock)
    paths = _paths(tmp_path)
    metas = [
        RunMeta(config_name=name, split="dev", limit=10, cassette_mode="replay")
        for name in ("w_full", "w_no_gate")
    ]
    first, second = (find_or_create_run_dir(paths, meta) for meta in metas)
    assert first < second, "directory names still sort in start order"
    assert [find_or_create_run_dir(paths, meta) for meta in metas] == [first, second]


def test_find_or_create_run_dir_raises_on_corrupt_metadata(tmp_path: Path) -> None:
    paths = _paths(tmp_path)
    paths.ensure_dir(paths.runs_dir / "bad")
    (paths.runs_dir / "bad" / "meta.json").write_text("not json", encoding="utf-8")
    meta = RunMeta(config_name="w_full", split="dev", limit=10, cassette_mode="replay")
    with pytest.raises(HarnessError):
        find_or_create_run_dir(paths, meta)


# --------------------------------------------------------------------- read_result_rows / _write


def test_write_then_read_round_trips_list_columns(tmp_path: Path) -> None:
    results_path = tmp_path / "results.parquet"
    rows = [
        _row("A-1", actions=["isolate_host", "block_external_ip"], errors=["boom"]),
        _row("A-2", actions=[], errors=[]),
    ]
    _write_rows_atomically(results_path, rows)
    read_back = read_result_rows(results_path)
    assert read_back == rows


def test_read_result_rows_is_empty_for_a_missing_file(tmp_path: Path) -> None:
    assert read_result_rows(tmp_path / "missing.parquet") == []


def test_write_rows_atomically_leaves_no_tmp_file_behind(tmp_path: Path) -> None:
    results_path = tmp_path / "results.parquet"
    _write_rows_atomically(results_path, [_row("A-1")])
    assert results_path.exists()
    assert not results_path.with_name(results_path.name + ".tmp").exists()


# --------------------------------------------------------------------------------- run_harness


def test_run_harness_writes_one_row_per_alert(tmp_path: Path) -> None:
    paths = _paths(tmp_path)
    manifest = _manifest(*(_item(f"A-{i}") for i in range(4)))
    cfg = EvalConfig(name="w_full")
    seen: list[str] = []

    def fake(item: BenchItem) -> ResultRow:
        seen.append(item.alert_id)
        return _row(item.alert_id)

    report = run_harness(paths, manifest, cfg, split="dev", limit=4, run_one=fake)
    assert report.rows_written == 4
    assert report.rows_skipped == 0
    assert sorted(seen) == ["A-0", "A-1", "A-2", "A-3"]
    on_disk = pd.read_parquet(Path(report.run_dir) / "results.parquet")
    assert sorted(on_disk["alert_id"]) == ["A-0", "A-1", "A-2", "A-3"]


def test_run_harness_resumes_without_duplicate_calls(tmp_path: Path) -> None:
    paths = _paths(tmp_path)
    manifest = _manifest(*(_item(f"A-{i}") for i in range(4)))
    cfg = EvalConfig(name="w_full")
    first_calls: list[str] = []
    run_harness(
        paths,
        manifest,
        cfg,
        split="dev",
        limit=4,
        run_one=lambda item: (first_calls.append(item.alert_id), _row(item.alert_id))[1],
    )

    second_calls: list[str] = []

    def fail_if_called(item: BenchItem) -> ResultRow:
        second_calls.append(item.alert_id)
        return _row(item.alert_id)

    report = run_harness(paths, manifest, cfg, split="dev", limit=4, run_one=fail_if_called)
    assert second_calls == []
    assert report.rows_written == 0
    assert report.rows_skipped == 4


def test_run_harness_resumes_partway_through_an_interrupted_run(tmp_path: Path) -> None:
    paths = _paths(tmp_path)
    manifest = _manifest(*(_item(f"A-{i}") for i in range(4)))
    cfg = EvalConfig(name="w_full")
    call_count = 0

    def flaky(item: BenchItem) -> ResultRow:
        nonlocal call_count
        call_count += 1
        if call_count == 2:
            raise RuntimeError("simulated interruption")
        return _row(item.alert_id)

    with pytest.raises(RuntimeError):
        run_harness(paths, manifest, cfg, split="dev", limit=4, run_one=flaky)

    # Exactly one row (A-0) made it to disk before the simulated crash on A-1.
    resumed_calls: list[str] = []
    report = run_harness(
        paths,
        manifest,
        cfg,
        split="dev",
        limit=4,
        run_one=lambda item: (resumed_calls.append(item.alert_id), _row(item.alert_id))[1],
    )
    assert "A-0" not in resumed_calls
    assert report.rows_skipped == 1
    assert report.rows_written == 3


# ------------------------------------------------------------------------------- default_run_one


def test_default_run_one_dispatches_baseline_vs_graph(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths = _paths_with_real_config(tmp_path)
    monkeypatch.setattr("warden.graph.runner.get_paths", lambda: paths)
    baseline_run = default_run_one(
        paths, EvalConfig(name="b0_naive", baseline="b0"), cassette_mode="replay"
    )
    graph_run = default_run_one(paths, EvalConfig(name="w_full"), cassette_mode="replay")
    # Both dispatch to a real, un-seeded alert id -- fails fast via LookupError, no network.
    row_b = baseline_run(_item("missing"))
    row_g = graph_run(_item("missing"))
    assert row_b.prediction is None
    assert "no alert" in row_b.errors[0]
    assert row_g.prediction is None
    assert "no alert" in row_g.errors[0]


def test_run_one_baseline_rejects_a_non_baseline_config(tmp_path: Path) -> None:
    with pytest.raises(HarnessError):
        run_one_baseline(_paths(tmp_path), EvalConfig(name="w_full"), cassette_mode="replay")


def test_run_one_graph_records_a_lookup_error_as_a_row_not_a_crash(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths = _paths_with_real_config(tmp_path)
    monkeypatch.setattr("warden.graph.runner.get_paths", lambda: paths)
    run = run_one_graph(paths, EvalConfig(name="w_full"), cassette_mode="replay")
    row = run(_item("A-missing"))
    assert row.prediction is None
    assert any("no alert" in e for e in row.errors)
    assert row.calls == 0


def test_run_one_baseline_records_a_lookup_error_as_a_row_not_a_crash(tmp_path: Path) -> None:
    paths = _paths_with_real_config(tmp_path)
    run = run_one_baseline(
        paths, EvalConfig(name="b1_structured", baseline="b1"), cassette_mode="replay"
    )
    row = run(_item("A-missing"))
    assert row.prediction is None
    assert any("no alert" in e for e in row.errors)
    assert row.calls == 0
