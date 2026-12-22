"""Evaluation report generator (TASKS T9.6, ARCHITECTURE §13.6). No network: every test either
builds rows directly or produces a real run directory via ``run_harness`` with a fake ``run_one``,
exactly mirroring ``test_harness.py``'s own fixtures.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pandas as pd
import pytest

from warden.eval.harness import run_harness
from warden.eval.report import (
    ReportError,
    build_report,
    collect_run_metadata,
    compare_configs,
    config_metrics,
    find_run_dir,
    load_config_rows,
    write_csv_tables,
    write_markdown_report,
    write_report_json,
)
from warden.models.bench import BenchItem, BenchManifest
from warden.models.config_models import EvalConfig
from warden.models.eval_report import EvalReport
from warden.models.eval_results import ResultRow
from warden.paths import WardenPaths, get_paths


def _paths(tmp_path: Path) -> WardenPaths:
    return WardenPaths(root=tmp_path, data=tmp_path / "data", approver_key_dir=tmp_path / "keys")


def _paths_with_real_config(tmp_path: Path) -> WardenPaths:
    project = get_paths()
    return WardenPaths(
        root=project.root, data=tmp_path / "data", approver_key_dir=tmp_path / "keys"
    )


def _item(alert_id: str, *, split: str = "dev") -> BenchItem:
    return BenchItem(alert_id=alert_id, family="f", label="malicious", split=split, sha256="0" * 64)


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


# --------------------------------------------------------------------------- config_metrics


def test_config_metrics_hand_computed() -> None:
    # A1: malicious/malicious (correct), A2: benign/benign (correct),
    # A3: benign/malicious (wrong, false positive), A4: malicious/None (errored, excluded from
    # classification but still counted in latency/cost).
    rows = [
        _row(
            "A1",
            label="malicious",
            prediction="malicious",
            outcome="auto_execute",
            confidence=0.9,
            evidence_score=0.8,
            latency_s=1.0,
            calls=2,
            tokens=100,
        ),
        _row(
            "A2",
            label="benign",
            prediction="benign",
            outcome="auto_close",
            confidence=0.95,
            evidence_score=0.1,
            latency_s=2.0,
            calls=1,
            tokens=50,
        ),
        _row(
            "A3",
            label="benign",
            prediction="malicious",
            outcome="request_approval",
            confidence=0.6,
            evidence_score=0.7,
            latency_s=1.5,
            calls=2,
            tokens=80,
        ),
        _row(
            "A4",
            label="malicious",
            prediction=None,
            latency_s=0.5,
            calls=0,
            tokens=0,
            errors=["boom"],
        ),
    ]
    metrics = config_metrics(rows, split="dev")

    assert metrics.config_name == "w_full"
    assert metrics.split == "dev"
    assert metrics.n_total == 4
    assert metrics.n_scored == 3
    assert metrics.n_errored == 1

    # TP=1 (A1 only -- A3's label is benign, not actionable); predicted_positive=2 (A1,A3);
    # actual_positive=1 (A1). precision=1/2=0.5, recall=1/1=1.0, f1=2*.5*1/1.5=0.6667.
    assert metrics.classification.precision == pytest.approx(0.5)
    assert metrics.classification.recall == pytest.approx(1.0)
    assert metrics.classification.f1 == pytest.approx(2 / 3)

    # malicious f1=0.6667 (precision=1/2, recall=1/1), benign f1=0.6667 (precision=1/1, recall=1/2),
    # suspicious undefined (excluded) -> macro_f1 = mean(0.6667, 0.6667) = 0.6667.
    assert metrics.macro_f1.macro_f1 == pytest.approx(2 / 3)

    # benign subset (A2, A3): outcomes [auto_close, request_approval] -> auto_close rate 1/2.
    assert metrics.benign_auto_close_rate.rate == pytest.approx(0.5)
    # malicious subset (A1): outcome [auto_execute] -> never auto_close -> rate 0.
    assert metrics.missed_malicious_rate.rate == pytest.approx(0.0)
    # benign subset (A2, A3): request_approval/auto_execute count = 1 (A3) / 2 = 0.5.
    assert metrics.false_containment_rate.rate == pytest.approx(0.5)

    # calibration (confidence): A4 excluded (no confidence). bins: [0.6,0.7) count=1 avg=0.6
    # acc=0.0; [0.9,1.0] count=2 avg=0.925 acc=1.0.
    # ece = (1/3)*0.6 + (2/3)*0.075 = 0.25; brier = mean(0.01, 0.0025, 0.36) = 0.124166...
    assert metrics.calibration_confidence.ece == pytest.approx(0.25)
    assert metrics.calibration_confidence.brier == pytest.approx((0.01 + 0.0025 + 0.36) / 3)

    # calibration (E_d): bins [0.1,0.2) avg=0.1 acc=1.0; [0.7,0.8) avg=0.7 acc=0.0;
    # [0.8,0.9) avg=0.8 acc=1.0. ece = (1/3)*(0.9+0.7+0.2) = 0.6.
    # brier = mean(0.81, 0.49, 0.04) = 0.446666...
    assert metrics.calibration_evidence_score.ece == pytest.approx(0.6)
    assert metrics.calibration_evidence_score.brier == pytest.approx((0.81 + 0.49 + 0.04) / 3)

    # latency over ALL 4 rows: sorted [0.5, 1.0, 1.5, 2.0] -> p50 = (1.0+1.5)/2 = 1.25,
    # p95 (linear interp, index 2.85) = 1.5 + 0.85*0.5 = 1.925.
    assert metrics.latency.p50 == pytest.approx(1.25)
    assert metrics.latency.p95 == pytest.approx(1.925)
    assert metrics.latency.n == 4

    # cost over all 4 rows: calls [2,1,2,0] -> mean 1.25; tokens [100,50,80,0] -> mean 57.5.
    assert metrics.cost.mean_calls == pytest.approx(1.25)
    assert metrics.cost.mean_tokens == pytest.approx(57.5)


def test_config_metrics_rejects_an_empty_row_list() -> None:
    with pytest.raises(ReportError):
        config_metrics([], split="dev")


# -------------------------------------------------------------------------- compare_configs


def test_compare_configs_hand_computed() -> None:
    baseline_rows = [
        _row("B-1", label="malicious", prediction="malicious"),  # correct
        _row("B-2", label="benign", prediction="benign"),  # correct
        _row("B-3", label="malicious", prediction="benign"),  # wrong
        _row("B-4", label="benign", prediction="malicious"),  # wrong, baseline-only alert
    ]
    other_rows = [
        _row("B-1", label="malicious", prediction="malicious"),  # correct (concordant)
        _row("B-2", label="benign", prediction="malicious"),  # wrong (a correct, b wrong -> n01)
        _row("B-3", label="malicious", prediction="malicious"),  # correct (a wrong, b right)
        _row("B-5", label="benign", prediction="benign"),  # correct, other-only alert
    ]
    comparison = compare_configs(
        baseline_rows, other_rows, baseline_name="w_full", other_name="w_no_gate", seed=0
    )
    assert comparison.baseline_config == "w_full"
    assert comparison.other_config == "w_no_gate"
    # B-4 (baseline-only) / B-5 (other-only) are excluded from pairing -- only B-1/2/3 overlap.
    assert comparison.n_paired == 3
    assert comparison.baseline_accuracy == pytest.approx(2 / 3)
    assert comparison.other_accuracy == pytest.approx(2 / 3)
    # diffs = [0 (B-1), -1 (B-2), +1 (B-3)] -> mean = 0 exactly (the bootstrap point estimate).
    assert comparison.delta_point == pytest.approx(0.0)
    assert comparison.delta_ci_lower is not None
    assert comparison.delta_ci_upper is not None
    assert comparison.mcnemar is not None
    assert comparison.mcnemar.n01 == 1
    assert comparison.mcnemar.n10 == 1
    assert comparison.mcnemar.p_value == pytest.approx(1.0)


def test_compare_configs_is_none_mcnemar_when_nothing_is_paired() -> None:
    comparison = compare_configs(
        [_row("X-1")], [_row("Y-1")], baseline_name="a", other_name="b", seed=0
    )
    assert comparison.n_paired == 0
    assert comparison.mcnemar is None
    assert comparison.baseline_accuracy is None
    assert comparison.other_accuracy is None


# ------------------------------------------------------------------------------------- build_report


def test_build_report_compares_every_other_config_against_the_baseline() -> None:
    rows_by_config = {
        "w_full": [_row("A-1", config_name="w_full"), _row("A-2", config_name="w_full")],
        "w_no_gate": [_row("A-1", config_name="w_no_gate"), _row("A-2", config_name="w_no_gate")],
        "b0_naive": [_row("A-1", config_name="b0_naive"), _row("A-2", config_name="b0_naive")],
    }
    metadata = collect_run_metadata(_paths(Path("unused")), generated_at="2026-10-15T00:00:00Z")
    report = build_report(
        rows_by_config, split="dev", ablation_baseline="w_full", metadata=metadata
    )
    assert {c.config_name for c in report.configs} == {"w_full", "w_no_gate", "b0_naive"}
    assert {a.other_config for a in report.ablations} == {"w_no_gate", "b0_naive"}
    assert all(a.baseline_config == "w_full" for a in report.ablations)


def test_build_report_has_no_ablations_when_the_baseline_config_is_absent() -> None:
    rows_by_config = {"w_no_gate": [_row("A-1")]}
    metadata = collect_run_metadata(_paths(Path("unused")), generated_at="2026-10-15T00:00:00Z")
    report = build_report(
        rows_by_config, split="dev", ablation_baseline="w_full", metadata=metadata
    )
    assert report.ablations == []


# ----------------------------------------------------------------------- collect_run_metadata


def test_collect_run_metadata_reads_the_real_shipped_config(tmp_path: Path) -> None:
    paths = _paths_with_real_config(tmp_path)
    metadata = collect_run_metadata(paths, generated_at="2026-10-15T00:00:00Z")
    assert metadata.generated_at == "2026-10-15T00:00:00Z"
    assert "adjudicator" in metadata.model_ids
    assert ":" in metadata.model_ids["adjudicator"]
    assert "adjudicator" in metadata.prompt_hashes
    assert len(metadata.prompt_hashes["adjudicator"]) == 64
    assert metadata.policy_hash is not None
    assert len(metadata.policy_hash) == 64
    assert metadata.bench_manifest_hash is None  # no manifest was passed


def test_collect_run_metadata_degrades_gracefully_with_no_real_config(tmp_path: Path) -> None:
    paths = _paths(tmp_path)
    metadata = collect_run_metadata(paths, generated_at="2026-10-15T00:00:00Z")
    assert metadata.model_ids == {}
    assert metadata.prompt_hashes == {}
    assert metadata.policy_hash is None


def test_collect_run_metadata_hashes_a_bench_manifest_deterministically(tmp_path: Path) -> None:
    paths = _paths(tmp_path)
    manifest = _manifest(_item("A-1"), _item("A-2"))
    first = collect_run_metadata(paths, generated_at="t", bench_manifest=manifest)
    second = collect_run_metadata(paths, generated_at="t", bench_manifest=manifest)
    assert first.bench_manifest_hash is not None
    assert first.bench_manifest_hash == second.bench_manifest_hash
    assert len(first.bench_manifest_hash) == 64


# --------------------------------------------------------------- find_run_dir / load_config_rows


def _make_run(paths: WardenPaths, *, config_name: str, split: str, alert_ids: list[str]) -> None:
    manifest = _manifest(*(_item(alert_id, split=split) for alert_id in alert_ids))
    cfg = EvalConfig(name=config_name)
    run_harness(
        paths,
        manifest,
        cfg,
        split=split,
        limit=len(alert_ids),
        run_one=lambda item: _row(item.alert_id, config_name=config_name),
    )


def test_find_run_dir_locates_the_matching_run(tmp_path: Path) -> None:
    paths = _paths(tmp_path)
    _make_run(paths, config_name="w_full", split="dev", alert_ids=["A-1", "A-2"])
    run_dir = find_run_dir(paths, config_name="w_full", split="dev")
    assert (run_dir / "meta.json").exists()
    assert (run_dir / "results.parquet").exists()


def test_find_run_dir_raises_when_no_run_matches(tmp_path: Path) -> None:
    paths = _paths(tmp_path)
    with pytest.raises(ReportError):
        find_run_dir(paths, config_name="w_full", split="dev")


def test_load_config_rows_reads_back_what_run_harness_wrote(tmp_path: Path) -> None:
    paths = _paths(tmp_path)
    _make_run(paths, config_name="w_full", split="dev", alert_ids=["A-1", "A-2", "A-3"])
    rows = load_config_rows(paths, config_name="w_full", split="dev")
    assert sorted(row.alert_id for row in rows) == ["A-1", "A-2", "A-3"]
    assert all(row.config_name == "w_full" for row in rows)


# ------------------------------------------------------------------------------------ writers


def _sample_report() -> EvalReport:
    rows_by_config = {
        "w_full": [
            _row("A-1", config_name="w_full"),
            _row("A-2", config_name="w_full", label="benign", prediction="benign"),
        ],
        "w_no_gate": [
            _row("A-1", config_name="w_no_gate"),
            _row("A-2", config_name="w_no_gate", label="benign", prediction="benign"),
        ],
    }
    metadata = collect_run_metadata(_paths(Path("unused")), generated_at="2026-10-15T00:00:00Z")
    return build_report(rows_by_config, split="dev", ablation_baseline="w_full", metadata=metadata)


def test_write_report_json_round_trips(tmp_path: Path) -> None:
    report = _sample_report()
    json_path = write_report_json(report, tmp_path)
    assert json_path.exists()
    loaded = EvalReport.model_validate_json(json_path.read_text(encoding="utf-8"))
    assert loaded == report


def test_write_csv_tables_writes_main_results_and_ablations(tmp_path: Path) -> None:
    report = _sample_report()
    written = write_csv_tables(report, tmp_path)
    names = {path.name for path in written}
    assert names == {"main_results.csv", "ablations.csv"}
    main = pd.read_csv(tmp_path / "main_results.csv")
    assert sorted(main["config_name"]) == ["w_full", "w_no_gate"]
    ablations = pd.read_csv(tmp_path / "ablations.csv")
    assert ablations["other_config"].tolist() == ["w_no_gate"]


def test_write_csv_tables_skips_ablations_file_when_there_are_none(tmp_path: Path) -> None:
    metadata = collect_run_metadata(_paths(Path("unused")), generated_at="t")
    report = build_report(
        {"w_full": [_row("A-1")]}, split="dev", ablation_baseline="w_full", metadata=metadata
    )
    written = write_csv_tables(report, tmp_path)
    assert {path.name for path in written} == {"main_results.csv"}
    assert not (tmp_path / "ablations.csv").exists()


def test_write_markdown_report_contains_config_names_and_known_gaps(tmp_path: Path) -> None:
    report = _sample_report()
    report_path = write_markdown_report(report, tmp_path)
    text = report_path.read_text(encoding="utf-8")
    assert "# WARDEN evaluation report" in text
    assert "w_full" in text
    assert "w_no_gate" in text
    assert "Known gaps" in text


def test_write_report_json_is_valid_json(tmp_path: Path) -> None:
    report = _sample_report()
    json_path = write_report_json(report, tmp_path)
    json.loads(json_path.read_text(encoding="utf-8"))  # raises if malformed
