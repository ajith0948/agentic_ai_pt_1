"""WARDEN-Bench v2 runner and ``warden bench run`` (ARCHITECTURE §17.8, TASKS V2.5, V2.6)."""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import sqlite3
import sys
from collections.abc import Iterator, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
import pytest
import yaml
from langchain_core.runnables import RunnableConfig
from test_agents_v2 import (
    BENIGN,
    CHUNK,
    MALICIOUS,
    NO_ANALYSES,
    ROUTE,
    Broker,
    Invoker,
    challenge,
    judgement,
    proposal,
    technique,
)
from test_bench_train import SECRET, URI_MARK, _ait, _real_alerts, _train, _train_portable, _windows
from typer.testing import CliRunner

from warden.agents import proposer as proposer_module
from warden.cli import app
from warden.eval.bench_builder import alert_sha256
from warden.eval.bench_v2 import fusion_runs as fr
from warden.eval.bench_v2 import runner
from warden.eval.bench_v2.agent_runs import AgentsMethod, local_servers
from warden.eval.bench_v2.context import (
    BenchContext,
    BenchIsolationError,
    assert_inside_bench,
    bench_context,
)
from warden.eval.bench_v2.freeze import freeze, load_manifest
from warden.eval.bench_v2.runner import (
    METHODS,
    RunError,
    format_report,
    results_path,
    run_method,
)
from warden.eval.bench_v2.test_lock import TestLockError
from warden.fusion.conformal import fit_thresholds
from warden.fusion.stacker import attack_score, cross_fit_scores, fit_stacker, signal_row
from warden.graph import build as graph_build
from warden.ingest.event_store import EventStore
from warden.llm.router import Invoker as ModelCall
from warden.llm.router import ProviderError
from warden.ml import alert_model as am
from warden.ml import training_data as td
from warden.ml.novelty import alert_novelty, train_novelty
from warden.models.actions import ActionResult
from warden.models.agents_v2 import Challenge, Judgement, Proposal
from warden.models.alerts import Alert
from warden.models.bench_v2 import BenchV2Item, BenchV2Manifest, MethodResult, Suite
from warden.models.events import FieldValue, NormalizedEvent, Tier
from warden.models.field_analysis import FieldAnalysisBatch
from warden.models.gate import GateDecision
from warden.models.tools import AssetRecord
from warden.models.verdict import ActionRequest
from warden.paths import WardenPaths, get_paths, reset_caches
from warden.tools.broker import StdioTransport, ToolReply, Transport

T0 = datetime(2024, 1, 1, 12, 0, tzinfo=UTC)

# (alert_id, level, rule_id, host, minute, split, label)
Row = tuple[str, str, str, str, int, str, str]

DEV_ROWS: list[Row] = [
    ("a1", "high", "r1", "h1", 0, "dev", "attack"),
    ("a2", "low", "r2", "h2", 0, "dev", "benign"),
    ("a3", "medium", "r3", "h3", 0, "dev", "benign"),
    ("a4", "informational", "r4", "h4", 0, "dev", "attack"),
]


def alert_of(row: Row) -> Alert:
    alert_id, level, rule_id, host, minute, _, _ = row
    at = T0 + timedelta(minutes=minute)
    return Alert(
        alert_id=alert_id,
        rule_id=rule_id,
        rule_title="title",
        rule_level=level,
        rule_tags=["attack.execution"],
        family="powershell_execution",
        host=host,
        first_seen=at,
        last_seen=at,
        trigger_event_ids=[],
        context_event_ids=[],
    )


def build(root: Path, data: Path, suite: Suite, rows: Sequence[Row]) -> BenchV2Manifest:
    """A project with a config, and a suite root with a store and a frozen manifest."""
    (root / "config").mkdir(parents=True, exist_ok=True)
    # The repository weights with a fixed threshold, so tuning does not change these tests.
    weights = yaml.safe_load((get_paths().config / "risk_score.yaml").read_text(encoding="utf-8"))
    (root / "config" / "risk_score.yaml").write_text(
        yaml.safe_dump(weights | {"decision_threshold": 0.45}), encoding="utf-8"
    )
    alerts = [alert_of(row) for row in rows]
    items = [
        BenchV2Item(
            alert_id=alert.alert_id,
            suite=suite,
            family=alert.family,
            label=row[6],
            attack_steps=["step_one"] if row[6] == "attack" else [],
            group=f"g-{alert.alert_id}",
            split=row[5],
            sha256=alert_sha256(alert),
        )
        for row, alert in zip(rows, alerts, strict=True)
    ]
    manifest = BenchV2Manifest(
        version=2,
        suite=suite,
        generator_seed=1,
        created_at="2026-11-11T00:00:00Z",
        source_sha256={},
        excluded_ambiguous=0,
        items=items,
    )
    EventStore(data / "warden.sqlite").store_alerts(alerts)
    freeze(manifest, data / "bench" / "manifest.json")
    return manifest


def make(tmp_path: Path, suite: Suite, rows: Sequence[Row]) -> tuple[BenchContext, BenchV2Manifest]:
    root = tmp_path.resolve()
    data = root / "data" / "bench_v2" / suite
    paths = WardenPaths(root=root, data=data, approver_key_dir=root / "keys")
    manifest = build(root, data, suite, rows)
    return BenchContext(suite=suite, source_raw=root / "raw", paths=paths), manifest


def result(ctx: BenchContext, item: BenchV2Item, mode: str | None = None) -> MethodResult:
    return MethodResult(
        alert_id=item.alert_id,
        suite=ctx.suite,
        split=item.split,
        method="agents",
        mode=mode,
        prediction=None,
        score=None,
        latency_s=0.5,
        calls=2,
        tokens=10,
        errors=["no answer"],
    )


class Fake:
    """A method that records what it was asked for and can crash part way."""

    def __init__(self, crash_after: int | None = None) -> None:
        self.asked: list[list[str]] = []
        self.crash_after = crash_after
        self.log_at_start: str | None = None

    def __call__(
        self, ctx: BenchContext, items: Sequence[BenchV2Item], mode: str | None
    ) -> Iterator[MethodResult]:
        log = ctx.paths.bench_dir / "test_runs.jsonl"
        self.log_at_start = log.read_text(encoding="utf-8") if log.exists() else None
        self.asked.append([item.alert_id for item in items])
        for number, item in enumerate(items):
            if number == self.crash_after:
                raise KeyboardInterrupt
            yield result(ctx, item, mode)


@pytest.fixture
def fake(monkeypatch: pytest.MonkeyPatch) -> Fake:
    method = Fake()
    monkeypatch.setitem(METHODS, "agents", method)
    return method


def many(split: str, count: int = 10) -> list[Row]:
    return [
        (f"b{i:02d}", "medium", "r1", f"h{i}", 0, split, "attack" if i % 3 == 0 else "benign")
        for i in range(count)
    ]


# --- the rule method -------------------------------------------------------------------------


def test_rule_is_registered() -> None:
    assert "rule" in METHODS


def test_rule_scores_predicts_and_writes_results(tmp_path: Path) -> None:
    ctx, manifest = make(tmp_path, "ait_rm", DEV_ROWS)
    report = run_method(ctx, manifest, method="rule", split="dev")
    by_id = {row.alert_id: row for row in report.results}
    assert [by_id[i].score for i in ("a1", "a2", "a3", "a4")] == [0.75, 0.20, 0.45, 0.05]
    # a3 scores exactly the threshold of 0.45, which counts as attack.
    assert [by_id[i].prediction for i in ("a1", "a2", "a3", "a4")] == [
        "attack",
        "benign",
        "attack",
        "benign",
    ]
    assert all(r.calls == 0 and r.tokens == 0 and r.errors == [] for r in report.results)
    assert all(r.mode is None and r.method == "rule" for r in report.results)
    assert (report.computed, report.skipped) == (4, 0)
    assert report.results_path == (
        ctx.paths.root / "reports/runs/bench_v2/ait_rm/rule/dev/results.parquet"
    )
    again = run_method(ctx, manifest, method="rule", split="dev")
    assert (again.computed, again.skipped) == (0, 4)
    assert again.results == report.results


def test_rule_neighbours_stay_inside_the_split(tmp_path: Path) -> None:
    rows: list[Row] = [
        ("d1", "medium", "r1", "h1", 0, "dev", "attack"),
        ("d2", "medium", "r2", "h1", 5, "dev", "benign"),
        ("c1", "medium", "r3", "h1", 1, "calibration", "benign"),
    ]
    ctx, manifest = make(tmp_path, "windows", rows)
    report = run_method(ctx, manifest, method="rule", split="dev", limit=1)
    assert report.results[0].score == 0.55  # one neighbour rule, also with a limit
    assert run_method(ctx, manifest, method="rule", split="calibration").results[0].score == 0.45


def test_rule_uses_left_out_alerts_as_neighbours_in_a_one_split_suite(tmp_path: Path) -> None:
    ctx, manifest = make(tmp_path, "ait_rm", DEV_ROWS[:1])
    other = alert_of(("x1", "low", "r9", "h1", 1, "dev", "benign"))  # not in the manifest
    EventStore(ctx.paths.warden_db).store_alerts([other])
    assert run_method(ctx, manifest, method="rule", split="dev").results[0].score == 0.85


def test_rule_refuses_a_store_that_differs_from_the_manifest(tmp_path: Path) -> None:
    ctx, manifest = make(tmp_path, "ait_rm", DEV_ROWS)
    changed = alert_of(("a1", "critical", "r1", "h1", 0, "dev", "attack"))
    EventStore(ctx.paths.warden_db).store_alerts([changed])
    with pytest.raises(RunError, match="differ"):
        run_method(ctx, manifest, method="rule", split="dev")


def test_rule_without_a_store_fails_and_creates_none(tmp_path: Path) -> None:
    ctx, manifest = make(tmp_path, "ait_rm", DEV_ROWS)
    ctx.paths.warden_db.unlink()
    with pytest.raises(RunError, match="store"):
        run_method(ctx, manifest, method="rule", split="dev")
    assert not ctx.paths.warden_db.exists()


# --- arguments ------------------------------------------------------------------------------


def test_empty_split_is_a_clear_error_and_takes_no_lock(tmp_path: Path) -> None:
    ctx, manifest = make(tmp_path, "ait_santos", many("test_ood", 2))
    with pytest.raises(RunError, match="no alerts in split 'dev'"):
        run_method(ctx, manifest, method="rule", split="dev")
    assert not (ctx.paths.bench_dir / "test_runs.jsonl").exists()


@pytest.mark.parametrize(
    ("suite", "change"),
    [
        ("ait_rm", {"method": "hybrid"}),  # not registered
        ("ait_rm", {"mode": "blind"}),  # the rule method has no mode
        ("ait_rm", {"mode": "../x", "method": "agents"}),
        ("ait_rm", {"split": "Test"}),
        ("ait_rm", {"limit": 0}),
        ("real_alerts", {}),  # alerts of another product: the rule method does not apply
    ],
)
def test_bad_arguments_are_refused(
    tmp_path: Path, fake: Fake, suite: Suite, change: dict[str, object]
) -> None:
    ctx, manifest = make(tmp_path, suite, DEV_ROWS)
    arguments: dict[str, object] = {"method": "rule", "split": "dev"} | change
    with pytest.raises(RunError):
        run_method(ctx, manifest, **arguments)  # type: ignore[arg-type]
    assert fake.asked == []


def test_a_manifest_of_another_suite_is_refused(tmp_path: Path) -> None:
    ctx, _ = make(tmp_path, "ait_rm", DEV_ROWS)
    _, other = make(tmp_path / "other", "windows", DEV_ROWS)
    with pytest.raises(RunError, match="suite"):
        run_method(ctx, other, method="rule", split="dev")


# --- resume, sampling and the lock ----------------------------------------------------------


def test_limit_is_a_seeded_sample(tmp_path: Path, fake: Fake) -> None:
    ctx, manifest = make(tmp_path, "ait_rm", many("dev"))
    first = run_method(ctx, manifest, method="agents", split="dev", limit=4, sample_seed=3)
    again = run_method(ctx, manifest, method="agents", split="dev", limit=4, sample_seed=3)
    assert [i.alert_id for i in first.items] == [i.alert_id for i in again.items]
    assert (again.computed, again.skipped) == (0, 4)
    assert fake.asked == [[i.alert_id for i in first.items]]
    other = run_method(ctx, manifest, method="agents", split="dev", limit=4, sample_seed=4)
    assert [i.alert_id for i in other.items] != [i.alert_id for i in first.items]
    whole = run_method(ctx, manifest, method="agents", split="dev")
    assert len(whole.results) == 10
    assert whole.computed + whole.skipped == 10
    asked = [alert_id for call in fake.asked for alert_id in call]
    assert len(asked) == len(set(asked)) == 10
    assert whole.results[0].errors == ["no answer"]
    assert whole.results[0].prediction is None


def test_force_recomputes_a_dev_split(tmp_path: Path, fake: Fake) -> None:
    ctx, manifest = make(tmp_path, "ait_rm", many("dev", 3))
    run_method(ctx, manifest, method="agents", split="dev")
    report = run_method(ctx, manifest, method="agents", split="dev", force_rerun=True)
    assert (report.computed, report.skipped) == (3, 0)
    assert len(fake.asked) == 2


def test_the_lock_is_written_first_and_a_crashed_run_counts(tmp_path: Path, fake: Fake) -> None:
    ctx, manifest = make(tmp_path, "windows", many("test"))
    fake.crash_after = 3
    with pytest.raises(KeyboardInterrupt):
        run_method(ctx, manifest, method="agents", split="test")
    assert fake.log_at_start is not None
    assert json.loads(fake.log_at_start)["split"] == "test"

    fake.crash_after = None
    with pytest.raises(TestLockError):
        run_method(ctx, manifest, method="agents", split="test")
    assert len(fake.asked) == 1

    # A forced run keeps what a test split already has: no prediction is made twice.
    report = run_method(ctx, manifest, method="agents", split="test", force_rerun=True)
    assert (report.computed, report.skipped) == (7, 3)
    assert set(fake.asked[1]).isdisjoint(fake.asked[0][:3])
    lines = (ctx.paths.bench_dir / "test_runs.jsonl").read_text(encoding="utf-8").splitlines()
    assert [json.loads(line)["forced"] for line in lines] == [False, True]


def test_an_unreadable_lock_log_stops_the_run(tmp_path: Path, fake: Fake) -> None:
    ctx, manifest = make(tmp_path, "windows", many("test", 2))
    (ctx.paths.bench_dir / "test_runs.jsonl").write_text("broken\n", encoding="utf-8")
    with pytest.raises(TestLockError):
        run_method(ctx, manifest, method="agents", split="test")
    assert fake.asked == []


def test_a_corrupt_results_file_stops_the_run(tmp_path: Path, fake: Fake) -> None:
    ctx, manifest = make(tmp_path, "windows", many("test", 2))
    path = results_path(ctx, method="agents", mode=None, split="test")
    path.parent.mkdir(parents=True)
    path.write_bytes(b"not parquet")
    with pytest.raises(RunError, match="results"):
        run_method(ctx, manifest, method="agents", split="test")
    assert fake.asked == []
    assert not (ctx.paths.bench_dir / "test_runs.jsonl").exists()


def test_modes_have_their_own_results(tmp_path: Path, fake: Fake) -> None:
    ctx, manifest = make(tmp_path, "ait_rm", many("dev", 2))
    blind = run_method(ctx, manifest, method="agents", split="dev", mode="blind")
    assert blind.results_path.parent.parent.name == "agents-blind"
    assert blind.results[0].mode == "blind"
    assert run_method(ctx, manifest, method="agents", split="dev").computed == 2


@pytest.mark.parametrize("fault", ["short", "foreign", "wrong method"])
def test_a_method_that_answers_wrongly_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fault: str
) -> None:
    ctx, manifest = make(tmp_path, "ait_rm", many("dev", 3))

    def bad(
        ctx: BenchContext, items: Sequence[BenchV2Item], mode: str | None
    ) -> Iterator[MethodResult]:
        if fault == "short":
            yield result(ctx, items[0])
        elif fault == "foreign":
            yield result(ctx, items[0]).model_copy(update={"alert_id": "zz"})
        else:
            yield result(ctx, items[0]).model_copy(update={"method": "ml"})

    monkeypatch.setitem(METHODS, "agents", bad)
    with pytest.raises(RunError):
        run_method(ctx, manifest, method="agents", split="dev")


# --- the printed tables ---------------------------------------------------------------------


def test_windows_prints_both_scores_with_intervals(tmp_path: Path) -> None:
    ctx, manifest = make(tmp_path, "windows", DEV_ROWS)
    text = format_report(run_method(ctx, manifest, method="rule", split="dev"))
    for word in ("balanced_accuracy", "missed_attack_rate", "coverage", "decided", "strict", "["):
        assert word in text
    assert "tp 1  fp 1  fn 1  tn 1" in text


@pytest.mark.parametrize(("suite", "split"), [("ait_rm", "dev"), ("real_web", "test_real")])
def test_count_suites_print_no_percentages(tmp_path: Path, suite: Suite, split: str) -> None:
    rows: list[Row] = [(r[0], r[1], r[2], r[3], r[4], split, r[6]) for r in DEV_ROWS]
    if suite == "real_web":
        rows = [(*r[:6], "unlabelled" if r[6] == "benign" else r[6]) for r in rows]
    ctx, manifest = make(tmp_path, suite, rows)
    text = format_report(run_method(ctx, manifest, method="rule", split=split))
    assert "step_one" in text
    assert "accuracy" not in text
    assert "precision" not in text


def test_hostile_step_names_are_cleaned(tmp_path: Path) -> None:
    ctx, manifest = make(tmp_path, "ait_rm", DEV_ROWS)
    steps = ["\x1b[2J\n" + "a" * 60_000, "\ud800"]
    items = [
        item.model_copy(update={"attack_steps": steps}) if item.label == "attack" else item
        for item in manifest.items
    ]
    manifest = manifest.model_copy(update={"items": items})
    text = format_report(run_method(ctx, manifest, method="rule", split="dev"))
    assert "\x1b" not in text
    assert max(len(line) for line in text.splitlines()) < 200
    text.encode("utf-8")


# --- CLI ------------------------------------------------------------------------------------


def cli_suite(
    tmp_data_dir: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    suite: Suite,
    rows: Sequence[Row],
) -> Path:
    data = tmp_data_dir.resolve() / "bench_v2" / suite
    build(tmp_path, data, suite, rows)
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "warden"\n', encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    reset_caches()
    return data


def invoke(*args: str) -> tuple[int, str]:
    done = CliRunner().invoke(app, ["bench", "run", *args])
    return done.exit_code, done.output


def test_cli_run_prints_the_table(
    tmp_data_dir: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cli_suite(tmp_data_dir, tmp_path, monkeypatch, "windows", DEV_ROWS)
    code, output = invoke("--suite", "windows", "--method", "rule", "--split", "dev")
    assert code == 0, output
    assert "balanced_accuracy" in output
    assert (tmp_path / "reports/runs/bench_v2/windows/rule/dev/results.parquet").is_file()


def test_cli_reports_an_empty_split_and_the_lock(
    tmp_data_dir: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cli_suite(tmp_data_dir, tmp_path, monkeypatch, "windows", many("test", 2))
    code, output = invoke("--suite", "windows", "--method", "rule", "--split", "dev")
    assert code == 1
    assert "no alerts in split 'dev'" in output
    code, output = invoke("--suite", "windows", "--method", "rule", "--split", "test")
    assert code == 0, output
    code, output = invoke("--suite", "windows", "--method", "rule", "--split", "test")
    assert code == 1
    assert "--force-rerun" in output
    code, output = invoke(
        "--suite", "windows", "--method", "rule", "--split", "test", "--force-rerun"
    )
    assert code == 0, output


def test_cli_without_a_manifest_fails(tmp_data_dir: Path) -> None:
    code, output = invoke("--suite", "ait_rm", "--method", "rule", "--split", "dev")
    assert code == 1
    assert "manifest" in output


# --- the ml and novelty methods -------------------------------------------------------------


def context_of(tmp_data_dir: Path, tmp_path: Path, suite: Suite) -> BenchContext:
    """A context on a trained suite root whose reports go to the temporary directory."""
    root = tmp_path.resolve()
    (root / "config").mkdir(exist_ok=True)
    shutil.copy(get_paths().config / "risk_score.yaml", root / "config" / "risk_score.yaml")
    data = tmp_data_dir.resolve() / "bench_v2" / suite
    paths = WardenPaths(root=root, data=data, approver_key_dir=root / "keys")
    return BenchContext(suite=suite, source_raw=root / "raw", paths=paths)


def run_on(ctx: BenchContext, method: str, split: str = "dev", **more: Any) -> Any:
    manifest = load_manifest(ctx.paths.bench_manifest_file)
    return run_method(ctx, manifest, method=method, split=split, **more)  # type: ignore[arg-type]


def train_kinds(suite: str) -> None:
    for kind in ("logreg", "hgb"):
        code, output = _train("--suite", suite, "--kind", kind)
        assert code == 0, output


def trained_real_alerts(data: Path) -> Path:
    root, _ = _real_alerts(data.resolve())
    train_kinds("real_alerts")
    _train_portable()
    return root


def trained_windows(data: Path) -> Path:
    root, _ = _windows(data.resolve())
    train_kinds("windows")
    return root


def split_inputs(suite: Suite, split: str) -> tuple[td.AlertInputs, list[str], list[str]]:
    with bench_context(suite) as ctx:
        manifest = load_manifest(ctx.paths.bench_manifest_file)
        items = sorted((i for i in manifest.items if i.split == split), key=lambda i: i.alert_id)
        store = EventStore(ctx.paths.warden_db)
        alerts = [a for i in items if (a := store.get_alert(i.alert_id)) is not None]
        inputs = td.build_inputs(ctx, alerts)
    return inputs, [i.label for i in items], [i.group for i in items]


def final_scores(root: Path, suite: Any, variant: Any, inputs: td.AlertInputs) -> list[float]:
    model, _ = am.load_chosen_model(root, variant=variant)
    novel = am.load_novelty(root, variant=variant)
    frame = td.scoring_frame(inputs, novel, model_suite=suite, variant=variant)
    facts = [inputs.facts[a.alert_id] for a in inputs.alerts]
    return [s.probability for s in am.score_alerts(model, frame, facts)]


def stored_oof(root: Path, variant: Any) -> tuple[list[float], float]:
    model, entry = am.load_chosen_model(root, variant=variant)
    [report] = [r for r in entry.cv_report if r.scheme == "grouped"]
    decisions = np.array(report.oof_decisions, dtype=float)
    return [float(p) for p in am._calibrated(model, decisions)], entry.decision_threshold


def change_an_event(root: Path, alert_id: str, field: str, value: str) -> None:
    alert = EventStore(root / "warden.sqlite").get_alert(alert_id)
    assert alert is not None
    event_id = alert.trigger_event_ids[0]
    db = sqlite3.connect(root / "warden.sqlite")
    with db:
        row = db.execute(
            "SELECT fields_json FROM events WHERE event_id = ?", (event_id,)
        ).fetchone()
        fields = json.loads(row[0])
        fields[field]["value"] = value
        db.execute(
            "UPDATE events SET fields_json = ? WHERE event_id = ?", (json.dumps(fields), event_id)
        )
    db.close()


def snapshot(root: Path) -> dict[str, tuple[int, int]]:
    return {
        path.relative_to(root).as_posix(): (path.stat().st_size, path.stat().st_mtime_ns)
        for path in root.rglob("*")
        if path.is_file()
    }


def link_to(link: Path, target: Path) -> None:
    if sys.platform == "win32":
        import _winapi

        _winapi.CreateJunction(str(target), str(link))
    else:
        link.symlink_to(target, target_is_directory=True)


def test_ml_and_novelty_are_registered() -> None:
    assert {"ml", "novelty"} <= set(METHODS)


def test_ml_dev_scores_are_out_of_fold_and_read_no_held_out_alert(
    tmp_data_dir: Path, tmp_path: Path
) -> None:
    root = trained_real_alerts(tmp_data_dir)  # its test alerts cannot even be loaded
    ctx = context_of(tmp_data_dir, tmp_path, "real_alerts")
    report = run_on(ctx, "ml")
    expected, threshold = stored_oof(root, "full")
    scores = [r.score for r in report.results]
    assert scores == pytest.approx(expected)
    assert [r.prediction for r in report.results] == [
        "attack" if p >= threshold else "benign" for p in expected
    ]
    assert all(r.method == "ml" and r.errors == [] and r.calls == 0 for r in report.results)
    inputs, _, _ = split_inputs("real_alerts", "dev")
    assert not np.allclose(scores, final_scores(root, "real_alerts", "full", inputs))
    text = format_report(report)
    assert "out-of-fold" in text
    assert "balanced_accuracy" in text
    assert SECRET not in text


def test_ml_dev_of_windows_uses_its_own_model(tmp_data_dir: Path, tmp_path: Path) -> None:
    root = trained_windows(tmp_data_dir)
    report = run_on(context_of(tmp_data_dir, tmp_path, "windows"), "ml")
    expected, _ = stored_oof(root, None)
    assert [r.score for r in report.results] == pytest.approx(expected)


def test_ml_dev_refuses_rows_the_model_was_not_trained_on(
    tmp_data_dir: Path, tmp_path: Path
) -> None:
    root = trained_windows(tmp_data_dir)
    change_an_event(root, "w0001", "EventData.CommandLine", "cmd /c something new")
    with pytest.raises(RunError, match="train again"):
        run_on(context_of(tmp_data_dir, tmp_path, "windows"), "ml")


def test_ml_on_calibration_uses_the_final_model(tmp_data_dir: Path, tmp_path: Path) -> None:
    root = trained_windows(tmp_data_dir)
    report = run_on(context_of(tmp_data_dir, tmp_path, "windows"), "ml", "calibration")
    inputs, _, _ = split_inputs("windows", "calibration")
    assert [r.score for r in report.results] == pytest.approx(
        final_scores(root, "windows", None, inputs)
    )
    assert "fitted on this split" in format_report(report)


@pytest.mark.parametrize("method", ["ml", "novelty"])
def test_a_run_without_trained_models_fails(
    tmp_data_dir: Path, tmp_path: Path, method: str
) -> None:
    _windows(tmp_data_dir.resolve())
    ctx = context_of(tmp_data_dir, tmp_path, "windows")
    if method == "novelty":  # it learns from dev itself, but scores only with a saved model
        with pytest.raises(RunError, match="model"):
            run_on(ctx, "novelty", "calibration")
    else:
        with pytest.raises(RunError, match="model"):
            run_on(ctx, "ml")


def fold_scores(suite: Suite, variant: Any) -> tuple[list[float], list[str]]:
    """The out-of-fold novelty_max of every dev alert, computed the long way."""
    inputs, labels, groups = split_inputs(suite, "dev")
    rows = [td.for_novelty(inputs.events[a.alert_id], variant) for a in inputs.alerts]
    y = np.array([label == "attack" for label in labels], dtype=int)
    _, splits = am._folds(y, np.array(groups, dtype=str), 5)
    scores = [0.0] * len(labels)
    for train, test in splits:
        events = [e for i in train if labels[i] == "benign" for e in rows[i]]
        model = train_novelty(events, event_labels={}, random_state=0)
        for i in test:
            scores[i] = alert_novelty(model, rows[i])[0]
    return scores, labels


def best_f1(scores: Sequence[float], labels: Sequence[str]) -> float:
    def f1(threshold: float) -> float:
        hits = sum(s >= threshold and y == "attack" for s, y in zip(scores, labels, strict=True))
        flagged = sum(s >= threshold for s in scores)
        return 2 * hits / (flagged + labels.count("attack"))

    return max(sorted(set(scores)), key=f1)  # ascending, so a tie goes to the lower


@pytest.mark.parametrize(("suite", "variant"), [("windows", None), ("real_alerts", "full")])
def test_novelty_dev_is_out_of_fold_with_a_threshold_from_dev(
    tmp_data_dir: Path, tmp_path: Path, suite: Suite, variant: str | None
) -> None:
    if suite == "windows":
        trained_windows(tmp_data_dir)
    else:
        trained_real_alerts(tmp_data_dir)
    ctx = context_of(tmp_data_dir, tmp_path, suite)
    report = run_on(ctx, "novelty")
    expected, labels = fold_scores(suite, variant)
    assert [r.score for r in report.results] == pytest.approx(expected)
    threshold = best_f1(expected, labels)
    assert [r.prediction for r in report.results] == [
        "attack" if s >= threshold else "benign" for s in expected
    ]
    record = json.loads(
        (report.results_path.parent / "threshold.json").read_text(encoding="utf-8")
    )["thresholds"]
    assert record[variant or "default"]["threshold"] == pytest.approx(threshold)
    # The log suites need the portable one, which only this suite can set.
    assert set(record) == ({"default"} if variant is None else {"full", "portable"})
    assert "out-of-fold" in format_report(report)


def test_novelty_abstains_when_a_fold_cannot_learn(
    tmp_data_dir: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    trained_windows(tmp_data_dir)
    original = td._Novelty.train
    calls: list[int] = []

    def first_fails(learner: Any, rows: Any) -> Any:
        calls.append(1)
        return None if len(calls) == 1 else original(learner, rows)

    monkeypatch.setattr(td._Novelty, "train", first_fails)
    report = run_on(context_of(tmp_data_dir, tmp_path, "windows"), "novelty")
    empty = [r for r in report.results if r.prediction is None]
    assert empty
    assert len(empty) < len(report.results)
    assert all(r.score is None and r.errors for r in empty)


def test_a_log_suite_reads_the_real_alerts_model_and_writes_nothing_there(
    tmp_data_dir: Path, tmp_path: Path
) -> None:
    source = trained_real_alerts(tmp_data_dir)
    other, _ = _ait(tmp_data_dir.resolve())
    before = snapshot(source)
    ctx = context_of(tmp_data_dir, tmp_path, "ait_rm")
    report = run_on(ctx, "ml")
    inputs, _, _ = split_inputs("ait_rm", "dev")
    # t7, the last one, holds no web request: the portable model says nothing about it
    expected = final_scores(source, "real_alerts", "portable", inputs)[:-1]
    assert [r.score for r in report.results[:-1]] == pytest.approx(expected)
    threshold = am.load_chosen_model(source, variant="portable")[1].decision_threshold
    assert [r.prediction for r in report.results[:-1]] == [
        "attack" if p >= threshold else "benign" for p in expected
    ]
    assert (report.results[-1].score, report.results[-1].prediction) == (None, None)
    assert snapshot(source) == before
    assert not (other / "ml").exists()
    with pytest.raises(BenchIsolationError):  # the general guard is as strict as before
        assert_inside_bench(source / "ml" / "model_card.json", ctx)
    text = format_report(report)
    assert "portable" in text
    assert URI_MARK not in text
    assert "accuracy" not in text
    assert "precision" not in text


@pytest.mark.parametrize("method", ["ml", "novelty"])
def test_a_big_split_is_scored_in_batches_with_the_same_answers(
    tmp_data_dir: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, method: str
) -> None:
    trained_real_alerts(tmp_data_dir)
    _ait(tmp_data_dir.resolve())
    run_on(context_of(tmp_data_dir, tmp_path, "real_alerts"), "novelty")
    ctx = context_of(tmp_data_dir, tmp_path, "ait_rm")
    whole = [(r.alert_id, r.score, r.prediction, r.errors) for r in run_on(ctx, method).results]
    loads: list[int] = []
    build = td.inputs_from_store

    def spy(store: Any, weights: Any, alerts: Any, **more: Any) -> Any:
        loads.append(len(alerts))
        return build(store, weights, alerts, **more)

    monkeypatch.setattr(td, "inputs_from_store", spy)
    monkeypatch.setattr(td, "BATCH_EVENTS", 1)
    again = run_on(ctx, method, force_rerun=True).results

    assert [(r.alert_id, r.score, r.prediction, r.errors) for r in again] == whole
    assert loads == [1] * len(whole)


def test_a_sample_reads_its_own_alerts_only_and_scores_them_as_the_whole_split_does(
    tmp_data_dir: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    trained_real_alerts(tmp_data_dir)
    _ait(tmp_data_dir.resolve())
    ctx = context_of(tmp_data_dir, tmp_path, "ait_rm")
    manifest = load_manifest(ctx.paths.bench_manifest_file)
    whole = runner._informed_scores(ctx, manifest.items)
    picked = manifest.items[1:3]
    read: list[str] = []
    build = td.inputs_from_store

    def spy(store: Any, weights: Any, alerts: Any, **more: Any) -> Any:
        read.extend(alert.alert_id for alert in alerts)
        assert len(more["pool"]) == len(manifest.items)  # neighbours come from the whole split
        return build(store, weights, alerts, **more)

    monkeypatch.setattr(td, "inputs_from_store", spy)
    assert runner._informed_scores(ctx, picked) == {i.alert_id: whole[i.alert_id] for i in picked}
    assert sorted(read) == sorted(i.alert_id for i in picked)


def test_a_log_suite_refuses_a_linked_model_directory(tmp_data_dir: Path, tmp_path: Path) -> None:
    source = trained_real_alerts(tmp_data_dir)
    _ait(tmp_data_dir.resolve())
    outside = tmp_path / "outside"
    (source / "ml").rename(outside)
    link_to(source / "ml", outside)
    with pytest.raises(BenchIsolationError):
        run_on(context_of(tmp_data_dir, tmp_path, "ait_rm"), "ml")


def test_the_model_path_is_only_for_a_suite_root(tmp_data_dir: Path, tmp_path: Path) -> None:
    ctx = context_of(tmp_data_dir, tmp_path, "ait_rm")
    wrong = WardenPaths(root=ctx.paths.root, data=tmp_path / "data", approver_key_dir=tmp_path)
    with pytest.raises(BenchIsolationError):
        td.model_source(BenchContext(suite="ait_rm", source_raw=tmp_path, paths=wrong))


def test_log_suite_novelty_takes_the_recorded_dev_threshold(
    tmp_data_dir: Path, tmp_path: Path
) -> None:
    source = trained_real_alerts(tmp_data_dir)
    _ait(tmp_data_dir.resolve())
    logs = context_of(tmp_data_dir, tmp_path, "ait_rm")
    with pytest.raises(RunError, match="real_alerts --method novelty --split dev"):
        run_on(logs, "novelty")

    real = run_on(context_of(tmp_data_dir, tmp_path, "real_alerts"), "novelty")
    before = snapshot(source)
    report = run_on(logs, "novelty")
    inputs, _, _ = split_inputs("ait_rm", "dev")
    novel = am.load_novelty(source, variant="portable")
    expected = td.score_novelty(novel, inputs, "portable")[:, 0]
    assert [r.score for r in report.results] == pytest.approx(list(expected))
    path = real.results_path.parent / "threshold.json"
    record = json.loads(path.read_text(encoding="utf-8"))
    threshold = record["thresholds"]["portable"]["threshold"]
    assert [r.prediction for r in report.results] == [
        "attack" if s >= threshold else "benign" for s in expected
    ]
    assert snapshot(source) == before

    # A threshold of another novelty model says nothing about this one.
    record["thresholds"]["portable"]["novelty_sha256"] = "0" * 64
    path.write_text(json.dumps(record), encoding="utf-8")
    with pytest.raises(RunError, match="novelty"):
        run_on(logs, "novelty", force_rerun=True)


def test_an_alert_without_a_trigger_event_is_abstained(tmp_data_dir: Path, tmp_path: Path) -> None:
    trained_real_alerts(tmp_data_dir)
    root, _ = _ait(tmp_data_dir.resolve())
    store = EventStore(root / "warden.sqlite")
    alert = store.get_alert("t0")
    assert alert is not None
    empty = alert.model_copy(update={"trigger_event_ids": []})
    store.store_alerts([empty])
    manifest = load_manifest(root / "bench" / "manifest.json")
    changed = [
        i.model_copy(update={"sha256": alert_sha256(empty)}) if i.alert_id == "t0" else i
        for i in manifest.items
    ]
    (root / "bench" / "manifest.json").unlink()
    freeze(manifest.model_copy(update={"items": changed}), root / "bench" / "manifest.json")
    report = run_on(context_of(tmp_data_dir, tmp_path, "ait_rm"), "ml")
    first, *rest = report.results
    assert (first.prediction, first.score) == (None, None)
    assert first.errors == ["no trigger event to score"]
    assert all(r.prediction is not None for r in rest[:-1])
    assert rest[-1].errors == [td.NO_WEB_REQUEST]  # t7 is a login alert


@pytest.mark.parametrize("quiet", [(7,), tuple(range(8))])
def test_the_portable_model_gives_no_score_without_a_web_request(
    tmp_data_dir: Path, tmp_path: Path, quiet: tuple[int, ...]
) -> None:
    trained_real_alerts(tmp_data_dir)
    root, _ = _ait(tmp_data_dir.resolve(), quiet=quiet)
    ctx = context_of(tmp_data_dir, tmp_path, "ait_rm")
    report = run_on(ctx, "ml")
    silent = {f"t{number}" for number in quiet}
    for r in report.results:
        if r.alert_id in silent:
            assert (r.prediction, r.score) == (None, None)
            assert r.errors == [td.NO_WEB_REQUEST]
        else:
            assert r.prediction is not None
            assert r.errors == []
    assert "web request" in format_report(report)
    # informed agents get no score for them either, and go to a person without one
    items = load_manifest(root / "bench" / "manifest.json").items
    shown = runner._informed_scores(ctx, items)
    assert set(shown) == {i.alert_id for i in items} - silent


# --- the agents method ----------------------------------------------------------------------

AGENT_HOST = "WS-FIN-07"
# (alert_id, split, label). All on one host, each with a rule of its own.
AGENT_ROWS = [
    ("a1", "dev", "attack"),
    ("a2", "dev", "benign"),
    ("a3", "dev", "benign"),
    ("a4", "dev", "benign"),
    ("c1", "calibration", "benign"),
]


def agent_config(root: Path) -> None:
    """The repository configuration the agents read, with every model role on a scripted route."""
    config = root / "config"
    config.mkdir(parents=True, exist_ok=True)
    for name in ("policy.yaml", "tool_policy.yaml", "risk_score.yaml"):
        shutil.copy(get_paths().config / name, config / name)
    shutil.copytree(get_paths().config / "playbooks", config / "playbooks", dirs_exist_ok=True)
    models = yaml.safe_load((get_paths().config / "models.yaml").read_text(encoding="utf-8"))
    route = ROUTE.model_dump(mode="json", exclude_none=True)
    models["roles"] = {role: [route] for role in models["roles"]}
    (config / "models.yaml").write_text(yaml.safe_dump(models), encoding="utf-8")


def knowledge_index(data: Path) -> None:
    folder = data / "kb_local_enriched"
    (folder / "qdrant").mkdir(parents=True, exist_ok=True)
    (folder / "chunks.jsonl").write_text(CHUNK.model_dump_json() + "\n", encoding="utf-8")


def agent_suite(
    tmp_path: Path,
    suite: Suite = "windows",
    *,
    rule_prefix: str = "5f1d8c2e-9a4b-4c1e-8f7a-2b3c4d5e6f",
    no_host_field: Sequence[str] = (),
) -> tuple[BenchContext, BenchV2Manifest]:
    root = tmp_path.resolve()
    data = root / "data" / "bench_v2" / suite
    events, alerts, items = [], [], []
    for minute, (alert_id, split, label) in enumerate(AGENT_ROWS):
        raw = f"Computer={AGENT_HOST} {alert_id}".encode()
        at = T0 + timedelta(minutes=minute)
        events.append(
            NormalizedEvent(
                event_id=f"e-{alert_id}",
                source="evtx",
                source_file="x.evtx",
                source_sha256="0" * 64,
                raw=raw,
                raw_sha256=hashlib.sha256(raw).hexdigest(),
                ts=at,
                host=AGENT_HOST,
                channel="Microsoft-Windows-PowerShell/Operational",
                event_code="11",  # one of the codes the playbook searches for
                fields={}
                if alert_id in no_host_field
                else {
                    "Computer": FieldValue(
                        handle="$F1", path="Computer", value=AGENT_HOST, tier=Tier.T0
                    )
                },
            )
        )
        alert = Alert(
            alert_id=alert_id,
            rule_id=f"{rule_prefix}{minute:02d}",
            rule_title="Encoded PowerShell execution",
            rule_level="high",
            rule_tags=["attack.t1059.001"],
            family="powershell_execution",
            host=AGENT_HOST,
            first_seen=at,
            last_seen=at,
            trigger_event_ids=[f"e-{alert_id}"],
            context_event_ids=[],
        )
        alerts.append(alert)
        items.append(
            BenchV2Item(
                alert_id=alert_id,
                suite=suite,
                family=alert.family,
                label=label,
                attack_steps=["step_one"] if label == "attack" else [],
                group=f"g-{alert_id}",
                split=split,
                sha256=alert_sha256(alert),
            )
        )
    manifest = BenchV2Manifest(
        version=2,
        suite=suite,
        generator_seed=1,
        created_at="2026-11-11T00:00:00Z",
        source_sha256={},
        excluded_ambiguous=0,
        items=items,
    )
    store = EventStore(data / "warden.sqlite")
    store.insert_events(events)
    store.store_alerts(alerts)
    freeze(manifest, data / "bench" / "manifest.json")
    agent_config(root)
    knowledge_index(data)
    paths = WardenPaths(root=root, data=data, approver_key_dir=root / "keys")
    return BenchContext(suite=suite, source_raw=root / "raw", paths=paths), manifest


class FakeTools:
    """A transport that starts no server and answers as the scripted broker does."""

    def __init__(self, tools: Any = None) -> None:
        self.tools = tools or Broker()
        self.calls: list[tuple[str, str]] = []

    async def call(self, server: str, tool: str, arguments: dict[str, Any]) -> ToolReply:
        self.calls.append((server, tool))
        found = self.tools.call("server", f"{server}.{tool}", arguments)
        return ToolReply(structured=found.model_dump(mode="json"), is_error=False)

    async def close(self) -> None:
        return None


def use_agents(
    monkeypatch: pytest.MonkeyPatch,
    scripts: Any = BENIGN,
    *,
    tools: Any = None,
    model: ModelCall | None = None,
    transport: Transport | None = None,
) -> tuple[Invoker, FakeTools]:
    """The registered method with a scripted model and no tool server."""
    invoker = Invoker(scripts)
    fake = FakeTools(tools)
    registered = METHODS["agents"]
    assert isinstance(registered, AgentsMethod)
    method = AgentsMethod(
        registered.scores,
        invoke=model or invoker,
        transport=lambda _paths: transport or fake,
    )
    monkeypatch.setitem(METHODS, "agents", method)
    return invoker, fake


def run_agents(
    ctx: BenchContext, manifest: BenchV2Manifest, split: str = "dev", **more: Any
) -> Any:
    arguments: dict[str, Any] = {"mode": "blind"} | more
    return run_method(ctx, manifest, method="agents", split=split, **arguments)  # type: ignore[arg-type]


class NoAsset(Broker):
    """No inventory record and so no trusted benign anchor, as for every ``real_alerts`` alert."""

    def call(self, node: str, tool: str, arguments: Any) -> Any:
        if tool == "assets.lookup_host":
            return AssetRecord(
                handle="$H1",
                kind="host",
                found=False,
                name=None,
                role=None,
                criticality="unknown",
                owner=None,
                crown_jewel=False,
            )
        return super().call(node, tool, arguments)


def test_agents_is_registered() -> None:
    assert isinstance(METHODS["agents"], AgentsMethod)


def test_agents_record_the_outcome_the_opinion_and_the_cost(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx, manifest = agent_suite(tmp_path)
    invoker, tools = use_agents(monkeypatch)
    report = run_agents(ctx, manifest)

    assert [r.alert_id for r in report.results] == ["a1", "a2", "a3", "a4"]
    for row in report.results:
        assert (row.method, row.mode, row.score) == ("agents", "blind", None)
        assert (row.prediction, row.opinion, row.errors) == ("benign", "benign", [])
        assert (row.calls, row.tokens) == (3, 30)
        assert row.latency_s > 0
    assert report.results_path.parent.parent.name == "agents-blind"
    assert not any("kind=ml_score" in prompt for _, prompt in invoker.calls)
    # The suite's own cassette, ledger and case files; nothing that could act on a host.
    db = sqlite3.connect(ctx.paths.llm_db)
    recorded = db.execute("SELECT COUNT(*) FROM cassette WHERE kind = 'llm'").fetchone()[0]
    db.close()
    assert recorded == 12
    assert (ctx.paths.data / "agent_runs" / "blind" / "dev" / "cases" / "a1.json").is_file()
    assert {server for server, _ in tools.calls} <= {"siem", "assets", "kb"}
    assert not ctx.paths.checkpoints_db.exists()
    assert not ctx.paths.mock_edr_state.exists()


def test_the_closing_rule_keeps_the_outcome_and_the_opinion_apart(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx, manifest = agent_suite(tmp_path)
    scripts = {  # benign by every agent, with no anchor to rest on
        Proposal: proposal("benign", technique),
        Challenge: challenge("benign"),
        Judgement: judgement("benign", technique),
    }
    use_agents(monkeypatch, scripts, tools=NoAsset())
    report = run_agents(ctx, manifest)

    for row in report.results:
        assert (row.prediction, row.opinion) == (None, "benign")
        assert row.errors == ["to_verdict: InsufficientEvidence"]
    final, own = format_report(report).split("agents' own opinion")
    assert "final outcome" in final
    assert "after the closing rule and gate" in final
    assert "coverage 0.000 (0 of 4 decided)" in final
    assert "never used to close an alert" in own
    assert "coverage 1.000 (4 of 4 decided)" in own


def test_count_suites_print_both_agent_tables(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx, manifest = agent_suite(tmp_path, "ait_rm")
    use_agents(monkeypatch)
    text = format_report(run_agents(ctx, manifest))
    assert "final outcome" in text
    assert "agents' own opinion" in text
    assert text.count("counts only") == 2
    assert "accuracy" not in text


def _fake_gate(outcome: str) -> Any:
    action = ActionRequest(action="isolate_host", target_handle="$H1", rationale_claim_ids=["C1"])

    def gate(state: Any, config: RunnableConfig) -> dict[str, Any]:
        decision = GateDecision(
            outcome=outcome,
            evidence_score=1.0,
            slots=[],
            actions=[action],
            policy_version="x",
            explanation=[],
        )
        return {"gate": decision}

    return gate


@pytest.mark.parametrize("outcome", ["auto_execute", "request_approval"])
def test_no_action_is_executed_whatever_the_gate_says(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, outcome: str
) -> None:
    ctx, manifest = agent_suite(tmp_path)
    reached: list[str] = []

    def spy(name: str) -> Any:
        def stage(state: Any, config: RunnableConfig) -> dict[str, Any]:
            reached.append(name)
            return {
                "executed_actions": [
                    ActionResult(action="x", target="y", status="executed", detail="")
                ]
            }

        return stage

    monkeypatch.setitem(graph_build.DEFAULT_STAGES, "gate", _fake_gate(outcome))
    monkeypatch.setitem(graph_build.DEFAULT_STAGES, "execute", spy("execute"))
    monkeypatch.setitem(graph_build.DEFAULT_STAGES, "human_review", spy("human_review"))
    _, tools = use_agents(monkeypatch, MALICIOUS)
    report = run_agents(ctx, manifest, limit=1)

    assert reached == []
    assert (report.results[0].prediction, report.results[0].errors) == ("attack", [])
    assert not any(server == "response" for server, _ in tools.calls)


def test_a_gate_that_needs_a_human_gives_no_prediction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx, manifest = agent_suite(tmp_path)
    monkeypatch.setitem(graph_build.DEFAULT_STAGES, "gate", _fake_gate("needs_human"))
    use_agents(monkeypatch, MALICIOUS)
    row = run_agents(ctx, manifest, limit=1).results[0]
    assert (row.prediction, row.opinion) == (None, "attack")


def test_neighbours_come_from_the_same_split_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx, manifest = agent_suite(tmp_path)
    given: list[set[str]] = []
    original = proposer_module.build_alert_facts

    def spy(alert: Alert, events: Any, neighbours: Any, taint: Any) -> Any:
        given.append({other.alert_id for other in neighbours})
        # On `real_web` they name tens of millions of events: no list of them is kept.
        assert not any(o.trigger_event_ids or o.context_event_ids for o in neighbours)
        assert alert.trigger_event_ids  # the case's own alert is whole
        return original(alert, events, neighbours, taint)

    def never(_store: EventStore) -> list[Alert]:
        raise AssertionError("the whole store was read")

    monkeypatch.setattr(proposer_module, "build_alert_facts", spy)
    monkeypatch.setattr(EventStore, "load_alerts", never)
    use_agents(monkeypatch)
    report = run_agents(ctx, manifest)

    assert all(row.errors == [] for row in report.results)
    assert given == [{"a1", "a2", "a3", "a4"}] * 4  # c1 is on the same host


def test_agents_refuse_to_start_without_a_mode_or_an_index(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx, manifest = agent_suite(tmp_path)
    held_out = manifest.model_copy(
        update={"items": [i.model_copy(update={"split": "test"}) for i in manifest.items]}
    )
    invoker, _ = use_agents(monkeypatch)
    with pytest.raises(RunError, match="--mode"):
        run_agents(ctx, held_out, "test", mode=None)
    shutil.rmtree(ctx.paths.data / "kb_local_enriched")
    with pytest.raises(RunError, match="warden bench init --suite windows"):
        run_agents(ctx, held_out, "test")
    assert invoker.calls == []
    assert not (ctx.paths.bench_dir / "test_runs.jsonl").exists()


def test_agents_refuse_a_route_that_is_not_local(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx, manifest = agent_suite(tmp_path)
    path = ctx.paths.config / "models.yaml"
    models = yaml.safe_load(path.read_text(encoding="utf-8"))
    models["roles"]["judge"][0]["provider"] = "groq"
    path.write_text(yaml.safe_dump(models), encoding="utf-8")
    invoker, _ = use_agents(monkeypatch)
    with pytest.raises(RunError, match="local"):
        run_agents(ctx, manifest)
    assert invoker.calls == []


def test_a_stopped_agents_run_resumes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ctx, manifest = agent_suite(tmp_path)
    scripted = Invoker(BENIGN)

    def stops_on_the_second(route: Any, messages: Any, schema: Any) -> tuple[str, int]:
        if len(scripted.calls) == 3:
            raise KeyboardInterrupt
        return scripted(route, messages, schema)

    use_agents(monkeypatch, model=stops_on_the_second)
    with pytest.raises(KeyboardInterrupt):
        run_agents(ctx, manifest)
    path = results_path(ctx, method="agents", mode="blind", split="dev")
    assert len(pd.read_parquet(path)) == 1  # written at once, not at a later checkpoint

    use_agents(monkeypatch)
    report = run_agents(ctx, manifest)
    assert (report.computed, report.skipped) == (3, 1)


def test_the_estimate_comes_from_measured_seconds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    ctx, manifest = agent_suite(tmp_path)
    use_agents(monkeypatch)
    run_agents(ctx, manifest)
    assert "4 alerts to run: no measured time per alert yet" in capsys.readouterr().out

    path = results_path(ctx, method="agents", mode="blind", split="dev")
    frame = pd.read_parquet(path)
    frame["latency_s"] = 90.0
    frame.to_parquet(path, index=False)
    run_agents(ctx, manifest, "calibration")  # the other split has no rows of its own yet
    out = capsys.readouterr().out
    assert "1 alerts to run: about 2 min (90.0 s per alert, measured on 4)" in out
    run_agents(ctx, manifest)  # nothing left: nothing to estimate
    assert "alerts to run" not in capsys.readouterr().out


def _no_reply(route: Any, messages: Any, schema: Any) -> tuple[str, int]:
    raise ProviderError(400, "refused")


def test_a_model_that_never_answers_stops_the_run_and_stores_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx, manifest = agent_suite(tmp_path)
    use_agents(monkeypatch, model=_no_reply)
    with pytest.raises(RunError, match="did not answer"):
        run_agents(ctx, manifest)
    assert not results_path(ctx, method="agents", mode="blind", split="dev").exists()


def test_a_tool_that_never_answers_stops_the_run_too(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    class NoSearch(Broker):
        def call(self, node: str, tool: str, arguments: Any) -> Any:
            if tool == "kb.search":
                raise ConnectionError("the embedding model is not there")
            return super().call(node, tool, arguments)

    ctx, manifest = agent_suite(tmp_path)
    invoker, _ = use_agents(monkeypatch, tools=NoSearch())
    with pytest.raises(RunError, match="did not answer"):
        run_agents(ctx, manifest)
    assert invoker.calls == []


def test_one_alert_without_a_reply_is_kept_as_abstained(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx, manifest = agent_suite(tmp_path)
    scripted = Invoker(BENIGN)
    failed: list[int] = []

    def fails_once(route: Any, messages: Any, schema: Any) -> tuple[str, int]:
        if not failed:
            failed.append(1)
            raise ProviderError(400, "refused")
        return scripted(route, messages, schema)

    use_agents(monkeypatch, model=fails_once)
    first, *rest = run_agents(ctx, manifest).results
    assert (first.prediction, first.opinion, first.calls) == (None, None, 1)
    assert first.errors == ["proposer: NeedsHuman"]
    assert [row.prediction for row in rest] == ["benign"] * 3


def test_an_alert_that_breaks_the_graph_is_abstained(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx, manifest = agent_suite(tmp_path)
    store = EventStore(ctx.paths.warden_db)
    broken = store.get_alert("a1")
    assert broken is not None
    db = sqlite3.connect(ctx.paths.warden_db)
    with db:
        db.execute("DELETE FROM events WHERE event_id = ?", (broken.trigger_event_ids[0],))
    db.close()
    use_agents(monkeypatch)
    first, *rest = run_agents(ctx, manifest).results
    assert (first.prediction, first.calls) == (None, 0)
    assert first.errors == ["ToolRefusedError"]
    assert [row.prediction for row in rest] == ["benign"] * 3


def test_a_rule_id_no_tool_accepts_does_not_send_every_alert_to_a_human(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # `real_alerts` rule ids are not Sigma ids, so the history lookup cannot be asked about them.
    ctx, manifest = agent_suite(tmp_path, "real_alerts", rule_prefix="secalert:0123456789")
    _, tools = use_agents(monkeypatch, MALICIOUS, tools=NoAsset())
    report = run_agents(ctx, manifest, limit=2)

    assert all((row.prediction, row.errors) == ("attack", []) for row in report.results)
    assert ("siem", "search_events") in tools.calls
    assert ("siem", "prior_alerts") not in tools.calls
    assert "no trusted benign anchor" in format_report(report)


def test_an_alert_whose_host_no_event_field_holds_is_investigated(
    tmp_data_dir: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The `real_alerts` shape: the alert's host is made up, and its rule id is not a Sigma id.
    _real_alerts(tmp_data_dir.resolve())
    ctx = context_of(tmp_data_dir, tmp_path, "real_alerts")
    agent_config(ctx.paths.root)
    knowledge_index(ctx.paths.data)
    invoker, tools = use_agents(monkeypatch, _undecided(), tools=NoAsset())
    report = run_agents(ctx, load_manifest(ctx.paths.bench_manifest_file), limit=2)
    # Judged, and left to a person because the scripted agents could not decide.
    undecided = (None, ["to_verdict: InsufficientEvidence"])
    assert [(row.prediction, row.errors) for row in report.results] == [undecided] * 2
    assert len(invoker.prompts(Proposal)) == 2
    assert ("siem", "search_events") in tools.calls


def test_evidence_about_a_host_no_event_holds_never_closes_an_alert(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx, manifest = agent_suite(tmp_path, no_host_field=["a1"])
    use_agents(monkeypatch)
    first, *rest = run_agents(ctx, manifest).results
    assert first.prediction is None  # its asset record is no trusted benign anchor
    assert [row.prediction for row in rest] == ["benign"] * 3


def test_a_results_file_without_the_opinion_column_still_loads(tmp_path: Path, fake: Fake) -> None:
    ctx, manifest = make(tmp_path, "ait_rm", many("dev", 3))
    report = run_method(ctx, manifest, method="agents", split="dev")
    frame = pd.read_parquet(report.results_path)
    assert "opinion" in frame.columns
    frame.drop(columns=["opinion"]).to_parquet(report.results_path, index=False)
    again = run_method(ctx, manifest, method="agents", split="dev")
    assert (again.computed, again.skipped) == (0, 3)
    assert [row.opinion for row in again.results] == [None] * 3


def test_the_tool_servers_are_those_of_the_suite_root(tmp_path: Path) -> None:
    ctx, _ = agent_suite(tmp_path)
    servers = local_servers(ctx.paths)
    assert set(servers) == {"siem", "assets", "kb"}  # no response and no intel server
    for spec in servers.values():
        assert spec.env["WARDEN_DATA_DIR"] == str(ctx.paths.data)
        assert not any("KEY" in name for name in spec.env)
    assert servers["kb"].env["WARDEN_KB_LOCAL_ONLY"] == "true"
    assert servers["kb"].env["WARDEN_KB_LOCAL_INDEX"] == "enriched"


class RealStoreTools(FakeTools):
    """The real `siem` and `assets` servers over stdio. `kb` would need the embedding model."""

    def __init__(self, ctx: BenchContext) -> None:
        super().__init__()
        self.real = StdioTransport(local_servers(ctx.paths), cwd=ctx.paths.root)

    async def call(self, server: str, tool: str, arguments: dict[str, Any]) -> ToolReply:
        if server == "kb":
            return await super().call(server, tool, arguments)
        self.calls.append((server, tool))
        return await self.real.call(server, tool, arguments)

    async def close(self) -> None:
        await self.real.close()


def test_the_real_tool_servers_read_the_suite_store(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx, manifest = agent_suite(tmp_path)
    tools = RealStoreTools(ctx)
    use_agents(monkeypatch, MALICIOUS, transport=tools)
    row = run_agents(ctx, manifest, limit=1).results[0]
    # The case exists only in the suite store: a server reading another one would refuse it.
    assert (row.prediction, row.errors) == ("attack", [])
    assert {server for server, _ in tools.calls} == {"siem", "assets", "kb"}


def _generic_answers(prompt: str) -> list[dict[str, Any]]:
    return [
        {"item_id": item, "answer": "unknown", "option_ids": []}
        for item in re.findall(r"^(Q\d+) \(high_risk_if", prompt, flags=re.MULTILINE)
    ]


def _undecided() -> dict[type, Any]:
    return {
        FieldAnalysisBatch: NO_ANALYSES,
        Proposal: lambda prompt: json.dumps(
            {
                "answers": _generic_answers(prompt),
                "selected": [],
                "verdict": "insufficient_evidence",
                "confidence": "low",
            }
        ),
        Challenge: challenge("insufficient_evidence"),
        Judgement: judgement("insufficient_evidence"),
    }


def test_informed_agents_see_the_out_of_fold_scores(
    tmp_data_dir: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root, _ = _windows(tmp_data_dir.resolve())
    train_kinds("windows")
    ctx = context_of(tmp_data_dir, tmp_path, "windows")
    agent_config(ctx.paths.root)
    knowledge_index(ctx.paths.data)
    invoker, _ = use_agents(monkeypatch, _undecided())
    manifest = load_manifest(ctx.paths.bench_manifest_file)
    report = run_agents(ctx, manifest, mode="informed", limit=3)

    dev = sorted(i.alert_id for i in manifest.items if i.split == "dev")
    stored = dict(zip(dev, stored_oof(root, None)[0], strict=True))
    prompts = invoker.prompts(Proposal)
    seen = [float(re.search(r'"probability":([0-9.eE-]+)', p).group(1)) for p in prompts]  # type: ignore[union-attr]
    assert seen == pytest.approx([stored[i.alert_id] for i in report.items])
    inputs, _, _ = split_inputs("windows", "dev")
    final = dict(zip(dev, final_scores(root, "windows", None, inputs), strict=True))
    assert seen != pytest.approx([final[i.alert_id] for i in report.items])
    assert all("kind=rule_risk" in prompt for prompt in prompts)
    assert all(row.score is None and row.prediction is None for row in report.results)
    assert "out-of-fold" in format_report(report)


def test_informed_agents_need_a_trained_model_before_the_run(
    tmp_data_dir: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx, manifest = agent_suite(tmp_path)
    invoker, _ = use_agents(monkeypatch)
    with pytest.raises(RunError, match="model"):
        run_agents(ctx, manifest, mode="informed")
    assert invoker.calls == []


# --- the rule method on a big store (V5.4) ---------------------------------------------------


def test_rule_reads_one_alert_at_a_time_and_keeps_only_what_the_score_needs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rows: list[Row] = [
        ("a1", "high", "r1", "h1", 0, "dev", "attack"),
        ("a2", "low", "r2", "h1", 1, "dev", "benign"),
        ("a3", "medium", "r3", "h1", 2, "dev", "benign"),
        ("a4", "low", "r1", "h2", 0, "dev", "attack"),
        ("c1", "low", "r9", "h1", 1, "calibration", "benign"),
        ("t1", "low", "r8", "h1", 1, "test", "benign"),
    ]
    plain = alert_of

    def with_events(row: Row) -> Alert:
        return plain(row).model_copy(
            update={"trigger_event_ids": ["e1", "e2"], "context_event_ids": ["e3"]}
        )

    monkeypatch.setitem(globals(), "alert_of", with_events)
    ctx, manifest = make(tmp_path, "windows", rows)
    weights = runner.load_weights(ctx.paths.config / "risk_score.yaml")
    dev = [with_events(row) for row in rows if row[5] == "dev"]
    expected = [runner.score_alert(a, [o for o in dev if o.host == a.host], weights) for a in dev]
    db = sqlite3.connect(ctx.paths.warden_db)
    with db:  # loading the test alert at all would raise
        db.execute("UPDATE alerts SET payload = '{' WHERE alert_id = 't1'")
    db.close()
    seen: list[Alert] = []
    score = runner.score_alert

    def spy(alert: Alert, neighbours: Sequence[Alert], given: Any) -> Any:
        seen.extend([alert, *neighbours])
        return score(alert, neighbours, given)

    def never(_store: EventStore) -> list[Alert]:
        raise AssertionError("the whole store was read at once")

    monkeypatch.setattr(runner, "score_alert", spy)
    monkeypatch.setattr(EventStore, "load_alerts", never)
    report = run_method(ctx, manifest, method="rule", split="dev")
    assert [r.score for r in report.results] == [risk.score for risk in expected]
    assert len({risk.score for risk in expected}) > 2  # neighbours matter here
    assert seen
    assert all(a.trigger_event_ids == [] and a.context_event_ids == [] for a in seen)


# --- the V6.2 samples -------------------------------------------------------------------------


def ids(report: Any) -> list[str]:
    return [item.alert_id for item in report.items]


def test_a_sample_keeps_every_attack_alert_and_seeded_others(tmp_path: Path, fake: Fake) -> None:
    ctx, manifest = make(tmp_path, "ait_santos", many("test_ood"))
    attacks = {i.alert_id for i in manifest.items if i.label == "attack"}
    assert len(attacks) == 4
    first = run_method(ctx, manifest, method="agents", split="test_ood", others=2)
    assert attacks <= set(ids(first))
    assert len(ids(first)) == 6
    assert ids(first) == sorted(ids(first))
    again = run_method(ctx, manifest, method="agents", split="test_ood", others=2, force_rerun=True)
    assert ids(again) == ids(first)
    assert "sample: every attack alert (4) and 2 of the 6 others, seed 0" in format_report(first)
    drawn = {
        tuple(
            runner._select(manifest, "test_ood", None, seed, others=2)[i].alert_id for i in range(6)
        )
        for seed in range(6)
    }
    assert len(drawn) > 1
    assert len(runner._select(manifest, "test_ood", None, 0, others=100)) == 10
    assert {i.alert_id for i in runner._select(manifest, "test_ood", None, 0, others=0)} == attacks


def test_a_sample_can_keep_the_break_in_alerts_only(tmp_path: Path, fake: Fake) -> None:
    ctx, manifest = make(tmp_path, "real_web", many("test_real"))
    steps = [["add_vhost_1", "make_files_1"], ["password_change"], ["delete_vhost_2"]]
    items = [
        item.model_copy(
            update={
                "group": "organization-y",
                "label": "attack",
                # password guessing is an attack, but no step of the break-in
                "attack_steps": steps[n] if n < 3 else ["bruteforce_login_web"],
            }
        )
        for n, item in enumerate(manifest.items)
    ]
    changed = manifest.model_copy(update={"items": items})
    kept = {item.alert_id for item in items[:3]}
    report = run_method(
        ctx, changed, method="agents", split="test_real", others=2, intrusion_only=True
    )
    assert kept <= set(ids(report))
    assert len(ids(report)) == 5
    assert (
        "sample: every attack alert on an intrusion step (3) and 2 of the 7 others, seed 0"
        in format_report(report)
    )


@pytest.mark.parametrize(
    "options",
    [
        {"others": 2, "limit": 3},
        {"others": -1},
        {"intrusion_only": True},
        {"others": 2, "intrusion_only": True},
    ],
)
def test_bad_sample_options_are_refused(
    tmp_path: Path, fake: Fake, options: dict[str, Any]
) -> None:
    ctx, manifest = make(tmp_path, "ait_santos", many("test_ood"))
    with pytest.raises(RunError):
        run_method(ctx, manifest, method="agents", split="test_ood", **options)
    assert fake.asked == []
    assert not (ctx.paths.bench_dir / "test_runs.jsonl").exists()


def test_cli_takes_the_sample_options(
    tmp_data_dir: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cli_suite(tmp_data_dir, tmp_path, monkeypatch, "ait_santos", many("test_ood"))
    code, output = invoke(
        "--suite", "ait_santos", "--method", "rule", "--split", "test_ood",
        "--attacks-plus", "1", "--sample-seed", "3",
    )  # fmt: skip
    assert code == 0, output
    assert "sample: every attack alert (4) and 1 of the 6 others, seed 3" in output


# --- fit-fusion and hybrid on generated, trained suites (V5.2, V5.4) -------------------------


def fusion_rows(
    ctx: BenchContext, split: str, probabilities: Sequence[float]
) -> tuple[list[Any], list[str], list[str], list[str]]:
    """The rows fit-fusion should build without agents, built the long way."""
    inputs, labels, groups = split_inputs(ctx.suite, split)  # type: ignore[arg-type]
    rows = [
        signal_row(
            alert.alert_id,
            risk=None if ctx.suite == "real_alerts" else inputs.risk[alert.alert_id].score,
            ml_probability=p,
            opinion=None,
        )
        for alert, p in zip(inputs.alerts, probabilities, strict=True)
    ]
    return rows, labels, groups, [alert.alert_id for alert in inputs.alerts]


def test_fit_fusion_and_hybrid_on_windows(tmp_data_dir: Path, tmp_path: Path) -> None:
    root = trained_windows(tmp_data_dir)  # its test alerts cannot even be loaded
    ctx = context_of(tmp_data_dir, tmp_path, "windows")
    manifest = load_manifest(ctx.paths.bench_manifest_file)
    found = runner.fit_fusion(ctx, manifest)
    assert fr.load(root / "ml" / fr.FUSION_NAME) == found
    assert (found.suite, found.uses_risk) == ("windows", True)
    assert (found.agents.coverage, found.agents.mode) == ("none", None)

    oof, _ = stored_oof(root, None)
    rows, labels, groups, dev_ids = fusion_rows(ctx, "dev", oof)  # out of fold on dev
    stacker = fit_stacker(rows, labels, groups)  # type: ignore[arg-type]
    assert found.stacker == stacker
    expected = cross_fit_scores(rows, labels, groups)  # type: ignore[arg-type]
    assert found.dev_scores == pytest.approx(dict(zip(dev_ids, expected, strict=True)))
    inputs, _, _ = split_inputs("windows", "calibration")
    final = final_scores(root, "windows", None, inputs)
    rows, labels, groups, _ = fusion_rows(ctx, "calibration", final)
    scores = [attack_score(stacker, row) for row in rows]
    assert found.thresholds == fit_thresholds(scores, labels)  # type: ignore[arg-type]
    assert found.thresholds.lower is None  # too few calibration attacks
    assert all(count.auto_close == 0 for count in found.calibration_counts.values())

    report = run_on(ctx, "hybrid", "calibration")
    assert [r.score for r in report.results] == pytest.approx(scores)
    assert "benign" not in {r.prediction for r in report.results}
    dev = run_on(ctx, "hybrid")
    assert {r.alert_id: r.score for r in dev.results} == pytest.approx(found.dev_scores)


def test_fit_fusion_takes_partial_agent_results_and_refuses_test_results(
    tmp_data_dir: Path, tmp_path: Path
) -> None:
    root = trained_windows(tmp_data_dir)
    ctx = context_of(tmp_data_dir, tmp_path, "windows")
    manifest = load_manifest(ctx.paths.bench_manifest_file)
    path = results_path(ctx, method="agents", mode="informed", split="dev")

    def stored(item: BenchV2Item, split: str) -> None:
        row = result(ctx, item, "informed").model_copy(
            update={"split": split, "opinion": "benign", "errors": []}
        )
        runner._write_results(path, {item.alert_id: row})

    dev = next(i for i in manifest.items if i.split == "dev")
    held = next(i for i in manifest.items if i.split == "test")
    stored(dev, "dev")
    found = runner.fit_fusion(ctx, manifest)
    assert (found.agents.coverage, found.agents.mode) == ("partial", "informed")
    assert (found.agents.dev_opinions, found.agents.calibration_opinions) == (1, 0)

    (root / "ml" / fr.FUSION_NAME).unlink()
    for item, split in ((held, "test"), (held, "dev"), (dev, "test")):
        stored(item, split)
        with pytest.raises(RunError):
            runner.fit_fusion(ctx, manifest)
        assert not (root / "ml" / fr.FUSION_NAME).exists()


@pytest.mark.parametrize("suite", ["ait_rm", "ait_santos", "real_web"])
def test_fusion_is_fitted_for_the_training_suites_only(tmp_path: Path, suite: Suite) -> None:
    ctx, manifest = make(tmp_path, suite, DEV_ROWS)
    with pytest.raises(RunError, match="real_alerts and windows"):
        runner.fit_fusion(ctx, manifest)


def test_cli_fit_fusion_on_real_alerts(
    tmp_data_dir: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    trained_real_alerts(tmp_data_dir)
    context_of(tmp_data_dir, tmp_path, "real_alerts")  # its config
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "warden"\n', encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    reset_caches()
    done = CliRunner().invoke(app, ["bench", "fit-fusion", "--suite", "real_alerts"])
    assert done.exit_code == 0, done.output
    assert "no agent results" in done.output
    assert "calibration" in done.output
    found = fr.load(tmp_data_dir.resolve() / "bench_v2" / "real_alerts" / "ml" / fr.FUSION_NAME)
    assert found.uses_risk is False
    refused = CliRunner().invoke(app, ["bench", "fit-fusion", "--suite", "ait_rm"])
    assert refused.exit_code == 1
