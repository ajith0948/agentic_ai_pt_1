"""The ``dev`` ablations of the v2 report (FR-EV2-04), on generated alerts only."""

from __future__ import annotations

import hashlib
import shutil
import sqlite3
from collections.abc import Iterator, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from warden.eval.bench_builder import alert_sha256
from warden.eval.bench_v2 import ablation_runs
from warden.eval.bench_v2.ablation_runs import (
    AblationError,
    ablation_path,
    read_ablations,
    run_no_typed_facts,
    write_ablation,
)
from warden.eval.bench_v2.context import bench_context
from warden.ingest.event_store import EventStore
from warden.ml import alert_model as am
from warden.ml import training_data as td
from warden.models.alerts import Alert
from warden.models.bench_v2 import BenchV2Item, BenchV2Manifest, SourceFile
from warden.models.events import FieldValue, NormalizedEvent, Tier
from warden.models.measured import AblationPrediction, AblationRun
from warden.paths import WardenPaths, reset_caches

REPO = Path(__file__).resolve().parents[2]
SPLITS = {"dev": (0, 72), "calibration": (100, 36), "test": (200, 6)}


def _manifest(root: Path, items: list[BenchV2Item], suite: str = "windows") -> None:
    manifest = BenchV2Manifest(
        version=2,
        suite=suite,
        generator_seed=1,
        created_at="2026-11-11T00:00:00Z",
        source_sha256={},
        excluded_ambiguous=0,
        items=items,
    )
    (root / "bench").mkdir(parents=True, exist_ok=True)
    (root / "bench" / "manifest.json").write_text(manifest.model_dump_json(), encoding="utf-8")


def _item(suite: str, alert: Alert, label: str, group: str, split: str) -> BenchV2Item:
    return BenchV2Item.model_validate(
        {
            "alert_id": alert.alert_id,
            "suite": suite,
            "family": "execution",
            "label": label,
            "attack_steps": [],
            "group": group,
            "split": split,
            "sha256": alert_sha256(alert),
        }
    )


def _suite(data: Path, suite: str = "windows") -> Path:
    """A generated training suite. Its test alerts cannot be parsed: reading one raises."""
    root = data / "bench_v2" / suite
    events, alerts, items = [], [], []
    sources: dict[str, SourceFile] = {}
    for split, (start, count) in SPLITS.items():
        for number in range(start, start + count):
            attack = number % 3 == 0
            group = f"{split}-{'a' if attack else 'b'}-{number % (8 if attack else 4)}"
            source_file = f"{group}/log.evtx"
            sources[source_file] = SourceFile(
                source_file=source_file,
                archive=group,
                label="attack" if attack else "benign",
                attack_steps=[],
                split=split,
                events=1,
            )
            raw = f"{source_file}:{number}".encode()
            image = "powershell.exe" if attack else "cmd.exe"
            fields = {
                "EventData.Image": f"C:\\Windows\\System32\\{image}",
                "EventData.CommandLine": f"powershell -enc QWxh{number}"
                if attack
                else "cmd /c dir",
            }
            event = NormalizedEvent(
                event_id=f"{source_file}:{number}",
                source="evtx",
                source_file=source_file,
                source_sha256="0" * 64,
                raw=raw,
                raw_sha256=hashlib.sha256(raw).hexdigest(),
                ts=datetime(2031, 1, 1, tzinfo=UTC) + timedelta(minutes=number),
                host="box",
                channel="Security",
                event_code="4688",
                fields={
                    path: FieldValue(handle="$F0", path=path, value=value, tier=Tier.T2)
                    for path, value in fields.items()
                },
            )
            alert = Alert(
                alert_id=f"w{number:04d}",
                rule_id="r",
                rule_title="title",
                rule_level="medium",
                rule_tags=["attack.execution"],
                family="execution",
                host=event.host,
                first_seen=event.ts,
                last_seen=event.ts,
                trigger_event_ids=[event.event_id],
                context_event_ids=[],
            )
            events.append(event)
            alerts.append(alert)
            items.append(_item(suite, alert, "attack" if attack else "benign", group, split))
    store = EventStore(root / "warden.sqlite")
    store.insert_events(events)
    store.store_alerts(alerts)
    _manifest(root, items, suite)
    (root / "bench" / "source_files.jsonl").write_text(
        "".join(row.model_dump_json() + "\n" for row in sources.values()), encoding="utf-8"
    )
    db = sqlite3.connect(root / "warden.sqlite")
    with db:
        for item in items:
            if item.split == "test":
                db.execute("UPDATE alerts SET payload = '{' WHERE alert_id = ?", (item.alert_id,))
    db.close()
    return root


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[WardenPaths]:
    """A project in ``tmp_path``, so that nothing is written under the real ``reports/``."""
    (tmp_path / "pyproject.toml").write_text('name = "warden"\n', encoding="utf-8")
    shutil.copytree(REPO / "config", tmp_path / "config")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("WARDEN_DATA_DIR", str(tmp_path / "data"))
    reset_caches()
    root = tmp_path.resolve()
    yield WardenPaths(root=root, data=root / "data", approver_key_dir=root / "keys")
    reset_caches()


def _run(**changes: Any) -> AblationRun:
    values: dict[str, Any] = {
        "name": "no challenger",
        "suite": "windows",
        "method": "agents",
        "mode": "informed",
        "split": "dev",
        "rows": [AblationPrediction(alert_id="d1", full="attack", ablated=None)],
    }
    return AblationRun(**values | changes)


def _two_alerts(paths: WardenPaths) -> None:
    items = [
        BenchV2Item(
            alert_id=alert_id,
            suite="windows",
            family="execution",
            label="attack",
            attack_steps=[],
            group=alert_id,
            split=split,
            sha256="0" * 64,
        )
        for alert_id, split in (("d1", "dev"), ("t1", "test"))
    ]
    _manifest(paths.bench_v2_root / "windows", items)


@pytest.mark.parametrize("split", ["test", "test_ood", "test_real", "calibration"])
def test_an_ablation_is_of_dev_only(split: str) -> None:
    with pytest.raises(ValidationError):
        _run(split=split)


@pytest.mark.parametrize(
    "changes",
    [
        {"suite": "real_web"},
        {"rows": []},
        {"mode": None},
        {"method": "ml", "mode": None},  # "no challenger" is not a matter for the model
        {"name": "no typed facts", "method": "ml"},  # ml takes no mode
        {"name": "no ML evidence", "mode": "blind"},  # the full arm is the informed one
        {"rows": [AblationPrediction(alert_id="d1", full=None, ablated=None)] * 2},
    ],
)
def test_an_ablation_that_makes_no_sense_is_refused(changes: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        _run(**changes)


def test_write_then_read(project: WardenPaths) -> None:
    _two_alerts(project)

    path = write_ablation(project, _run())

    assert path == ablation_path(project, "windows", "no challenger", "agents")
    assert path.relative_to(project.runs_dir).as_posix() == (
        "bench_v2/windows/ablations/no_challenger/agents/dev/ablation.json"
    )
    assert read_ablations(project) == [_run()]


@pytest.mark.parametrize("alert_id", ["t1", "stranger"])
def test_only_dev_alerts_can_be_written(project: WardenPaths, alert_id: str) -> None:
    _two_alerts(project)
    run = _run(rows=[AblationPrediction(alert_id=alert_id, full="attack", ablated="benign")])

    with pytest.raises(AblationError, match="dev"):
        write_ablation(project, run)
    assert read_ablations(project) == []


@pytest.mark.parametrize("fault", ["junk", "test split", "wrong place"])
def test_a_doubtful_file_is_refused(project: WardenPaths, fault: str) -> None:
    path = ablation_path(project, "windows", "no challenger", "agents")
    path.parent.mkdir(parents=True)
    text = _run().model_dump_json()
    if fault == "junk":
        text = "{ SECRET-LOG-TEXT"
    elif fault == "test split":
        text = text.replace('"dev"', '"test"')
    else:
        text = text.replace('"windows"', '"real_alerts"')
    path.write_text(text, encoding="utf-8")

    with pytest.raises(AblationError) as caught:
        read_ablations(project)
    assert "SECRET" not in str(caught.value)


@pytest.mark.parametrize("suite", ["windows", "real_alerts"])
def test_no_typed_facts_compares_the_model_with_and_without_them(
    project: WardenPaths, monkeypatch: pytest.MonkeyPatch, suite: str
) -> None:
    _suite(project.data, suite)
    with bench_context(suite) as ctx:
        for kind in ("logreg", "hgb"):
            td.train_suite(ctx, kind=kind)
    frames: list[list[str]] = []
    validate = am.cross_validate_grouped

    def spy(frame: Any, *args: Any, **kwargs: Any) -> Any:
        frames.append(list(frame.columns))
        return validate(frame, *args, **kwargs)

    def everything(store: EventStore) -> list[Alert]:
        raise AssertionError("load_alerts reads the test alerts too")

    learned_from: list[set[str]] = []
    learn = ablation_runs.train_novelty

    def spy_novelty(events: Sequence[NormalizedEvent], **kwargs: Any) -> Any:
        learned_from.append({event.event_id for event in events})
        return learn(events, **kwargs)

    monkeypatch.setattr(ablation_runs, "train_novelty", spy_novelty)
    monkeypatch.setattr(am, "cross_validate_grouped", spy)
    monkeypatch.setattr(EventStore, "load_alerts", everything)

    path = run_no_typed_facts(suite)

    # Per-fold novelty exactly where the model reads it, from benign dev events only.
    has_novelty = suite == "real_alerts"
    assert ("novelty_max" in frames[0]) is has_novelty
    assert bool(learned_from) is has_novelty
    benign = {f"dev-b-{n % 4}/log.evtx:{n}" for n in range(SPLITS["dev"][1]) if n % 3}
    assert all(seen <= benign for seen in learned_from)
    full, ablated = frames
    assert any("=" in name for name in full)
    assert not any("=" in name for name in ablated)
    assert [name for name in full if "=" not in name] == ablated
    [run] = read_ablations(project)
    assert path == ablation_path(project, run.suite, "no typed facts", "ml")
    assert run.suite == suite
    assert (run.name, run.method, run.mode, run.split) == ("no typed facts", "ml", None, "dev")
    assert sorted(row.alert_id for row in run.rows) == [f"w{n:04d}" for n in range(72)]
    assert any(row.full is not None for row in run.rows)


@pytest.mark.parametrize("suite", ["real_web", "ait_rm", "ait_santos", "nothing"])
def test_the_model_ablation_runs_on_the_training_suites_only(
    project: WardenPaths, suite: str
) -> None:
    with pytest.raises(AblationError, match="training suite"):
        run_no_typed_facts(suite)


def test_the_model_ablation_needs_a_trained_model(project: WardenPaths) -> None:
    _suite(project.data)

    with pytest.raises(AblationError):
        run_no_typed_facts("windows")
    assert read_ablations(project) == []


def test_the_module_reads_no_split_but_dev(project: WardenPaths) -> None:
    calls: Sequence[str] = [
        line
        for line in (REPO / "src/warden/eval/bench_v2/ablation_runs.py")
        .read_text(encoding="utf-8")
        .splitlines()
        if "load_split(" in line
    ]
    assert calls
    assert all('"dev"' in line for line in calls)
