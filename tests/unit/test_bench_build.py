"""Building the AIT suites: ingest, label and detect inside the suite root (TASKS V1.4)."""

from __future__ import annotations

import json
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

import pytest
from typer.testing import CliRunner

from warden.cli import app
from warden.eval.bench_v2 import build
from warden.eval.bench_v2.build import BuildError, detect_suite, ingest_suite, label_suite
from warden.eval.bench_v2.context import BenchContext, bench_context
from warden.eval.bench_v2.sources import load_bench_config
from warden.ingest.event_store import EventStore
from warden.models.alerts import Alert
from warden.models.bench_v2 import BenchV2Config, EventLine
from warden.paths import get_paths, reset_caches

ACCESS = "gather/intranet_server/logs/apache2/intranet.example-access.log.1"
AUTH = "gather/intranet_server/logs/auth.log"
ACCESS_LABELS = "labels/intranet_server/logs/apache2/intranet.example-access.log.1"
AUTH_LABELS = "labels/intranet_server/logs/auth.log"


def _access(second: int) -> str:
    return (
        f'10.0.0.9 - - [24/Jan/2022:03:57:{second:02d} +0000] "GET /a{second} HTTP/1.1" 404 10 '
        '"-" "curl"'
    )


def _sshd(second: int) -> str:
    return (
        f"Jan 24 03:57:{second:02d} intranet sshd[10]: "
        "Failed password for root from 10.0.0.9 port 5000 ssh2"
    )


def _put(root: Path, name: str, *lines: str) -> None:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes("".join(f"{line}\n" for line in lines).encode("utf-8"))


def _label(line: int) -> str:
    return json.dumps({"line": line, "labels": ["dirb"], "rules": {}})


@pytest.fixture(autouse=True)
def _data_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("WARDEN_DATA_DIR", str(tmp_path / "data"))
    reset_caches()
    yield
    reset_caches()


@pytest.fixture
def config() -> BenchV2Config:
    return load_bench_config(get_paths().config / "bench_v2.yaml")


@pytest.fixture
def extracted() -> Path:
    root = get_paths().bench_v2_root / "ait_rm" / "extracted"
    _put(root, "dataset.yaml", "start: '2022-01-21T00:00:00'", "end: '2022-01-25T00:00:00'")
    _put(root, ACCESS, _access(1), "not an access line", _access(3))
    # The same file name under another host.
    _put(root, "gather/webserver/logs/apache2/intranet.example-access.log.1", _access(1))
    _put(root, "gather/webserver/logs/apache2/access.log")
    _put(root, AUTH, _sshd(1), "Jan 24 03:57:02 intranet kernel: nothing", _sshd(3))
    _put(root, "gather/webserver/logs/auth.log", _sshd(1))
    _put(root, ACCESS_LABELS, _label(1), _label(3))
    _put(root, AUTH_LABELS, _label(1), _label(2))
    return root


def _lines(ctx: BenchContext) -> list[EventLine]:
    text = (ctx.paths.bench_dir / "event_lines.jsonl").read_text(encoding="utf-8")
    return [EventLine.model_validate_json(line) for line in text.splitlines()]


def _snapshot(root: Path, skip: Path) -> dict[Path, bytes]:
    return {p: p.read_bytes() for p in root.rglob("*") if p.is_file() and skip not in p.parents}


def test_ingest_writes_one_row_per_event(config: BenchV2Config, extracted: Path) -> None:
    with bench_context("ait_rm") as ctx:
        ingest_suite(ctx, config)
        rows = _lines(ctx)
        store = EventStore(ctx.paths.warden_db)
        assert store.count() == len(rows) == 6
        stored = {e.event_id: e for e in store.get_events([row.event_id for row in rows])}
    assert set(stored) == {row.event_id for row in rows}
    assert all(stored[row.event_id].source_file == row.source_file for row in rows)
    assert {(r.source_file, r.line_no) for r in rows} >= {(ACCESS, 1), (ACCESS, 3), (AUTH, 3)}
    assert {e.host for e in stored.values()} == {"intranet_server", "webserver"}
    assert {e.ts.year for e in stored.values()} == {2022}


def test_same_basename_under_two_hosts_does_not_collide(
    config: BenchV2Config, extracted: Path
) -> None:
    with bench_context("ait_rm") as ctx:
        ingest_suite(ctx, config)
        rows = [r for r in _lines(ctx) if r.source_file.endswith("example-access.log.1")]
    first = [r for r in rows if r.line_no == 1]
    assert len({r.source_file for r in first}) == 2
    assert len({r.event_id for r in first}) == 2


def test_parse_table_counts_each_file(config: BenchV2Config, extracted: Path) -> None:
    with bench_context("ait_rm") as ctx:
        table = {row.source_file: row for row in ingest_suite(ctx, config)}
    assert len(table) == 5
    access = table[ACCESS]
    assert (access.lines, access.records, access.malformed, access.skipped) == (3, 2, 1, 0)
    assert access.parse_rate == pytest.approx(2 / 3)
    assert table[AUTH].skipped == 1
    empty = table["gather/webserver/logs/apache2/access.log"]
    assert (empty.lines, empty.parse_rate) == (0, None)


def test_no_file_outside_the_suite_root_changes(
    tmp_path: Path, config: BenchV2Config, extracted: Path
) -> None:
    suite_root = get_paths().bench_v2_root / "ait_rm"
    (tmp_path / "data" / "warden.sqlite").write_bytes(b"live")
    before = _snapshot(tmp_path, suite_root)
    with bench_context("ait_rm") as ctx:
        ingest_suite(ctx, config)
        label_suite(ctx, config)
        detect_suite(ctx)
    assert _snapshot(tmp_path, suite_root) == before


def test_running_twice_does_not_duplicate(config: BenchV2Config, extracted: Path) -> None:
    with bench_context("ait_rm") as ctx:
        ingest_suite(ctx, config)
        first = (ctx.paths.bench_dir / "event_lines.jsonl").read_bytes()
        assert label_suite(ctx, config) == label_suite(ctx, config)
        detect_suite(ctx)
        ingest_suite(ctx, config)
        detect_suite(ctx)
        store = EventStore(ctx.paths.warden_db)
        assert store.count() == 6
        assert (ctx.paths.bench_dir / "event_lines.jsonl").read_bytes() == first
        assert len(store.load_alerts()) == len(detect_suite(ctx).alerts)


def test_interrupted_ingest_leaves_no_complete_looking_file(
    config: BenchV2Config, extracted: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = build.normalise_records
    calls = []

    def fail_second(*args: object, **kwargs: object) -> object:
        calls.append(1)
        if len(calls) == 2:
            raise KeyboardInterrupt
        return real(*args, **kwargs)  # type: ignore[arg-type]

    with bench_context("ait_rm") as ctx:
        ingest_suite(ctx, config)
        label_suite(ctx, config)
        monkeypatch.setattr(build, "normalise_records", fail_second)
        with pytest.raises(KeyboardInterrupt):
            ingest_suite(ctx, config)
        assert not (ctx.paths.bench_dir / "event_lines.jsonl").exists()
        assert not (ctx.paths.bench_dir / "event_labels.jsonl").exists()
        with pytest.raises(BuildError):
            label_suite(ctx, config)
        with pytest.raises(BuildError):
            detect_suite(ctx)


def test_detect_removes_alerts_the_current_rules_no_longer_raise(
    config: BenchV2Config, extracted: Path
) -> None:
    """V1.5 changes rules and detects again: an old alert must not stay in the counts."""
    with bench_context("ait_rm") as ctx:
        ingest_suite(ctx, config)
        store = EventStore(ctx.paths.warden_db)
        when = datetime(2022, 1, 24, tzinfo=UTC)
        stale = Alert(
            alert_id="stale",
            rule_id="WARDEN-CUSTOM-REMOVED",
            rule_title="a rule that no longer exists",
            rule_level="low",
            rule_tags=[],
            family="web_attack",
            host="intranet_server",
            first_seen=when,
            last_seen=when,
            trigger_event_ids=[_lines(ctx)[0].event_id],
            context_event_ids=[],
        )
        store.store_alerts([stale])
        run = detect_suite(ctx)
        assert {a.alert_id for a in store.load_alerts()} == {a.alert_id for a in run.alerts}


def test_detect_refuses_a_store_that_differs_from_event_lines(
    config: BenchV2Config, extracted: Path
) -> None:
    with bench_context("ait_rm") as ctx:
        ingest_suite(ctx, config)
        path = ctx.paths.bench_dir / "event_lines.jsonl"
        path.write_bytes(b"".join(path.read_bytes().splitlines(keepends=True)[:-1]))
        with pytest.raises(BuildError):
            detect_suite(ctx)


def test_label_reports_counts_and_lines_without_events(
    config: BenchV2Config, extracted: Path
) -> None:
    per_file: dict[str, int] = {}
    no_event: dict[str, int] = {}
    with bench_context("ait_rm") as ctx:
        ingest_suite(ctx, config)
        total = label_suite(ctx, config, per_file=per_file, no_event=no_event)
    assert total == 3
    assert per_file == {ACCESS: 2, AUTH: 1}
    assert no_event == {AUTH: 1}


@pytest.mark.parametrize("missing", [ACCESS_LABELS, AUTH_LABELS])
def test_label_requires_both_label_files(
    config: BenchV2Config, extracted: Path, missing: str
) -> None:
    with bench_context("ait_rm") as ctx:
        ingest_suite(ctx, config)
        label_suite(ctx, config)
        (extracted / missing).unlink()
        with pytest.raises(BuildError):
            label_suite(ctx, config)
        assert not (ctx.paths.bench_dir / "event_labels.jsonl").exists()


def test_ingest_refuses_a_missing_extraction(config: BenchV2Config) -> None:
    with bench_context("ait_rm") as ctx, pytest.raises(BuildError):
        ingest_suite(ctx, config)


def test_cli_ingest_label_detect(extracted: Path) -> None:
    runner = CliRunner()
    ingest = runner.invoke(app, ["bench", "ingest", "--suite", "ait_rm"])
    assert ingest.exit_code == 0, ingest.output
    assert ACCESS in ingest.output
    assert "access lines: 4" in ingest.output
    label = runner.invoke(app, ["bench", "label", "--suite", "ait_rm"])
    assert label.exit_code == 0, label.output
    assert "labelled access events: 2" in label.output
    assert "labelled auth.log events: 1" in label.output
    detect = runner.invoke(app, ["bench", "detect", "--suite", "ait_rm"])
    assert detect.exit_code == 0, detect.output
    assert "alerts" in detect.output


def test_cli_label_before_ingest_fails(extracted: Path) -> None:
    result = CliRunner().invoke(app, ["bench", "label", "--suite", "ait_rm"])
    assert result.exit_code == 1
