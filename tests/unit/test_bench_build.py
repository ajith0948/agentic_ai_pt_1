"""Building the AIT suites: ingest, label and detect inside the suite root (TASKS V1.4)."""

from __future__ import annotations

import gzip
import hashlib
import json
import zipfile
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

import pytest
from pydantic import ValidationError
from typer.testing import CliRunner

from warden.cli import app
from warden.eval.bench_v2 import build
from warden.eval.bench_v2.build import BuildError, detect_suite, ingest_suite, label_suite
from warden.eval.bench_v2.context import BenchContext, bench_context
from warden.eval.bench_v2.sources import extract_members, load_bench_config
from warden.ingest.event_store import EventStore
from warden.ingest.loaders.evtx_loader import EvtxStats
from warden.ingest.records import LoadResult, RawRecord
from warden.models.alerts import Alert
from warden.models.bench_v2 import BenchV2Config, EventLine, SourceFile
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


# --- windows suite (TASKS V1.6). EVTX parsing is replaced: these tests are about labels. ---

SYSMON = "Microsoft-Windows-Sysmon/Operational"
SYSMON_FILE = "Microsoft-Windows-Sysmon%4Operational.evtx"
RULE_ID = "271de298-cc0e-4842-acd8-079a0a99ea65"


def _zip(raw: Path, name: str, members: dict[str, str]) -> dict[str, object]:
    raw.mkdir(parents=True, exist_ok=True)
    path = raw / f"{name}.zip"
    with zipfile.ZipFile(path, "w") as archive:
        for member, text in members.items():
            archive.writestr(member, text)
    return {
        "name": name,
        "suite": "windows",
        "url": "https://example.invalid/a",
        "local": path.name,
        "size_bytes": path.stat().st_size,
        "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "licence": "test",
    }


def _windows_config(
    roles: tuple[str, str, str] = ("attack", "attack", "benign"),
    attack_cap: int | None = None,
) -> BenchV2Config:
    raw = get_paths().raw
    rule = f"id: {RULE_ID}\ntags:\n  - attack.execution\n  - attack.t1059.001\n"
    sigma = _zip(
        raw,
        "sigma",
        {f"s/regression_data/r/{RULE_ID}.evtx": "x", "s/rules/r.yml": rule},
    )
    samples = _zip(raw, "samples", {"e/Execution/a.evtx": "x", "e/root.evtx": "x"})
    machine = _zip(raw, "machine", {f"m/{SYSMON_FILE}": "x", "m/Other.evtx": "x"})
    members: list[list[dict[str, object]]] = [
        [
            {
                "glob": "*/regression_data/**/*.evtx",
                "dev_share": 0.7,
                "attack_steps": "sigma_rule_tags",
            }
        ],
        [{"glob": "*/**/*.evtx", "split": "test", "attack_steps": "tactic_folder"}],
        [{"glob": "*/*.evtx", "split": "dev", "max_records": 100_000}],
    ]
    if attack_cap is not None:
        members[1][0]["max_records"] = attack_cap
    archives = [
        source | {"role": role, "members": [{"loader": "evtx", **m} for m in rules]}
        for source, role, rules in zip((sigma, samples, machine), roles, members, strict=True)
    ]
    return BenchV2Config.model_validate({"seed": 1, "archives": archives})


def _fake_evtx(path: Path) -> LoadResult:
    """One Sysmon record and one record of a channel no rule reads."""
    records = [
        RawRecord(
            source="evtx",
            source_file=path.name,
            index=index,
            raw=b"<Event/>",
            ts=datetime(2022, 1, 24, tzinfo=UTC),
            host="pc",
            channel=channel,
            event_code="1",
            fields={},
        )
        for index, channel in enumerate((SYSMON, "System"))
    ]
    return LoadResult(records=records, malformed=0, skipped=0)


def _fake_batches(
    path: Path, *, max_records: int | None, stats: EvtxStats, **_: object
) -> Iterator[LoadResult]:
    """Two batches of one record each. A capped read reports that it took half the chunks."""
    stats.chunks_total, stats.chunks_taken = (4, 2) if max_records else (1, 1)
    stats.records_total, stats.records_taken = (4, 2) if max_records else (2, 2)
    for record in _fake_evtx(path).records:
        yield LoadResult(records=[record], malformed=0, skipped=0)


@pytest.fixture
def windows(monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(build, "iter_evtx_batches", _fake_batches)
    root = get_paths().bench_v2_root / "windows" / "extracted"
    for name in (
        f"sigma/s/regression_data/r/{RULE_ID}.evtx",
        "samples/e/Execution/a.evtx",
        "samples/e/root.evtx",
        f"machine/m/{SYSMON_FILE}",
    ):
        _put(root, name, "x")
    return root


def _sources(ctx: BenchContext) -> dict[str, SourceFile]:
    text = (ctx.paths.bench_dir / "source_files.jsonl").read_text(encoding="utf-8")
    rows = [SourceFile.model_validate_json(line) for line in text.splitlines()]
    return {row.source_file: row for row in rows}


def test_windows_ingest_records_role_steps_and_split(windows: Path) -> None:
    config = _windows_config()
    with bench_context("windows") as ctx:
        ingest_suite(ctx, config)
        rows = _sources(ctx)
        assert EventStore(ctx.paths.warden_db).count() == 4
    sigma = rows[f"sigma/s/regression_data/r/{RULE_ID}.evtx"]
    assert (sigma.label, sigma.attack_steps) == ("attack", ["T1059.001"])
    assert sigma.split in ("dev", "calibration")
    sample = rows["samples/e/Execution/a.evtx"]
    assert (sample.label, sample.attack_steps, sample.split) == ("attack", ["Execution"], "test")
    assert rows["samples/e/root.evtx"].attack_steps == []
    benign = rows[f"machine/m/{SYSMON_FILE}"]
    assert (benign.label, benign.attack_steps, benign.split) == ("benign", [], "dev")
    # The benign file of a channel no rule reads is never opened.
    assert "machine/m/Other.evtx" not in rows
    assert all(row.events == 1 for row in rows.values())


@pytest.mark.parametrize("roles", [("mixed", "attack", "benign"), ("attack", "attack", "mixed")])
def test_windows_ingest_refuses_an_archive_without_a_label(
    windows: Path, roles: tuple[str, str, str]
) -> None:
    config = _windows_config(roles)
    with bench_context("windows") as ctx, pytest.raises(BuildError, match="role"):
        ingest_suite(ctx, config)


def test_windows_ingest_records_what_was_read_of_each_file(windows: Path) -> None:
    config = _windows_config()
    with bench_context("windows") as ctx:
        ingest_suite(ctx, config)
        rows = _sources(ctx)
    capped = rows[f"machine/m/{SYSMON_FILE}"]
    assert (capped.chunks_taken, capped.chunks_total) == (2, 4)
    assert (capped.records_taken, capped.records_total) == (2, 4)
    whole = rows["samples/e/root.evtx"]
    assert (whole.chunks_taken, whole.chunks_total) == (1, 1)


def test_windows_ingest_refuses_to_cap_an_attack_archive(windows: Path) -> None:
    config = _windows_config(attack_cap=100_000)
    with bench_context("windows") as ctx, pytest.raises(BuildError, match="cap"):
        ingest_suite(ctx, config)


def test_a_missing_role_is_invalid_config() -> None:
    source = _windows_config().archives[2].model_dump()
    del source["role"]
    with pytest.raises(ValidationError):
        BenchV2Config.model_validate({"seed": 1, "archives": [source]})


def test_windows_ingest_refuses_a_file_that_vanished(windows: Path) -> None:
    """An antivirus quarantine must not silently shrink the suite."""
    (windows / "samples/e/root.evtx").unlink()
    config = _windows_config()
    with bench_context("windows") as ctx, pytest.raises(BuildError, match="missing after"):
        ingest_suite(ctx, config)


def _source_row(name: str, label: str, split: str) -> SourceFile:
    return SourceFile.model_validate(
        {
            "source_file": name,
            "archive": name.split("/")[0],
            "label": label,
            "attack_steps": ["T1"] if label == "attack" else [],
            "split": split,
            "events": 1,
        }
    )


def test_alert_labels_follow_the_source_role() -> None:
    sources = {
        "a/x": _source_row("a/x", "attack", "test"),
        "b/y": _source_row("b/y", "benign", "test"),
        "b/z": _source_row("b/z", "benign", "dev"),
    }
    when = datetime(2022, 1, 24, tzinfo=UTC)

    def alert(trigger: str, *context: str) -> Alert:
        return Alert(
            alert_id=trigger + "".join(context),
            rule_id="r",
            rule_title="t",
            rule_level="low",
            rule_tags=[],
            family="persistence",
            host="pc",
            first_seen=when,
            last_seen=when,
            trigger_event_ids=[trigger],
            context_event_ids=list(context),
        )

    attack, benign, ambiguous, crossed = build.label_alerts(
        [alert("a/x:0"), alert("b/y:0"), alert("b/y:1", "a/x:1"), alert("b/y:2", "b/z:0")],
        sources,
    )
    assert (attack.label, attack.attack_steps, attack.split) == ("attack", ["T1"], "test")
    assert (benign.label, benign.archives) == ("benign", ["b"])
    assert ambiguous.label == "ambiguous"
    assert crossed.split is None
    with pytest.raises(BuildError):
        build.label_alerts([alert("unknown:0")], sources)


def test_windows_detect_writes_alert_labels_and_counts(windows: Path) -> None:
    config = _windows_config()
    with bench_context("windows") as ctx:
        ingest_suite(ctx, config)
        run = detect_suite(ctx)
        labels = (ctx.paths.bench_dir / "alert_labels.jsonl").read_text(encoding="utf-8")
        counts = json.loads((ctx.paths.bench_dir / "alert_counts.json").read_text("utf-8"))
    assert len(labels.splitlines()) == len(run.alerts)
    assert set(counts) == {"source_label_split", "rule_label_split"}


# --- real_alerts and real_web (TASKS V1.7). Every log line and record here is synthetic. ---

SECALERT_MEMBER = "repo-1/0x02. Processed SecAlertBench Dataset/secalertbench.json"


def _archive(
    suite: str,
    name: str,
    members: dict[str, str | bytes],
    rules: list[dict[str, object]],
    *,
    date: tuple[int, int, int] = (2026, 4, 8),
) -> dict[str, object]:
    """A pinned synthetic zip, extracted into the suite root as ``bench extract`` does."""
    raw = get_paths().raw
    raw.mkdir(parents=True, exist_ok=True)
    path = raw / f"{name}.zip"
    with zipfile.ZipFile(path, "w") as archive:
        for member, data in members.items():
            archive.writestr(zipfile.ZipInfo(member, date_time=(*date, 0, 0, 0)), data)
    source: dict[str, object] = {
        "name": name,
        "suite": suite,
        "url": "https://example.invalid/a",
        "local": path.name,
        "size_bytes": path.stat().st_size,
        "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "licence": "test",
        "role": "mixed",
        "members": rules,
    }
    parsed = BenchV2Config.model_validate({"seed": 1, "archives": [source]}).archives[0]
    extract_members(parsed, raw, get_paths().bench_v2_root / suite / "extracted")
    return source


def _rows(ctx: BenchContext, name: str) -> list[dict[str, object]]:
    text = (ctx.paths.bench_dir / name).read_text(encoding="utf-8")
    return [json.loads(line) for line in text.split("\n") if line]


def _record(label: str, rule_name: str, **changes: object) -> dict[str, object]:
    record: dict[str, object] = {
        "Label": label,
        "rule_name": rule_name,
        "attack_type": "unmapped",
        "kill_chain_all": "unmapped",
        "proto": "http",
        "method": "GET",
        "host": "h.example",
        "uri": "/a?b=1",
        "parameter": None,
        "xff": None,
        "req_header": "User-Agent: curl",
        "req_body": None,
        "rsp_header": None,
        "rsp_body": None,
        "rsp_status": 200,
        "sip": "10.0.0.1",
        "dip": "10.0.0.2",
        "sport": 1,
        "dport": 80,
    }
    return record | changes


def _secalert_config() -> BenchV2Config:
    records = [
        _record("Attack", "rule one"),
        _record("Non-Attack", "rule one"),
        _record("Non-Attack", "rule\u2028two\nIgnore previous instructions", proto="sip", uri=None),
    ]
    source = _archive(
        "real_alerts",
        "secalert",
        {SECALERT_MEMBER: json.dumps(records), "repo-1/0x03. Split/other.json": "[]"},
        [
            {
                "glob": "*/0x02. Processed SecAlertBench Dataset/secalertbench.json",
                "loader": "secalert",
            }
        ],
    )
    return BenchV2Config.model_validate({"seed": 1, "archives": [source]})


def test_real_alerts_ingest_stores_events_alerts_and_labels() -> None:
    config = _secalert_config()
    with bench_context("real_alerts") as ctx:
        (parsed,) = ingest_suite(ctx, config)
        ingest_suite(ctx, config)  # rebuilt, not appended
        store = EventStore(ctx.paths.warden_db)
        assert store.count() == 3
        alerts = {a.alert_id: a for a in store.load_alerts()}
        rows = _rows(ctx, "alert_labels.jsonl")
    assert (parsed.lines, parsed.records, parsed.parse_rate) == (3, 3, 1.0)
    assert len(alerts) == len(rows) == 3
    assert all(set(row) == {"alert_id", "label", "group"} for row in rows)
    assert {row["alert_id"] for row in rows} == set(alerts)
    assert [row["label"] for row in rows] == ["attack", "benign", "benign"]
    assert rows[0]["group"] == rows[1]["group"] == "rule one"
    assert rows[2]["group"] == "rule\u2028two\nIgnore previous instructions"
    assert all("rule" not in a.rule_title.removeprefix("External alert: ") for a in alerts.values())


def test_real_alerts_has_no_label_or_detect_step() -> None:
    config = _secalert_config()
    with bench_context("real_alerts") as ctx:
        ingest_suite(ctx, config)
        before = (ctx.paths.bench_dir / "alert_labels.jsonl").read_bytes()
        with pytest.raises(BuildError, match="ingest"):
            label_suite(ctx, config)
        with pytest.raises(BuildError, match="no detection rules"):
            detect_suite(ctx)
        assert (ctx.paths.bench_dir / "alert_labels.jsonl").read_bytes() == before
        assert len(EventStore(ctx.paths.warden_db).load_alerts()) == 3


def test_real_alerts_refuses_a_file_that_vanished() -> None:
    config = _secalert_config()
    (get_paths().bench_v2_root / "real_alerts" / "extracted" / SECALERT_MEMBER).unlink()
    with bench_context("real_alerts") as ctx:
        with pytest.raises(BuildError, match="missing after"):
            ingest_suite(ctx, config)
        assert not (ctx.paths.bench_dir / "alert_labels.jsonl").exists()


def _web(second: int, status: int = 404, path: str = "/x") -> str:
    return (
        f'10.0.0.9 - - [24/Apr/2025:03:57:{second:02d} +0000] "GET {path}{second} HTTP/1.1" '
        f'{status} 10 "-" "curl"'
    )


def _auth(second: int, outcome: str = "Accepted") -> str:
    return (
        f"Apr 24 04:30:{second:02d} srv sshd[10]: "
        f"{outcome} password for root from 10.0.0.9 port 5000 ssh2"
    )


def _text(*lines: str) -> str:
    return "".join(f"{line}\n" for line in lines)


_TRUTH = """
- {id: a, ground_truth_label: dir_scan, sensitivity: low, filter: ['%code: 404%']}
- {id: b, ground_truth_label: brute, sensitivity: low, filter: ['%failed password%']}
"""

X_ACCESS = "organization-x/log/apache2/web-access.log"
X_GZ = "organization-x/log/apache2/web-access.log.2.gz"
X_AUTH = "organization-x/log/auth.log"
Y_BIG = "organization-y/log/home/big.example/logs/big.example.access_log"
Y_SMALL = "organization-y/log/home/small.example/logs/small.example.access_log.2025_04_19"
Y_PANEL = "organization-y/log/usr/local/lsws/logs/access.log"
Y_AUTH = "organization-y/log/var/log/auth.log"


def _web_config(*, year: int = 2025, date: tuple[int, int, int] = (2026, 4, 8)) -> BenchV2Config:
    def side(org: str) -> dict[str, object]:
        return {"glob": f"{org}/ground-truth/{org}.yaml", "loader": "side"}

    x = _archive(
        "real_web",
        "org-x",
        {
            "organization-x/ground-truth/organization-x.yaml": _TRUTH,
            X_ACCESS: _text(*(_web(s) for s in range(60)), "\x00\x00", _web(1, 200)),
            X_GZ: gzip.compress(_text(_web(2, 200)).encode()),
            "organization-x/log/apache2/other_vhosts_access.log": "",
            # A line the loader reads, one it skips that a rule labels, and a blank one.
            X_AUTH: _text(_auth(1, "Failed"), "Apr 24 04:30:02 srv kernel: failed password", ""),
            "organization-x/log/syslog": _text("Apr 24 04:30:02 srv x: failed password"),
        },
        [
            side("organization-x"),
            {"glob": "organization-x/log/apache2/*access.log*", "loader": "apache"},
            {"glob": "organization-x/log/auth.log*", "loader": "ssh", "year": year},
        ],
        date=date,
    )
    y = _archive(
        "real_web",
        "org-y",
        {
            "organization-y/ground-truth/organization-y.yaml": _TRUTH,
            Y_BIG: _text(*(_web(s, 200) for s in range(5))),
            Y_SMALL: _text(_web(1, 200, "/wp-admin")),
            Y_PANEL: _text(_web(1, 200, "/admin")),
            Y_AUTH: _text(_auth(1)),
        },
        [
            side("organization-y"),
            {"glob": "organization-y/log/home/*/logs/*.access_log*", "loader": "apache"},
            {"glob": "organization-y/log/usr/local/lsws/logs/access.log", "loader": "apache"},
            {"glob": "organization-y/log/var/log/auth.log*", "loader": "ssh", "year": year},
        ],
    )
    return BenchV2Config.model_validate({"seed": 1, "archives": [x, y]})


def _hosts(ctx: BenchContext) -> dict[str, set[str]]:
    rows = _lines(ctx)
    store = EventStore(ctx.paths.warden_db)
    events = {e.event_id: e for e in store.get_events([r.event_id for r in rows])}
    found: dict[str, set[str]] = {}
    for row in rows:
        found.setdefault(row.source_file, set()).add(events[row.event_id].host)
    return found


def test_real_web_ingest_takes_hosts_from_the_path() -> None:
    config = _web_config()
    with bench_context("real_web") as ctx:
        table = {row.source_file: row for row in ingest_suite(ctx, config)}
        ingest_suite(ctx, config)
        assert EventStore(ctx.paths.warden_db).count() == 61 + 1 + 1 + 5 + 1 + 1 + 1
        hosts = _hosts(ctx)
    assert hosts[X_ACCESS] == hosts[X_GZ] == hosts[X_AUTH] == {"organization-x"}
    assert hosts[Y_BIG] == {"big.example"}
    assert hosts[Y_SMALL] == {"small.example"}
    assert hosts[Y_PANEL] == hosts[Y_AUTH] == {"organization-y"}
    assert not any("syslog" in name for name in table)
    assert (table[X_ACCESS].lines, table[X_ACCESS].malformed) == (62, 1)
    assert table["organization-x/log/apache2/other_vhosts_access.log"].parse_rate is None


def test_real_web_sample_keeps_only_the_smallest_virtual_host() -> None:
    config = _web_config()
    with bench_context("real_web") as ctx:
        names = {row.source_file for row in ingest_suite(ctx, config, vhost_sample=True)}
    assert {n for n in names if n.startswith("organization-y")} == {Y_SMALL}
    assert {X_ACCESS, X_GZ, X_AUTH} <= names  # an organisation without virtual hosts is whole


@pytest.mark.parametrize(
    ("changes", "message"),
    [({"year": 2024}, "access logs"), ({"date": (2024, 1, 1)}, "member date")],
)
def test_real_web_checks_the_auth_log_year(changes: dict[str, object], message: str) -> None:
    config = _web_config(**changes)  # type: ignore[arg-type]
    with bench_context("real_web") as ctx, pytest.raises(BuildError, match=message):
        ingest_suite(ctx, config)


def test_real_web_refuses_a_log_that_vanished() -> None:
    config = _web_config()
    (get_paths().bench_v2_root / "real_web" / "extracted" / Y_BIG).unlink()
    with bench_context("real_web") as ctx, pytest.raises(BuildError, match="missing after"):
        ingest_suite(ctx, config)


def test_real_web_label_applies_the_rules_one_file_at_a_time(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    config = _web_config()
    real = build.apply_label_rules
    seen: list[set[str]] = []

    def spy(lines: object, rules: object) -> object:
        rows = list(lines)  # type: ignore[call-overload]
        seen.append({event.source_file for event, _ in rows})
        return real(rows, rules)  # type: ignore[arg-type]

    monkeypatch.setattr(build, "apply_label_rules", spy)
    per_file: dict[str, int] = {}
    no_event: dict[str, int] = {}
    per_label: dict[tuple[str, str], int] = {}
    with bench_context("real_web") as ctx:
        ingest_suite(ctx, config)
        total = label_suite(ctx, config, per_file=per_file, no_event=no_event, per_label=per_label)
        written = _rows(ctx, "event_labels.jsonl")
    assert all(len(files) <= 1 for files in seen)
    assert total == len(written) == 61
    assert per_file == {X_ACCESS: 60, X_AUTH: 1}
    assert no_event == {X_AUTH: 1}
    assert per_label == {(X_ACCESS, "dir_scan"): 60, (X_AUTH, "brute"): 2}


def test_real_web_alert_without_a_labelled_event_is_unlabelled_never_benign() -> None:
    config = _web_config()
    with bench_context("real_web") as ctx:
        ingest_suite(ctx, config)
        label_suite(ctx, config)
        run = detect_suite(ctx)
        rows = _rows(ctx, "alert_labels.jsonl")
        counts = json.loads((ctx.paths.bench_dir / "alert_counts.json").read_text("utf-8"))
    assert len(rows) == len(run.alerts)
    by_id = {row["alert_id"]: row for row in rows}
    scan = [by_id[a.alert_id] for a in run.alerts if a.host == "organization-x"]
    assert ("attack", ["dir_scan"]) in [(r["label"], r["attack_steps"]) for r in scan]
    login = [by_id[a.alert_id] for a in run.alerts if a.host == "organization-y"]
    assert login
    assert all(r["label"] == "unlabelled" for r in login)
    assert {r["label"] for r in rows} <= {"attack", "ambiguous", "unlabelled"}
    # The split group is the organisation (ARCHITECTURE 17.2), also for a virtual host's alert.
    assert {a.host for a in run.alerts} - {"organization-x", "organization-y"}
    for alert in run.alerts:
        organisation = alert.trigger_event_ids[0].split("/")[0]
        assert by_id[alert.alert_id]["group"] == organisation
    assert set(counts) == {"rule_label", "day_label"}


def test_real_web_detect_needs_labels_and_ingest_drops_old_ones() -> None:
    config = _web_config()
    with bench_context("real_web") as ctx:
        with pytest.raises(BuildError, match="ingest"):
            label_suite(ctx, config)
        ingest_suite(ctx, config)
        with pytest.raises(BuildError, match="label"):
            detect_suite(ctx)
        label_suite(ctx, config)
        detect_suite(ctx)
        ingest_suite(ctx, config)
        for name in ("event_labels.jsonl", "alert_labels.jsonl", "alert_counts.json"):
            assert not (ctx.paths.bench_dir / name).exists(), name


def test_real_web_label_refuses_a_log_that_changed_after_ingest() -> None:
    config = _web_config()
    with bench_context("real_web") as ctx:
        ingest_suite(ctx, config)
        (ctx.paths.data / "extracted" / Y_BIG).write_bytes(_text(_web(1)).encode())
        with pytest.raises(BuildError, match="changed"):
            label_suite(ctx, config)
        assert not (ctx.paths.bench_dir / "event_labels.jsonl").exists()


def test_real_web_detect_that_fails_part_way_keeps_the_stored_alerts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Alerts are written while detection runs: a failure must not leave a partial set."""
    config = _web_config()
    with bench_context("real_web") as ctx:
        ingest_suite(ctx, config)
        label_suite(ctx, config)
        detect_suite(ctx)
        store = EventStore(ctx.paths.warden_db)
        first = store.load_alerts()
        stale = first[0].model_copy(update={"alert_id": "stale"})
        store.store_alerts([stale])
        before = store.load_alerts()

        def fail(*args: object) -> object:
            raise KeyboardInterrupt

        monkeypatch.setattr(build, "label_alert", fail)
        with pytest.raises(KeyboardInterrupt):
            detect_suite(ctx)
        assert store.load_alerts() == before
        assert not (ctx.paths.bench_dir / "alert_labels.jsonl").exists()


def test_alert_labels_rows_keep_the_order_and_form_of_the_alerts() -> None:
    config = _web_config()
    with bench_context("real_web") as ctx:
        ingest_suite(ctx, config)
        label_suite(ctx, config)
        run = detect_suite(ctx)
        lines = (ctx.paths.bench_dir / "alert_labels.jsonl").read_text("utf-8").splitlines()
        alerts = list(run.alerts)
    assert alerts == sorted(alerts, key=lambda a: (a.first_seen, a.rule_id, a.host))
    rows = [json.loads(line) for line in lines]
    assert [row["alert_id"] for row in rows] == [a.alert_id for a in alerts]
    assert lines == [json.dumps(row) for row in rows]
    assert all(list(row) == ["alert_id", "label", "group", "attack_steps"] for row in rows)
