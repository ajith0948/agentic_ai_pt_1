"""Splits, freeze and counts for WARDEN-Bench v2 (TASKS V1.9, ARCHITECTURE §17.2).

Every fixture is made up here; nothing is read from the real suites.
"""

from __future__ import annotations

import hashlib
import io
import json
import tracemalloc
import zipfile
from collections import Counter
from collections.abc import Callable, Iterator, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import get_args

import pytest
from pydantic import ValidationError
from typer.testing import CliRunner

from warden.canonical import sha256_hex
from warden.cli import app
from warden.eval.bench_builder import alert_sha256
from warden.eval.bench_v2.context import BenchContext, bench_context
from warden.eval.bench_v2.freeze import (
    FreezeError,
    build_manifest,
    counts_table,
    freeze,
    load_manifest,
)
from warden.eval.bench_v2.splits import assign_split
from warden.facts.build import other_share
from warden.ingest.event_store import EventStore
from warden.models.alerts import Alert
from warden.models.bench_v2 import (
    AlertLabel,
    ArchiveSource,
    BenchV2Config,
    BenchV2Manifest,
    EventLabel,
    FileParse,
    MemberRule,
    SourceFile,
    SourceRole,
    Suite,
    SuiteAlertLabel,
)
from warden.models.events import FieldValue, NormalizedEvent, Tier
from warden.models.facts import AlertFacts
from warden.paths import reset_caches

SEED = 20261111

# u = int(sha256(f"20261111:{name}")[:8], 16) / 2**32, worked out by hand for each name:
# dev if u < 0.6, calibration if u < 0.8, else test.
HAND_COMPUTED = {
    "Rule 1": "dev",  # 77df3cb4 -> 0.4683
    "Rule 2": "calibration",  # a6770d09 -> 0.6503
    "Rule 3": "test",  # d8b19078 -> 0.8465
    "Rule 8": "test",  # f6445fea -> 0.9620
    "Rule 9": "test",  # cf5c3ad2 -> 0.8100
    "Rule 12": "dev",  # 9605f41d -> 0.5860
    "Rule 14": "calibration",  # 9f5d6b99 -> 0.6225
    "Rule 20": "calibration",  # c660ad22 -> 0.7749
    "规则-命令执行": "dev",  # 84a2c252 -> 0.5181
}

SIGMA = "sigma-regression-data"
TESTS = "evtx-attack-samples"
WIN10 = "evtx-baseline-win10-client"
WIN11 = "evtx-baseline-win11-client"


@pytest.fixture(autouse=True)
def _data_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("WARDEN_DATA_DIR", str(tmp_path / "data"))
    reset_caches()
    raw = tmp_path / "data" / "raw"
    raw.mkdir(parents=True)
    for name, members in WEBLOG_ARCHIVES.items():
        (raw / f"{name}.zip").write_bytes(_zip_bytes([*members]))
    yield
    reset_caches()


def _archive(name: str, suite: Suite, role: SourceRole, **member: object) -> ArchiveSource:
    rule = MemberRule.model_validate({"glob": "**/*", "loader": "evtx", **member})
    return ArchiveSource(
        name=name,
        suite=suite,
        url="https://example.invalid/a.zip",
        local="a.zip",
        size_bytes=1,
        sha256=format(len(name), "064x"),
        licence="test",
        role=role,
        members=[rule],
    )


X_LOG = "organization-x/log/apache2/access.log"
Y_LOG = "organization-y/log/home/site/logs/site.access_log"
Y_OTHER = "organization-y/log/home/other/logs/other.access_log"
Y_AUTH = "organization-y/log/auth.log"

# archive -> member -> loader: the shape of the real_web entries of config/bench_v2.yaml
WEBLOG_ARCHIVES = {
    "organization-x": {"organization-x/ground-truth/x.yaml": "side", X_LOG: "apache"},
    "organization-y": {
        "organization-y/ground-truth/y.yaml": "side",
        Y_LOG: "apache",
        Y_OTHER: "apache",
        Y_AUTH: "ssh",
    },
}
# every log the archives hold, as ``bench ingest`` lists them in parse_table.jsonl
ALL_LOGS = [
    member
    for members in WEBLOG_ARCHIVES.values()
    for member, loader in members.items()
    if loader != "side"
]


def _zip_bytes(names: Sequence[str]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name in names:
            archive.writestr(zipfile.ZipInfo(name), b"x")
    return buffer.getvalue()


def _weblog(name: str, members: dict[str, str]) -> ArchiveSource:
    data = _zip_bytes([*members])
    return ArchiveSource(
        name=f"weblog-{name}",
        suite="real_web",
        url="https://example.invalid/a.zip",
        local=f"{name}.zip",
        size_bytes=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
        licence="test",
        role="mixed",
        members=[
            MemberRule.model_validate({"glob": member, "loader": loader})
            for member, loader in members.items()
        ],
    )


def _config() -> BenchV2Config:
    return BenchV2Config(
        seed=SEED,
        archives=[
            _archive("ait-rm", "ait_rm", "mixed"),
            _archive("ait-santos", "ait_santos", "mixed"),
            _archive(SIGMA, "windows", "attack", dev_share=0.7),
            _archive(TESTS, "windows", "attack", split="test"),
            _archive(WIN10, "windows", "benign", split="dev"),
            _archive(WIN11, "windows", "benign", split="test"),
            *[_weblog(name, members) for name, members in WEBLOG_ARCHIVES.items()],
            _archive("secalertbench", "real_alerts", "mixed"),
        ],
    )


def _alert(
    alert_id: str,
    triggers: Sequence[str],
    context: Sequence[str] = (),
    *,
    when: datetime = datetime(2022, 1, 24, 3, 57, 30, tzinfo=UTC),
) -> Alert:
    return Alert(
        alert_id=alert_id,
        rule_id="rule-1",
        rule_title="Rule one",
        rule_level="medium",
        rule_tags=[],
        family="web",
        host="h1",
        first_seen=when,
        last_seen=when,
        trigger_event_ids=list(triggers),
        context_event_ids=list(context),
    )


def _write(path: Path, rows: Sequence[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes("".join(row + "\n" for row in rows).encode("utf-8"))


def _store(ctx: BenchContext, alerts: Sequence[Alert]) -> None:
    ctx.paths.data.mkdir(parents=True, exist_ok=True)
    EventStore(ctx.paths.warden_db).store_alerts(alerts)


def _event_labels(ctx: BenchContext, event_ids: Sequence[str]) -> None:
    rows = [
        EventLabel(
            event_id=event_id,
            source_file=event_id.rsplit(":", 1)[0],
            line_no=int(event_id.rsplit(":", 1)[1]) + 1,
            labels=["dirb"],
        )
        for event_id in event_ids
    ]
    _write(ctx.paths.bench_dir / "event_labels.jsonl", [row.model_dump_json() for row in rows])


def _ait(ctx: BenchContext) -> list[Alert]:
    log = "gather/web/logs/apache2/access.log"
    alerts = [
        _alert("a-attack", [f"{log}:0"]),
        _alert("b-benign", [f"{log}:1"], when=datetime(2022, 1, 24, 4, 0, tzinfo=UTC)),
        _alert("c-ambiguous", [f"{log}:2"], [f"{log}:0"]),
    ]
    _store(ctx, alerts)
    _event_labels(ctx, [f"{log}:0"])
    return alerts


def _parse_table(ctx: BenchContext, logs: Sequence[str], *, records: int = 0) -> None:
    """What ``bench ingest`` writes, one row for each log it read."""
    rows = [
        FileParse(
            source_file=name,
            lines=records,
            records=records,
            malformed=0,
            skipped=0,
            parse_rate=1.0,
        )
        for name in logs
    ]
    _write(ctx.paths.bench_dir / "parse_table.jsonl", [row.model_dump_json() for row in rows])


def _real_web(ctx: BenchContext) -> list[Alert]:
    """The rows ``bench detect`` writes for real_web: its ``group`` is the alert's host."""
    alerts, rows = [], []
    for alert_id, event_id, label, steps in (
        ("a-match", f"{X_LOG}:0", "attack", ["scan"]),
        ("b-context-only", f"{X_LOG}:1", "ambiguous", []),
        ("c-none", f"{Y_LOG}:4", "unlabelled", []),
    ):
        alerts.append(_alert(alert_id, [event_id]))
        row = {"alert_id": alert_id, "label": label, "group": "h1", "attack_steps": steps}
        rows.append(json.dumps(row))
    _store(ctx, alerts)
    _write(ctx.paths.bench_dir / "alert_labels.jsonl", rows)
    _parse_table(ctx, ALL_LOGS)
    return alerts


def _real_alerts(ctx: BenchContext, groups: Sequence[str]) -> list[Alert]:
    alerts, rows = [], []
    for number, group in enumerate(groups):
        for label in ("attack", "benign"):
            alert_id = f"{number:03d}-{label}"
            alerts.append(_alert(alert_id, [f"secalertbench.json:{number}"]))
            rows.append(json.dumps({"alert_id": alert_id, "label": label, "group": group}))
    _store(ctx, alerts)
    _write(ctx.paths.bench_dir / "alert_labels.jsonl", rows)
    return alerts


# file name -> (archive, label, split recorded at ingest)
WINDOWS_FILES = {
    "a.evtx": (SIGMA, "attack", "dev"),
    "b.evtx": (SIGMA, "attack", "calibration"),
    "c.evtx": (SIGMA, "attack", "calibration"),
    "d.evtx": (SIGMA, "attack", "calibration"),
    "e.evtx": (SIGMA, "attack", "dev"),
    "f.evtx": (SIGMA, "attack", "calibration"),
    "t.evtx": (TESTS, "attack", "test"),
    "u.evtx": (TESTS, "attack", "test"),
    "w10.evtx": (WIN10, "benign", "dev"),
    "w11.evtx": (WIN11, "benign", "test"),
}


def _ev(name: str, index: int = 0) -> str:
    return f"{WINDOWS_FILES[name][0]}/{name}:{index}"


WINDOWS_ALERTS = {
    # a, b and c are one connected set (a-b, b-c): all three take a's split, dev
    "ab": ([_ev("a.evtx"), _ev("b.evtx")], [], "attack"),
    "bc": ([_ev("c.evtx")], [_ev("b.evtx")], "attack"),
    "c-alone": ([_ev("c.evtx", 1)], [], "attack"),
    # d and e: d comes first, so both go to calibration
    "de": ([_ev("e.evtx"), _ev("d.evtx")], [], "attack"),
    "e-alone": ([_ev("e.evtx", 1)], [], "attack"),
    # two test files: the same split, nothing to join or exclude
    "tu": ([_ev("t.evtx"), _ev("u.evtx")], [], "attack"),
    # a test source with anything of another split is excluded
    "test-and-sigma": ([_ev("t.evtx", 1), _ev("f.evtx")], [], "attack"),
    "test-and-machine": ([_ev("t.evtx", 2)], [_ev("w10.evtx")], "attack"),
    "two-machines": ([_ev("w10.evtx", 1), _ev("w11.evtx", 1)], [], "benign"),
    # f is calibration and the machine dev; only sigma samples are joined
    "sigma-and-machine": ([_ev("f.evtx", 1)], [_ev("w10.evtx", 2)], "attack"),
    "dev-benign": ([_ev("w10.evtx", 3)], [], "benign"),
    "test-benign": ([_ev("w11.evtx")], [], "benign"),
    "amb": ([_ev("w10.evtx", 4)], [_ev("a.evtx", 1)], "ambiguous"),
}


def _windows(ctx: BenchContext) -> list[Alert]:
    sources = [
        SourceFile(
            source_file=f"{archive}/{name}",
            archive=archive,
            label=label,
            attack_steps=["T1059"] if label == "attack" else [],
            split=split,
            events=5,
        )
        for name, (archive, label, split) in WINDOWS_FILES.items()
    ]
    alerts, rows = [], []
    for alert_id, (triggers, context, label) in WINDOWS_ALERTS.items():
        alerts.append(_alert(alert_id, triggers, context))
        rows.append(
            AlertLabel(
                alert_id=alert_id,
                rule_id="rule-1",
                label=label,
                attack_steps=["T1059"] if label == "attack" else [],
                archives=sorted({event_id.split("/")[0] for event_id in triggers}),
                split=None,
            )
        )
    _store(ctx, alerts)
    _write(ctx.paths.bench_dir / "source_files.jsonl", [s.model_dump_json() for s in sources])
    _write(ctx.paths.bench_dir / "alert_labels.jsonl", [r.model_dump_json() for r in rows])
    return alerts


def _build(suite: Suite) -> BenchV2Manifest:
    with bench_context(suite) as ctx:
        _fill(ctx)
        return build_manifest(ctx, _config())


def _fill(ctx: BenchContext) -> list[Alert]:
    if ctx.suite in ("ait_rm", "ait_santos"):
        return _ait(ctx)
    if ctx.suite == "windows":
        return _windows(ctx)
    if ctx.suite == "real_web":
        return _real_web(ctx)
    return _real_alerts(ctx, list(HAND_COMPUTED))


# -- assign_split ------------------------------------------------------------------------------


def test_real_alerts_groups_reproduce_the_hand_computed_assignment() -> None:
    for name, split in HAND_COMPUTED.items():
        for has_attack in (True, False):
            found = assign_split("real_alerts", name, seed=SEED, has_attack=has_attack, fixed=None)
            assert found == split, name


def test_the_seed_decides_the_assignment() -> None:
    names = [f"group {i}" for i in range(200)]

    def run(seed: int) -> list[str]:
        return [
            assign_split("real_alerts", n, seed=seed, has_attack=True, fixed=None) for n in names
        ]

    assert run(SEED) == run(SEED)
    assert run(SEED) != run(SEED + 1)
    assert set(run(SEED)) == {"dev", "calibration", "test"}


@pytest.mark.parametrize(
    ("suite", "split"), [("ait_rm", "dev"), ("ait_santos", "test_ood"), ("real_web", "test_real")]
)
def test_single_split_suites_ignore_the_hash(suite: Suite, split: str) -> None:
    for i in range(50):
        assert assign_split(suite, f"g{i}", seed=i, has_attack=bool(i % 2), fixed=None) == split
    with pytest.raises(ValueError, match="is all"):
        assign_split(suite, "g", seed=SEED, has_attack=True, fixed="calibration")


def test_windows_takes_the_fixed_split_and_refuses_none() -> None:
    assert assign_split("windows", "f", seed=SEED, has_attack=True, fixed="test") == "test"
    with pytest.raises(ValueError, match="needs the split"):
        assign_split("windows", "f", seed=SEED, has_attack=True, fixed=None)


def test_real_alerts_refuses_a_fixed_split() -> None:
    with pytest.raises(ValueError, match="no split rule"):
        assign_split("real_alerts", "g", seed=SEED, has_attack=True, fixed="dev")


def test_any_group_name_is_accepted() -> None:
    for name in ("", "\x00" * 60_000, "%s{}" * 15_000, "\ud800", "a b\r\nc"):
        assert assign_split("real_alerts", name, seed=SEED, has_attack=True, fixed=None)


# -- build_manifest ----------------------------------------------------------------------------


@pytest.mark.parametrize("suite", get_args(Suite))
def test_no_group_is_in_two_splits_and_a_rebuild_is_byte_identical(
    suite: Suite, tmp_path: Path
) -> None:
    with bench_context(suite) as ctx:
        alerts = _fill(ctx)
        first, second = build_manifest(ctx, _config()), build_manifest(ctx, _config())
    freeze(first, tmp_path / "one.json")
    freeze(second, tmp_path / "two.json")
    assert (tmp_path / "one.json").read_bytes() == (tmp_path / "two.json").read_bytes()
    assert load_manifest(tmp_path / "one.json") == first

    splits: dict[str, set[str]] = {}
    for item in first.items:
        splits.setdefault(item.group, set()).add(item.split)
    assert splits
    assert all(len(found) == 1 for found in splits.values())

    by_id = {alert.alert_id: alert for alert in alerts}
    assert [item.alert_id for item in first.items] == sorted(i.alert_id for i in first.items)
    for item in first.items:
        assert item.sha256 == alert_sha256(by_id[item.alert_id])
        assert item.suite == suite
    assert first.version == 2
    assert first.generator_seed == SEED
    assert first.source_sha256 == {a.name: a.sha256 for a in _config().archives if a.suite == suite}


@pytest.mark.parametrize(("suite", "split"), [("ait_rm", "dev"), ("ait_santos", "test_ood")])
def test_ait_items_are_one_split_grouped_by_ten_minutes(suite: Suite, split: str) -> None:
    manifest = _build(suite)
    assert {item.split for item in manifest.items} == {split}
    assert [(i.alert_id, i.label, i.group, i.attack_steps) for i in manifest.items] == [
        ("a-attack", "attack", "2022-01-24T03:50Z", ["dirb"]),
        ("b-benign", "benign", "2022-01-24T04:00Z", []),
    ]
    assert manifest.excluded_ambiguous == 1


def test_real_web_is_test_real_and_never_benign() -> None:
    manifest = _build("real_web")
    assert {item.split for item in manifest.items} == {"test_real"}
    assert [(i.alert_id, i.label, i.group, i.attack_steps) for i in manifest.items] == [
        ("a-match", "attack", "organization-x", ["scan"]),
        ("c-none", "unlabelled", "organization-y", []),
    ]
    assert manifest.excluded_ambiguous == 1
    table = counts_table(manifest)
    assert "benign" not in table
    assert "unlabelled" in table


@pytest.mark.parametrize(
    ("event_id", "label"),
    [(f"{X_LOG}:0", "benign"), ("elsewhere/access.log:0", "unlabelled")],
    ids=["benign", "no-organisation"],
)
def test_real_web_refuses_a_benign_row_and_an_unknown_organisation(
    event_id: str, label: str
) -> None:
    with bench_context("real_web") as ctx:
        _store(ctx, [_alert("a", [event_id])])
        _parse_table(ctx, ALL_LOGS)
        row = {"alert_id": "a", "label": label, "group": "h1", "attack_steps": []}
        _write(ctx.paths.bench_dir / "alert_labels.jsonl", [json.dumps(row)])
        with pytest.raises(FreezeError):
            build_manifest(ctx, _config())


# -- real_web must be the whole suite ----------------------------------------------------------


def _record(ctx: BenchContext) -> Path:
    return ctx.paths.bench_dir / "ingest_coverage.json"


@pytest.mark.parametrize(
    "logs",
    [
        [X_LOG, Y_LOG],  # ``vhost_sample``: organisation Y with its smallest virtual host only
        [X_LOG, Y_LOG, Y_OTHER],
        [Y_LOG, Y_OTHER, Y_AUTH],
        [*ALL_LOGS, "organization-y/log/home/more/logs/more.access_log"],
    ],
    ids=["vhost-sample", "no-auth-log", "no-organisation-x", "a-log-of-no-archive"],
)
def test_real_web_refuses_a_store_that_is_not_the_whole_ingest(logs: list[str]) -> None:
    with bench_context("real_web") as ctx:
        _real_web(ctx)
        _parse_table(ctx, logs)
        with pytest.raises(FreezeError, match="not ingested in full"):
            build_manifest(ctx, _config())
        assert not _record(ctx).exists()


@pytest.mark.parametrize("content", [None, "{}\n", "not json\n"])
def test_real_web_refuses_a_missing_or_bad_parse_table(content: str | None) -> None:
    with bench_context("real_web") as ctx:
        _real_web(ctx)
        path = ctx.paths.bench_dir / "parse_table.jsonl"
        if content is None:
            path.unlink()
        else:
            path.write_text(content, encoding="utf-8")
        with pytest.raises(FreezeError, match="parse_table"):
            build_manifest(ctx, _config())


def test_real_web_refuses_a_store_without_the_events_of_the_ingest() -> None:
    with bench_context("real_web") as ctx:
        _real_web(ctx)
        _parse_table(ctx, ALL_LOGS, records=1)
        store = EventStore(ctx.paths.warden_db)
        store.insert_events([_event(f"{X_LOG}:0")])
        with pytest.raises(FreezeError, match="events"):
            build_manifest(ctx, _config())


def test_real_web_refuses_an_archive_that_is_not_the_pinned_one() -> None:
    with bench_context("real_web") as ctx:
        _real_web(ctx)
        (ctx.source_raw / "organization-y.zip").write_bytes(_zip_bytes([Y_LOG]))
        with pytest.raises(FreezeError, match="organization-y"):
            build_manifest(ctx, _config())


def test_real_web_records_beside_the_manifest_that_the_ingest_was_whole() -> None:
    with bench_context("real_web") as ctx:
        _real_web(ctx)
        _parse_table(ctx, ALL_LOGS, records=1)
        EventStore(ctx.paths.warden_db).insert_events([_event(f"{n}:0") for n in ALL_LOGS])
        manifest = build_manifest(ctx, _config())
        freeze(manifest, ctx.paths.bench_manifest_file)

        record = json.loads(_record(ctx).read_bytes())
        assert record["ingested_in_full"] is True
        assert record["log_files"] == {"organization-x": 1, "organization-y": 3}
        assert record["events"] == 4
        assert record["manifest_sha256"] == sha256_hex(ctx.paths.bench_manifest_file.read_bytes())

        _parse_table(ctx, [X_LOG])  # a later sample ingest leaves no claim behind
        with pytest.raises(FreezeError):
            build_manifest(ctx, _config())
        assert not _record(ctx).exists()


@pytest.mark.parametrize("suite", [s for s in get_args(Suite) if s != "real_web"])
def test_only_real_web_has_an_ingest_record(suite: Suite) -> None:
    with bench_context(suite) as ctx:
        _fill(ctx)
        build_manifest(ctx, _config())
        assert not _record(ctx).exists()


# -- memory ------------------------------------------------------------------------------------


@pytest.mark.parametrize("suite", get_args(Suite))
def test_freeze_never_loads_every_stored_alert(
    suite: Suite, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(self: EventStore) -> list[Alert]:
        raise AssertionError("freeze loaded every alert")

    with bench_context(suite) as ctx:
        _fill(ctx)
        monkeypatch.setattr(EventStore, "load_alerts", refuse)
        assert build_manifest(ctx, _config()).items


def _peak(work: Callable[[], object]) -> int:
    tracemalloc.start()
    try:
        work()
        return tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()


def test_freeze_memory_does_not_grow_with_the_stored_alerts() -> None:
    # No id is in two alerts: the JSON parser shares repeated strings, which would hide a leak.
    alerts = [
        _alert(f"big-{n:02d}", [f"{Y_LOG}:{n * 2000 + i}" for i in range(2000)]) for n in range(40)
    ]
    rows = [
        json.dumps({"alert_id": a.alert_id, "label": "unlabelled", "group": "h1"}) for a in alerts
    ]
    with bench_context("real_web") as ctx:
        _store(ctx, alerts)
        _write(ctx.paths.bench_dir / "alert_labels.jsonl", rows)
        _parse_table(ctx, ALL_LOGS)
        config = _config()
        del alerts
        held = _peak(EventStore(ctx.paths.warden_db).load_alerts)
        peak = _peak(lambda: build_manifest(ctx, config))
    assert peak < held / 5, (peak, held)


def test_real_alerts_items_follow_their_group_and_none_is_dropped() -> None:
    manifest = _build("real_alerts")
    assert len(manifest.items) == 2 * len(HAND_COMPUTED)
    for item in manifest.items:
        assert item.split == HAND_COMPUTED[item.group]
    tests = [name for name, split in HAND_COMPUTED.items() if split == "test"]
    assert sum(item.split == "test" for item in manifest.items) == 2 * len(tests)


def test_real_alerts_takes_hostile_group_names_and_extra_keys() -> None:
    hostile = ["x" * 60_000, "a b\x00{}", "\ud800"]
    with bench_context("real_alerts") as ctx:
        _real_alerts(ctx, hostile)
        path = ctx.paths.bench_dir / "alert_labels.jsonl"
        rows = [json.loads(line) | {"rule_id": "r"} for line in path.open(encoding="utf-8")]
        _write(path, [json.dumps(row) for row in rows])
        manifest = build_manifest(ctx, _config())
        freeze(manifest, ctx.paths.bench_manifest_file)
        assert load_manifest(ctx.paths.bench_manifest_file) == manifest
    assert len(manifest.items) == 6


@pytest.mark.parametrize(
    "bad",
    [
        "not json SECRET",
        "[1]",
        '{"alert_id": "000-attack", "label": "SECRET", "group": "g"}',
        '{"alert_id": "000-attack", "label": "unlabelled", "group": "g"}',
        '{"alert_id": "000-attack", "label": "attack"}',
        '{"alert_id": "000-attack", "label": "attack", "group": 7}',
        '{"alert_id": "no-such-alert", "label": "attack", "group": "g"}',
        "[" * 100_000,
    ],
    # pytest puts the id in an environment variable, which Windows caps.
    ids=["text", "list", "label", "unlabelled", "no-group", "group-type", "stray", "nested"],
)
def test_real_alerts_refuses_a_bad_label_row_without_quoting_it(bad: str) -> None:
    with bench_context("real_alerts") as ctx:
        _real_alerts(ctx, ["Rule 1"])
        path = ctx.paths.bench_dir / "alert_labels.jsonl"
        _write(path, [bad, *path.read_text(encoding="utf-8").splitlines()[1:]])
        with pytest.raises(FreezeError) as caught:
            build_manifest(ctx, _config())
    assert "SECRET" not in str(caught.value)


def test_windows_joins_linked_sigma_files_and_excludes_cross_split_alerts() -> None:
    excluded: Counter[str] = Counter()
    with bench_context("windows") as ctx:
        _windows(ctx)
        manifest = build_manifest(ctx, _config(), excluded=excluded)
    a, d, t = f"{SIGMA}/a.evtx", f"{SIGMA}/d.evtx", f"{TESTS}/t.evtx"
    assert {i.alert_id: (i.split, i.group, i.label) for i in manifest.items} == {
        "ab": ("dev", a, "attack"),
        "bc": ("dev", a, "attack"),
        "c-alone": ("dev", a, "attack"),
        "de": ("calibration", d, "attack"),
        "e-alone": ("calibration", d, "attack"),
        "tu": ("test", t, "attack"),
        "dev-benign": ("dev", WIN10, "benign"),
        "test-benign": ("test", WIN11, "benign"),
    }
    assert excluded == Counter({"cross_split": 4, "ambiguous": 1})
    assert manifest.excluded_ambiguous == 1
    assert {i.alert_id: i.attack_steps for i in manifest.items}["ab"] == ["T1059"]


def test_windows_refuses_alerts_that_do_not_match_the_label_rows() -> None:
    with bench_context("windows") as ctx:
        _windows(ctx)
        _store(ctx, [_alert("stale", [_ev("w10.evtx", 9)])])
        with pytest.raises(FreezeError):
            build_manifest(ctx, _config())


def test_windows_refuses_an_event_from_an_unknown_file() -> None:
    with bench_context("windows") as ctx:
        _windows(ctx)
        path = ctx.paths.bench_dir / "source_files.jsonl"
        _write(path, path.read_text(encoding="utf-8").splitlines()[1:])
        with pytest.raises(FreezeError):
            build_manifest(ctx, _config())


@pytest.mark.parametrize("suite", get_args(Suite))
def test_nothing_built_is_an_error(suite: Suite) -> None:
    with bench_context(suite) as ctx, pytest.raises(FreezeError):
        build_manifest(ctx, _config())


@pytest.mark.parametrize("suite", get_args(Suite))
def test_missing_labels_are_an_error(suite: Suite) -> None:
    with bench_context(suite) as ctx:
        _fill(ctx)
        for path in ctx.paths.bench_dir.glob("*labels.jsonl"):
            path.unlink()
        with pytest.raises((FreezeError, OSError)):
            build_manifest(ctx, _config())


def test_counts_table_is_split_by_label() -> None:
    table = counts_table(_build("windows"))
    rows = {line.split()[0]: line.split()[1:] for line in table.splitlines() if line.split()}
    assert rows["split"] == ["attack", "benign", "total", "groups"]
    assert rows["dev"] == ["3", "1", "4", "2"]
    assert rows["calibration"] == ["2", "0", "2", "1"]
    assert rows["test"] == ["1", "1", "2", "2"]
    assert rows["total"] == ["6", "2", "8", "5"]
    assert rows["excluded_ambiguous:"] == ["1"]


def test_load_manifest_refuses_a_missing_or_changed_file(tmp_path: Path) -> None:
    with pytest.raises(FreezeError):
        load_manifest(tmp_path / "none.json")
    (tmp_path / "bad.json").write_bytes(b'{"version": 1}')
    with pytest.raises(FreezeError):
        load_manifest(tmp_path / "bad.json")


def test_cli_bench_freeze() -> None:
    with bench_context("ait_rm") as ctx:
        _ait(ctx)
        target = ctx.paths.bench_manifest_file
    result = CliRunner().invoke(app, ["bench", "freeze", "--suite", "ait_rm"])
    assert result.exit_code == 0, result.output
    assert "excluded_ambiguous: 1" in result.output
    manifest = load_manifest(target)
    # the real config's pins, not the fixture's
    assert manifest.source_sha256.keys() == {"ait-ldsv2-russellmitchell"}
    first = target.read_bytes()
    assert CliRunner().invoke(app, ["bench", "freeze", "--suite", "ait_rm"]).exit_code == 0
    assert target.read_bytes() == first


def test_cli_bench_freeze_fails_with_nothing_built() -> None:
    result = CliRunner().invoke(app, ["bench", "freeze", "--suite", "windows"])
    assert result.exit_code == 1
    assert "bench freeze:" in result.output


# -- bench facts -------------------------------------------------------------------------------


def _event(event_id: str, value: str = "x") -> NormalizedEvent:
    return NormalizedEvent(
        event_id=event_id,
        source="json",
        source_file=event_id.rsplit(":", 1)[0],
        source_sha256="0" * 64,
        raw=b"x",
        raw_sha256=hashlib.sha256(b"x").hexdigest(),
        ts=datetime(2022, 1, 24, 3, 57, 30, tzinfo=UTC),
        host="h1",
        fields={"cs-uri": FieldValue(handle="$F1", path="cs-uri", value=value, tier=Tier.T2)},
    )


def _facts_suite(ctx: BenchContext) -> Path:
    """Three alerts on one host: groups "Rule 1" and "Rule 12" are dev, "Rule 3" is test."""
    alerts, rows = [], []
    for alert_id, rule_id, group in (
        ("a-dev", "rule-a", "Rule 1"),
        ("b-dev", "rule-b", "Rule 12"),
        ("c-test", "rule-c", "Rule 3"),
    ):
        event_id = f"secalertbench.json:{len(alerts)}"
        alerts.append(_alert(alert_id, [event_id]).model_copy(update={"rule_id": rule_id}))
        rows.append(json.dumps({"alert_id": alert_id, "label": "attack", "group": group}))
    _store(ctx, alerts)
    store = EventStore(ctx.paths.warden_db)
    store.insert_events([_event(a.trigger_event_ids[0]) for a in alerts])
    _write(ctx.paths.bench_dir / "alert_labels.jsonl", rows)
    freeze(build_manifest(ctx, _config()), ctx.paths.bench_manifest_file)
    # The command checks the stored alerts against the manifest, not the archive pins.
    return ctx.paths.bench_dir / "facts.jsonl"


def _facts_rows(path: Path) -> list[AlertFacts]:
    return [AlertFacts.model_validate_json(line) for line in path.read_bytes().splitlines()]


def _run_facts() -> object:
    return CliRunner().invoke(app, ["bench", "facts", "--suite", "real_alerts"])


def test_cli_bench_facts_writes_one_row_per_item_and_the_other_share() -> None:
    with bench_context("real_alerts") as ctx:
        target = _facts_suite(ctx)
    result = _run_facts()
    assert result.exit_code == 0, result.output
    rows = _facts_rows(target)
    assert [row.alert_id for row in rows] == ["a-dev", "b-dev", "c-test"]
    assert f"other share: {other_share(rows):.1%}" in result.output
    assert "alerts: 3" in result.output
    first = target.read_bytes()
    assert _run_facts().exit_code == 0
    assert target.read_bytes() == first


def test_cli_bench_facts_takes_neighbours_from_the_alerts_own_split() -> None:
    with bench_context("real_alerts") as ctx:
        target = _facts_suite(ctx)
    assert _run_facts().exit_code == 0
    rules = {row.alert_id: row.context.distinct_rules_on_entity for row in _facts_rows(target)}
    assert rules == {"a-dev": "2-4", "b-dev": "2-4", "c-test": "1"}


def test_cli_bench_facts_fails_closed_on_a_missing_trigger_event() -> None:
    with bench_context("real_alerts") as ctx:
        target = _facts_suite(ctx)
        with EventStore(ctx.paths.warden_db).connect() as db:
            db.execute("DELETE FROM events WHERE event_id = ?", ("secalertbench.json:2",))
    result = _run_facts()
    assert result.exit_code == 1
    assert "bench facts:" in result.output
    assert not target.exists()
    assert list(target.parent.glob("facts.jsonl*")) == []


def test_cli_bench_facts_refuses_a_stale_manifest_and_a_missing_one() -> None:
    with bench_context("real_alerts") as ctx:
        target = _facts_suite(ctx)
        changed = _alert("a-dev", ["secalertbench.json:1"])
        EventStore(ctx.paths.warden_db).store_alerts([changed])
        manifest_file = ctx.paths.bench_manifest_file
    assert _run_facts().exit_code == 1
    assert not target.exists()
    manifest_file.unlink()
    assert _run_facts().exit_code == 1
    assert not target.exists()


def test_a_suite_alert_label_takes_the_rows_the_real_suites_write() -> None:
    plain = SuiteAlertLabel.model_validate({"alert_id": "a", "label": "benign", "group": "g"})
    assert plain.attack_steps == []
    # A real_alerts row has no attack_steps; writing it back must not add the key.
    assert plain.model_dump(exclude_unset=True) == {
        "alert_id": "a",
        "label": "benign",
        "group": "g",
    }
    for label in ("attack", "ambiguous", "unlabelled"):
        row = SuiteAlertLabel(alert_id="a", label=label, group="\ud800", attack_steps=["scan"])
        assert (row.label, row.attack_steps) == (label, ["scan"])
    for bad in (
        {"alert_id": "a", "label": "maybe", "group": "g"},
        {"alert_id": "a", "label": "attack", "group": 7},
        {"alert_id": "a", "label": "attack"},
        {"alert_id": 7, "label": "attack", "group": "g"},
        {"alert_id": "a", "label": "attack", "group": "g", "attack_steps": "scan"},
    ):
        with pytest.raises(ValidationError):
            SuiteAlertLabel.model_validate(bad)


def test_real_web_refuses_a_second_row_for_one_alert() -> None:
    with bench_context("real_web") as ctx:
        _real_web(ctx)
        path = ctx.paths.bench_dir / "alert_labels.jsonl"
        lines = path.read_text(encoding="utf-8").splitlines()
        _write(path, [*lines, lines[0]])
        with pytest.raises(FreezeError, match="row already"):
            build_manifest(ctx, _config())
