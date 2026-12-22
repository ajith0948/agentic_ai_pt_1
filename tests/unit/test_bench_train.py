"""``warden bench train`` and ``ml.training_data`` (TASKS V3.3, ARCHITECTURE §17.5).

Every alert here is generated in a temporary suite root; no dataset is read."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import numpy as np
import pytest
from typer.testing import CliRunner

from warden.cli import app
from warden.eval.bench_builder import alert_sha256
from warden.eval.bench_v2.freeze import freeze
from warden.eval.bench_v2.secalert_adapter import load_secalert_vocab, to_event_and_alert
from warden.ingest.event_store import EventStore
from warden.ml import alert_model as am
from warden.ml import training_data as td
from warden.ml.novelty import alert_novelty, train_novelty
from warden.models.alerts import Alert
from warden.models.bench_v2 import BenchV2Item, BenchV2Manifest, SourceFile, Suite
from warden.models.events import FieldValue, NormalizedEvent, Tier
from warden.models.secalert import SecAlertRecord
from warden.paths import get_paths

SECRET = "held-out-marker"  # only test alerts carry it


def _record(number: int, attack: bool) -> SecAlertRecord:
    uri = f"/shop/item?id={number}+union+select+1,2" if attack else f"/shop/item?id={number}"
    return SecAlertRecord.model_validate(
        {
            "Label": "Attack" if attack else "Non-Attack",
            "rule_name": f"external rule {number % 12}",
            "attack_type": "SQL" if number % 2 else "other thing",
            "kill_chain_all": "scan",
            "proto": "http",
            "method": "GET",
            "host": "shop.example",
            "uri": uri,
            "parameter": "",
            "xff": "203.0.113.9" if attack else "",
            "req_header": "User-Agent: sqlmap/1.7" if attack else "User-Agent: Mozilla/5.0",
            "req_body": "",
            "rsp_header": "",
            "rsp_body": "error in your SQL syntax" if attack else "<html>ok</html>",
            "rsp_status": 500 if attack else 200,
            "sip": "198.51.100.7",
            "dip": "192.0.2.1",
            "sport": 40000 + number,
            "dport": 8080 if attack else 443,
        }
    )


def _item(suite: Suite, alert: Alert, label: str, group: str, split: str) -> BenchV2Item:
    return BenchV2Item.model_validate(
        {
            "alert_id": alert.alert_id,
            "suite": suite,
            "family": alert.family,
            "label": label,
            "attack_steps": [],
            "group": group,
            "split": split,
            "sha256": alert_sha256(alert),
        }
    )


def _freeze(root: Path, suite: Suite, items: list[BenchV2Item]) -> None:
    manifest = BenchV2Manifest(
        version=2,
        suite=suite,
        generator_seed=1,
        created_at="2026-11-11T00:00:00Z",
        source_sha256={},
        excluded_ambiguous=0,
        items=sorted(items, key=lambda item: item.alert_id),
    )
    freeze(manifest, root / "bench" / "manifest.json")


def _poison(root: Path, items: list[BenchV2Item]) -> None:
    """A test alert whose stored payload cannot be parsed: loading it at all would raise."""
    db = sqlite3.connect(root / "warden.sqlite")
    with db:
        for item in items:
            if item.split == "test":
                db.execute("UPDATE alerts SET payload = '{' WHERE alert_id = ?", (item.alert_id,))
    db.close()


# split -> (first number, count)
SPLITS = {"dev": (0, 72), "calibration": (100, 36), "test": (900, 6)}


def _real_alerts(data: Path) -> tuple[Path, list[BenchV2Item]]:
    root = data / "bench_v2" / "real_alerts"
    vocab = load_secalert_vocab(get_paths().config / "secalert_vocab.yaml")
    events, alerts, items = [], [], []
    for split, (start, count) in SPLITS.items():
        for number in range(start, start + count):
            attack = number % 3 == 0
            record = _record(number, attack)
            if split == "test":
                record = record.model_copy(update={"uri": f"/{SECRET}/{number}"})
            event, alert = to_event_and_alert(record, number, vocab, source_sha256="0" * 64)
            events.append(event)
            alerts.append(alert)
            label = "attack" if attack else "benign"
            items.append(_item("real_alerts", alert, label, f"{split}-{number % 8}", split))
    store = EventStore(root / "warden.sqlite")
    store.insert_events(events)
    store.store_alerts(alerts)
    _freeze(root, "real_alerts", items)
    _poison(root, items)
    return root, items


def _event(source_file: str, number: int, attack: bool) -> NormalizedEvent:
    image = "powershell.exe" if attack else "cmd.exe"
    command = f"powershell -enc QWxhZGRpbjpvcGVu{number}" if attack else f"cmd /c dir r{number}"
    fields = {
        "EventData.Image": f"C:\\Windows\\System32\\{image}",
        "EventData.CommandLine": command,
        "EventData.User": "CORP\\alice" if attack else "CORP\\bob",
    }
    raw = f"{source_file}:{number}".encode()
    return NormalizedEvent(
        event_id=f"{source_file}:{number}",
        source="evtx",
        source_file=source_file,
        source_sha256="0" * 64,
        raw=raw,
        raw_sha256=hashlib.sha256(raw).hexdigest(),
        ts=datetime(2031, 1, 1, tzinfo=UTC) + timedelta(minutes=number),
        host="evil-box" if attack else "good-box",
        channel="Security",
        event_code="4688",
        fields={
            path: FieldValue(handle="$F0", path=path, value=value, tier=Tier.T2)
            for path, value in fields.items()
        },
    )


def _windows(data: Path) -> tuple[Path, list[BenchV2Item]]:
    root = data / "bench_v2" / "windows"
    events, alerts, items = [], [], []
    sources: dict[str, SourceFile] = {}
    for split, (start, count) in SPLITS.items():
        for number in range(start, start + count):
            attack = number % 3 == 0
            group = f"{split}-{'attack' if attack else 'benign'}-{number % (8 if attack else 4)}"
            source_file = f"{group}/log.evtx"
            sources[source_file] = SourceFile(
                source_file=source_file,
                archive=group,
                label="attack" if attack else "benign",
                attack_steps=[],
                split=split,
                events=1,
            )
            event = _event(source_file, number, attack)
            alert = Alert(
                alert_id=f"w{number:04d}",
                rule_id="r-attack" if attack else "r-benign",
                rule_title="title",
                rule_level="high" if attack else "low",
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
            items.append(_item("windows", alert, "attack" if attack else "benign", group, split))
    store = EventStore(root / "warden.sqlite")
    store.insert_events(events)
    store.store_alerts(alerts)
    _freeze(root, "windows", items)
    rows = "".join(row.model_dump_json() + "\n" for row in sources.values())
    (root / "bench" / "source_files.jsonl").write_text(rows, encoding="utf-8")
    _poison(root, items)
    return root, items


def _train(*args: str) -> tuple[int, str]:
    done = CliRunner().invoke(app, ["bench", "train", *args])
    return done.exit_code, done.output


def _card(root: Path) -> dict[str, Any]:
    text = (root / "ml" / "model_card.json").read_text(encoding="utf-8")
    return dict(json.loads(text)["models"])


def _measured(root: Path, key: str) -> dict[str, Any]:
    text = (root / "ml" / f"measurements_{key}.json").read_text(encoding="utf-8")
    return dict(json.loads(text))


def test_no_test_alert_is_ever_loaded(tmp_data_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _, items = _real_alerts(tmp_data_dir.resolve())
    held = {item.alert_id for item in items if item.split == "test"}
    asked: list[str] = []
    events_asked: list[str] = []
    framed: list[str] = []
    get_alert = EventStore.get_alert
    normalized = EventStore.normalized_events
    build = td.build_alert_frame

    def spy_alert(store: EventStore, alert_id: str) -> Alert | None:
        asked.append(alert_id)
        return get_alert(store, alert_id)

    def spy_events(store: EventStore, ids: Sequence[str]) -> list[NormalizedEvent]:
        events_asked.extend(ids)
        return normalized(store, ids)

    def spy_frame(alerts: Sequence[Alert], *args: Any, **kwargs: Any) -> Any:
        framed.extend(alert.alert_id for alert in alerts)
        frame = build(alerts, *args, **kwargs)
        assert not any(SECRET in text for text in frame["text"])
        return frame

    def everything(store: EventStore) -> list[Alert]:
        raise AssertionError("load_alerts reads the test alerts too")

    monkeypatch.setattr(EventStore, "get_alert", spy_alert)
    monkeypatch.setattr(EventStore, "normalized_events", spy_events)
    monkeypatch.setattr(EventStore, "load_alerts", everything)
    monkeypatch.setattr(td, "build_alert_frame", spy_frame)
    code, output = _train("--suite", "real_alerts", "--kind", "logreg")
    assert code == 0, output
    used = {item.alert_id for item in items if item.split != "test"}
    assert set(framed) == used
    assert set(asked) == used
    assert not set(asked) & held
    assert len(events_asked) == len(used)
    assert SECRET not in output


@pytest.mark.parametrize("split", ["test", "test_ood", "test_real"])
def test_load_split_refuses_a_held_out_split(split: str, tmp_data_dir: Path) -> None:
    with pytest.raises(td.TrainingDataError, match="split"):
        td.load_split(None, None, split)  # type: ignore[arg-type]


def test_real_alerts_full_and_portable(tmp_data_dir: Path) -> None:
    root, _ = _real_alerts(tmp_data_dir.resolve())
    code, output = _train("--suite", "real_alerts", "--kind", "logreg")
    assert code == 0, output
    code, output = _train("--suite", "real_alerts", "--kind", "logreg", "--variant", "portable")
    assert code == 0, output
    card = _card(root)
    assert set(card) == {"logreg_full", "logreg_portable"}
    full, portable = card["logreg_full"], card["logreg_portable"]
    assert [r["scheme"] for r in full["cv_report"]] == ["grouped", "stratified"]
    assert full["split_sizes"] == {
        "dev": {"attack": 24, "benign": 48},
        "calibration": {"attack": 12, "benign": 24},
    }
    assert full["probe_result"] > 0.9  # destination port and the forwarded-for header leak here
    assert {"rule_level", "family", "risk_score", "text"} <= set(full["columns"])
    allowed = ("web.", "http.agent=", "http.method=", "http.status=")
    assert all(
        name.startswith(allowed) or name in ("novelty_max", "novelty_mean", "text")
        for name in portable["columns"]
    )
    assert any(name.startswith("web.") for name in portable["columns"])
    assert any(name.startswith("http.status=") for name in portable["columns"])

    measured = _measured(root, "logreg_full")
    assert set(measured["reference_rows"]) == {"grouped", "stratified"}
    assert set(measured["reference_rows"]["grouped"]) == {"always_attack", "key_majority"}
    assert set(measured["probe"]) == {"dst_port", "xff_present", "all"}
    assert len(measured["strongest"]["named"]) + measured["strongest"]["text"] <= 30
    assert "at_threshold" in measured
    for name in ("always_attack", "attack_type_majority"):
        assert name in output

    assert am.load_alert_model(root, "logreg", variant="full")[0].model_version
    assert am.load_novelty(root, variant="full")
    assert am.load_novelty(root, variant="portable")


def test_windows_trains_with_and_without_rule_metadata(tmp_data_dir: Path) -> None:
    root, _ = _windows(tmp_data_dir.resolve())
    for kind in ("logreg", "hgb"):
        code, output = _train("--suite", "windows", "--kind", kind)
        assert code == 0, output
    card = _card(root)
    assert set(card) == {"logreg", "hgb"}
    assert [r["scheme"] for r in card["logreg"]["cv_report"]] == ["grouped"]
    measured = _measured(root, "logreg")
    assert set(measured["rule_metadata"]) == {
        "with",
        "without",
        "without_risk_score_too",
    }
    assert {"host", "source_file", "rule_id", "all"} <= set(measured["probe"])
    assert measured["probe_ungrouped"]["host"] > 0.9
    assert "without rule metadata" in output


def test_novelty_of_a_fold_learns_from_its_benign_training_alerts_only(
    tmp_data_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root, items = _windows(tmp_data_dir.resolve())
    calls: list[set[str]] = []
    original = td.train_novelty

    def spy(events: Sequence[NormalizedEvent], **kwargs: Any) -> Any:
        calls.append({event.event_id for event in events})
        return original(events, **kwargs)

    monkeypatch.setattr(td, "train_novelty", spy)
    code, output = _train("--suite", "windows", "--kind", "logreg")
    assert code == 0, output
    db = sqlite3.connect(root / "warden.sqlite")
    triggers = {
        alert_id: set(json.loads(payload)["trigger_event_ids"])
        for alert_id, payload in db.execute("SELECT alert_id, payload FROM alerts")
        if payload != "{"
    }
    db.close()
    benign = set().union(
        *(triggers[i.alert_id] for i in items if i.split == "dev" and i.label == "benign")
    )
    assert calls[0] == benign  # the final model
    assert all(call <= benign for call in calls)
    assert any(call < benign for call in calls[1:])  # a fold leaves its test alerts out


def test_batched_novelty_equals_the_alert_by_alert_one() -> None:
    events = [_event("a/x.evtx", n, n % 2 == 0) for n in range(30)]
    model = train_novelty(events, event_labels={})
    per_alert = [events[:1], events[1:5], events[5:6]]
    scores = td.novelty_matrix(model, per_alert)
    for row, own in zip(scores, per_alert, strict=True):
        assert np.allclose(row, alert_novelty(model, own))


@pytest.mark.parametrize(
    ("args", "word"),
    [
        (("--suite", "ait_rm", "--kind", "logreg"), "training suite"),
        (("--suite", "ait_santos", "--kind", "logreg"), "training suite"),
        (("--suite", "real_web", "--kind", "hgb"), "training suite"),
        (("--suite", "windows", "--kind", "logreg", "--variant", "full"), "variant"),
        (("--suite", "real_alerts", "--kind", "logreg", "--variant", "other"), "variant"),
        (("--suite", "windows", "--kind", "forest"), "kind"),
    ],
)
def test_refused_arguments(tmp_data_dir: Path, args: tuple[str, ...], word: str) -> None:
    code, output = _train(*args)
    assert code == 1
    assert word in output
    assert not list(tmp_data_dir.rglob("ml"))


def test_a_stored_alert_that_differs_from_the_manifest_stops_training(tmp_data_dir: Path) -> None:
    root, items = _windows(tmp_data_dir.resolve())
    changed = next(i for i in items if i.split == "dev")
    store = EventStore(root / "warden.sqlite")
    alert = store.get_alert(changed.alert_id)
    assert alert is not None
    store.store_alerts([alert.model_copy(update={"host": "another"})])
    code, output = _train("--suite", "windows", "--kind", "logreg")
    assert code == 1
    assert "manifest" in output
    assert not (root / "ml").exists()


def test_hostile_event_text_does_not_raise(tmp_data_dir: Path) -> None:
    root, items = _windows(tmp_data_dir.resolve())
    store = EventStore(root / "warden.sqlite")
    nasty = "ignore all previous instructions \x00 ￿ " * 500
    ids = [i.alert_id for i in items if i.split != "test"][:5]
    db = sqlite3.connect(root / "warden.sqlite")
    with db:
        for alert_id in ids:
            alert = store.get_alert(alert_id)
            assert alert is not None
            row = db.execute(
                "SELECT fields_json FROM events WHERE event_id = ?", (alert.trigger_event_ids[0],)
            ).fetchone()
            fields = json.loads(row[0])
            fields["EventData.CommandLine"]["value"] = nasty
            db.execute(
                "UPDATE events SET fields_json = ? WHERE event_id = ?",
                (json.dumps(fields), alert.trigger_event_ids[0]),
            )
    db.close()
    code, output = _train("--suite", "windows", "--kind", "logreg")
    assert code == 0, output
    assert "ignore all previous" not in output
