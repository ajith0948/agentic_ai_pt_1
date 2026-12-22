"""``eval.bench_builder``: label resolution, deterministic stratified split, manifest freeze/load,
and the full ``run_build_bench`` pipeline against the real shipped dataset config (REQUIREMENTS
§6.2, TASKS T9.1).
"""

from __future__ import annotations

import csv
import hashlib
from datetime import UTC, datetime
from pathlib import Path

import pytest

from warden.eval.bench_builder import (
    BenchBuilderError,
    alert_sha256,
    build_manifest,
    export_review_candidates,
    freeze,
    load_bench_manifest,
    resolve_labels,
    resolve_missing_label_ids,
    run_build_bench,
    stratified_split,
)
from warden.eval.labeling import load_manual_labels
from warden.ingest.event_store import EventStore
from warden.models.alerts import Alert
from warden.models.bench import AutoLabelResult, KappaResult, ManualLabelResolution
from warden.models.events import NormalizedEvent
from warden.paths import get_paths

BASE = datetime(2026, 10, 14, 9, 0, tzinfo=UTC)
_EMPTY_MANUAL = ManualLabelResolution(
    resolved={},
    unresolved_alert_ids=[],
    kappa=KappaResult(kappa=None, n_items=0, rater_a="", rater_b=""),
)


def _alert(alert_id: str, *, family: str = "powershell_execution") -> Alert:
    return Alert(
        alert_id=alert_id,
        rule_id="r1",
        rule_title="Test rule",
        rule_level="high",
        rule_tags=[],
        family=family,
        host="HOST-1",
        first_seen=BASE,
        last_seen=BASE,
        trigger_event_ids=[],
        context_event_ids=[],
    )


def _event(event_id: str, source_file: str) -> NormalizedEvent:
    raw = f"{event_id}:{source_file}".encode()
    return NormalizedEvent(
        event_id=event_id,
        source="evtx",
        source_file=source_file,
        source_sha256="0" * 64,
        raw=raw,
        raw_sha256=hashlib.sha256(raw).hexdigest(),
        ts=BASE,
        host="HOST-1",
        fields={},
    )


# --- resolve_labels ----------------------------------------------------------------------------


def test_resolve_labels_passes_through_a_manual_only_label() -> None:
    manual = ManualLabelResolution(
        resolved={"A1": "suspicious"},
        unresolved_alert_ids=[],
        kappa=KappaResult(kappa=None, n_items=0, rater_a="", rater_b=""),
    )
    resolved, conflicts = resolve_labels([], manual)
    assert resolved == {"A1": "suspicious"}
    assert conflicts == []


def test_resolve_labels_auto_wins_and_reports_a_conflict_on_disagreement() -> None:
    manual = ManualLabelResolution(
        resolved={"A1": "benign"},
        unresolved_alert_ids=[],
        kappa=KappaResult(kappa=None, n_items=0, rater_a="", rater_b=""),
    )
    auto = [AutoLabelResult(alert_id="A1", label="malicious", reason="matched technique")]
    resolved, conflicts = resolve_labels(auto, manual)
    assert resolved == {"A1": "malicious"}
    assert len(conflicts) == 1
    assert conflicts[0].alert_id == "A1"
    assert conflicts[0].auto_label == "malicious"
    assert conflicts[0].manual_label == "benign"


def test_resolve_labels_agreement_produces_no_conflict() -> None:
    manual = ManualLabelResolution(
        resolved={"A1": "benign"},
        unresolved_alert_ids=[],
        kappa=KappaResult(kappa=None, n_items=0, rater_a="", rater_b=""),
    )
    auto = [AutoLabelResult(alert_id="A1", label="benign", reason="benign source")]
    resolved, conflicts = resolve_labels(auto, manual)
    assert resolved == {"A1": "benign"}
    assert conflicts == []


def test_resolve_labels_ignores_an_ambiguous_auto_result() -> None:
    auto = [AutoLabelResult(alert_id="A1", label=None, reason="unresolved source")]
    resolved, conflicts = resolve_labels(auto, _EMPTY_MANUAL)
    assert resolved == {}
    assert conflicts == []


# --- stratified_split ----------------------------------------------------------------------


def test_stratified_split_is_deterministic_for_the_same_seed() -> None:
    items = [(f"A{i}", "family1", "malicious") for i in range(10)]
    split_a = stratified_split(items, seed=42)
    split_b = stratified_split(items, seed=42)
    assert split_a == split_b


def test_stratified_split_covers_every_alert_exactly_once() -> None:
    items = [(f"A{i}", "family1", "malicious") for i in range(7)] + [
        (f"B{i}", "family2", "benign") for i in range(5)
    ]
    split = stratified_split(items, seed=1)
    assert set(split) == {alert_id for alert_id, *_ in items}
    assert all(value in ("dev", "test") for value in split.values())


def test_stratified_split_cuts_an_even_pair_evenly_at_half() -> None:
    items = [("A1", "family1", "malicious"), ("A2", "family1", "malicious")]
    split = stratified_split(items, seed=1, dev_fraction=0.5)
    assert sorted(split.values()) == ["dev", "test"]


def test_stratified_split_rejects_an_out_of_range_dev_fraction() -> None:
    with pytest.raises(BenchBuilderError):
        stratified_split([("A1", "f", "malicious")], seed=1, dev_fraction=1.5)
    with pytest.raises(BenchBuilderError):
        stratified_split([("A1", "f", "malicious")], seed=1, dev_fraction=0.0)


def test_stratified_split_is_independent_per_stratum() -> None:
    """A tiny benign stratum does not change a separate, larger malicious stratum's split."""
    malicious_items = [(f"M{i}", "family1", "malicious") for i in range(8)]
    split_alone = stratified_split(malicious_items, seed=7)
    split_with_extra = stratified_split([*malicious_items, ("B1", "family1", "benign")], seed=7)
    for alert_id in split_alone:
        assert split_alone[alert_id] == split_with_extra[alert_id]


# --- alert_sha256 --------------------------------------------------------------------------


def test_alert_sha256_is_deterministic() -> None:
    alert = _alert("A1")
    assert alert_sha256(alert) == alert_sha256(_alert("A1"))


def test_alert_sha256_differs_for_different_content() -> None:
    assert alert_sha256(_alert("A1")) != alert_sha256(_alert("A2"))


# --- build_manifest ------------------------------------------------------------------------


def test_build_manifest_reports_missing_labels_and_excludes_them() -> None:
    alerts = {"A1": _alert("A1"), "A2": _alert("A2")}
    auto = [AutoLabelResult(alert_id="A1", label="malicious", reason="ok")]
    report = build_manifest(
        alerts=alerts, auto_results=auto, manual=_EMPTY_MANUAL, seed=1, created_at="2026-10-14"
    )
    assert report.missing_label_alert_ids == ["A2"]
    assert [item.alert_id for item in report.manifest.items] == ["A1"]


def test_build_manifest_rebuild_from_identical_inputs_is_bit_identical(tmp_path: Path) -> None:
    alerts = {f"A{i}": _alert(f"A{i}", family="family1") for i in range(6)}
    auto = [
        AutoLabelResult(alert_id=alert_id, label="malicious", reason="ok") for alert_id in alerts
    ]
    report_1 = build_manifest(
        alerts=alerts, auto_results=auto, manual=_EMPTY_MANUAL, seed=99, created_at="2026-10-14"
    )
    report_2 = build_manifest(
        alerts=alerts, auto_results=auto, manual=_EMPTY_MANUAL, seed=99, created_at="2026-10-14"
    )
    path_1, path_2 = tmp_path / "m1.json", tmp_path / "m2.json"
    freeze(report_1.manifest, path_1)
    freeze(report_2.manifest, path_2)
    assert path_1.read_bytes() == path_2.read_bytes()


def test_build_manifest_raises_on_a_resolved_label_for_an_unknown_alert() -> None:
    manual = ManualLabelResolution(
        resolved={"ghost": "benign"},
        unresolved_alert_ids=[],
        kappa=KappaResult(kappa=None, n_items=0, rater_a="", rater_b=""),
    )
    with pytest.raises(BenchBuilderError):
        build_manifest(alerts={}, auto_results=[], manual=manual, seed=1, created_at="2026-10-14")


# --- freeze / load_bench_manifest -----------------------------------------------------------


def test_freeze_then_load_bench_manifest_round_trips(tmp_path: Path) -> None:
    alerts = {"A1": _alert("A1")}
    auto = [AutoLabelResult(alert_id="A1", label="benign", reason="ok")]
    report = build_manifest(
        alerts=alerts, auto_results=auto, manual=_EMPTY_MANUAL, seed=1, created_at="2026-10-14"
    )
    path = tmp_path / "manifest.json"
    freeze(report.manifest, path)
    loaded = load_bench_manifest(path)
    assert loaded == report.manifest


def test_load_bench_manifest_rejects_malformed_json(tmp_path: Path) -> None:
    path = tmp_path / "manifest.json"
    path.write_text("not json", encoding="utf-8")
    with pytest.raises(BenchBuilderError):
        load_bench_manifest(path)


# --- resolve_missing_label_ids / export_review_candidates ----------------------------------


def test_resolve_missing_label_ids_excludes_an_auto_labelled_alert() -> None:
    alerts = {"A1": _alert("A1"), "A2": _alert("A2")}
    auto = [AutoLabelResult(alert_id="A1", label="malicious", reason="ok")]
    assert resolve_missing_label_ids(alerts, auto, None) == ["A2"]


def test_resolve_missing_label_ids_honours_a_manual_labels_csv(tmp_path: Path) -> None:
    alerts = {"A1": _alert("A1"), "A2": _alert("A2")}
    auto = [AutoLabelResult(alert_id="A1", label=None, reason="unresolved source")]
    csv_path = tmp_path / "manual.csv"
    csv_path.write_text(
        "alert_id,reviewer_id,label,note\nA1,alice,suspicious,dual-use\nA1,bob,suspicious,agree\n",
        encoding="utf-8",
    )
    assert resolve_missing_label_ids(alerts, auto, csv_path) == ["A2"]


def test_export_review_candidates_writes_a_reviewer_ready_template(tmp_path: Path) -> None:
    alert = _alert("A1", family="suspicious_process_lolbin").model_copy(
        update={"rule_tags": ["attack.execution", "attack.t1059.001"], "host": "HOST-7"}
    )
    auto = [AutoLabelResult(alert_id="A1", label=None, reason="no verified technique on file yet")]
    path = tmp_path / "review_candidates.csv"
    export_review_candidates({"A1": alert}, auto, ["A1"], path)

    rows = list(csv.DictReader(path.read_text(encoding="utf-8").splitlines()))
    assert len(rows) == 1
    row = rows[0]
    assert row["alert_id"] == "A1"
    assert row["reviewer_id"] == ""
    assert row["label"] == ""
    assert row["note"] == ""
    assert row["family"] == "suspicious_process_lolbin"
    assert row["rule_tags"] == "attack.execution|attack.t1059.001"
    assert row["host"] == "HOST-7"
    assert row["auto_label_reason"] == "no verified technique on file yet"


def test_export_review_candidates_is_sorted_and_scoped_to_safe_alert_fields(
    tmp_path: Path,
) -> None:
    alerts = {"B2": _alert("B2"), "A1": _alert("A1")}
    path = tmp_path / "review_candidates.csv"
    export_review_candidates(alerts, [], ["B2", "A1"], path)

    rows = list(csv.DictReader(path.read_text(encoding="utf-8").splitlines()))
    assert [row["alert_id"] for row in rows] == ["A1", "B2"]
    # Only ever the fixed Alert-derived column set below -- never a NormalizedEvent's raw bytes,
    # so no attacker-controlled log text can reach this file (ARCHITECTURE §6).
    assert set(rows[0]) == {
        "alert_id",
        "reviewer_id",
        "label",
        "note",
        "family",
        "rule_title",
        "rule_level",
        "rule_tags",
        "host",
        "first_seen",
        "auto_label_reason",
    }


def test_export_review_candidates_rejects_an_id_missing_from_alerts(tmp_path: Path) -> None:
    path = tmp_path / "review_candidates.csv"
    with pytest.raises(BenchBuilderError):
        export_review_candidates({}, [], ["ghost"], path)


def test_export_review_candidates_round_trips_into_load_manual_labels(tmp_path: Path) -> None:
    """The exported file's header is exactly what `load_manual_labels` requires, so a reviewer
    can fill in reviewer_id/label/note and feed the same file back via --manual-labels."""
    auto = [AutoLabelResult(alert_id="A1", label=None, reason="unresolved source")]
    path = tmp_path / "review_candidates.csv"
    export_review_candidates({"A1": _alert("A1")}, auto, ["A1"], path)

    rows = list(csv.DictReader(path.read_text(encoding="utf-8").splitlines()))
    rows[0]["reviewer_id"] = "alice"
    rows[0]["label"] = "suspicious"
    rows[0]["note"] = "dual-use activity"
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)

    manual_rows = load_manual_labels(path)
    assert len(manual_rows) == 1
    assert manual_rows[0].alert_id == "A1"
    assert manual_rows[0].reviewer_id == "alice"
    assert manual_rows[0].label == "suspicious"


# --- run_build_bench (against the real shipped dataset config) ------------------------------


def test_run_build_bench_against_the_real_shipped_dataset_config(tmp_data_dir: Path) -> None:
    paths = get_paths()
    store = EventStore(paths.warden_db)
    store.insert_events(
        [
            _event("E-benign", "OpenSSH_2k.log"),  # loghub -> benign
            _event("E-malicious", "4104-psremoting-windows-powershell.log"),  # splunk T1059.001
            _event("E-unknown", "no-such-file.log"),  # not in any configured dataset source
        ]
    )
    benign_alert = Alert(
        alert_id="b" * 32,
        rule_id="r1",
        rule_title="SSH login",
        rule_level="low",
        rule_tags=[],
        family="auth_brute_force",
        host="HOST-1",
        first_seen=BASE,
        last_seen=BASE,
        trigger_event_ids=["E-benign"],
        context_event_ids=[],
    )
    malicious_alert = Alert(
        alert_id="c" * 32,
        rule_id="r2",
        rule_title="Encoded PowerShell",
        rule_level="high",
        rule_tags=["attack.t1059.001"],
        family="powershell_execution",
        host="HOST-1",
        first_seen=BASE,
        last_seen=BASE,
        trigger_event_ids=["E-malicious"],
        context_event_ids=[],
    )
    unknown_alert = Alert(
        alert_id="d" * 32,
        rule_id="r3",
        rule_title="Admin ran whoami",
        rule_level="medium",
        rule_tags=[],
        family="suspicious_process",
        host="HOST-1",
        first_seen=BASE,
        last_seen=BASE,
        trigger_event_ids=["E-unknown"],
        context_event_ids=[],
    )
    store.store_alerts([benign_alert, malicious_alert, unknown_alert])

    csv_path = paths.data / "manual_labels.csv"
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    csv_path.write_text(
        "alert_id,reviewer_id,label,note\n"
        f"{unknown_alert.alert_id},alice,suspicious,dual-use\n"
        f"{unknown_alert.alert_id},bob,suspicious,agree\n",
        encoding="utf-8",
    )

    report = run_build_bench(
        paths, store, manual_labels_csv=csv_path, seed=7, created_at="2026-10-14"
    )

    assert report.missing_label_alert_ids == []
    assert report.conflicts == []
    by_id = {item.alert_id: item for item in report.manifest.items}
    assert by_id[benign_alert.alert_id].label == "benign"
    assert by_id[malicious_alert.alert_id].label == "malicious"
    assert by_id[unknown_alert.alert_id].label == "suspicious"
