"""governance/run_history.py (WARDEN judge-ready UI pass): a minimal, separate-from-the-ledger,
append-only JSONL store for ad-hoc operational actions (triage/ingest/detect/verification-center
runs), read back by the Experiments and Verification Center pages."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

from warden.governance.run_history import RunHistoryStore, RunRecord, new_run_id, record_run


def test_list_all_is_empty_with_no_file_yet(tmp_path: Path) -> None:
    store = RunHistoryStore(tmp_path / "run_history.jsonl")
    assert store.list_all() == []


def test_append_then_list_all_round_trips(tmp_path: Path) -> None:
    store = RunHistoryStore(tmp_path / "run_history.jsonl")
    record = RunRecord(
        run_id=new_run_id(),
        run_type="ledger_verify",
        label="warden ledger verify",
        started_at="2026-10-18T10:00:00+00:00",
        finished_at="2026-10-18T10:00:01+00:00",
        duration_s=1.0,
        status="success",
        command=["uv", "run", "warden", "ledger", "verify"],
        exit_code=0,
        detail="ledger OK: 58 entries",
    )
    store.append(record)
    assert store.list_all() == [record]


def test_list_all_sorts_most_recently_finished_first(tmp_path: Path) -> None:
    store = RunHistoryStore(tmp_path / "run_history.jsonl")
    older = RunRecord(
        run_id="a",
        run_type="doctor_offline",
        label="older",
        started_at="2026-10-17T10:00:00+00:00",
        finished_at="2026-10-17T10:00:01+00:00",
        duration_s=1.0,
        status="success",
    )
    newer = RunRecord(
        run_id="b",
        run_type="doctor_offline",
        label="newer",
        started_at="2026-10-18T10:00:00+00:00",
        finished_at="2026-10-18T10:00:01+00:00",
        duration_s=1.0,
        status="success",
    )
    store.append(older)
    store.append(newer)
    assert [r.run_id for r in store.list_all()] == ["b", "a"]


def test_list_all_puts_the_last_appended_first_for_equal_timestamps(tmp_path: Path) -> None:
    """The Windows clock often stamps consecutive runs with the same time. The later append is the
    more recent run, so newest-first must put it first."""
    store = RunHistoryStore(tmp_path / "run_history.jsonl")
    for run_id in ("a", "b", "c"):
        store.append(
            RunRecord(
                run_id=run_id,
                run_type="doctor_offline",
                label=run_id,
                started_at="2026-10-18T10:00:00+00:00",
                finished_at="2026-10-18T10:00:01+00:00",
                duration_s=1.0,
                status="success",
            )
        )
    assert [r.run_id for r in store.list_all()] == ["c", "b", "a"]


def test_get_finds_a_record_by_run_id(tmp_path: Path) -> None:
    store = RunHistoryStore(tmp_path / "run_history.jsonl")
    record = RunRecord(
        run_id="target",
        run_type="test_suite",
        label="pytest",
        started_at="2026-10-18T10:00:00+00:00",
        finished_at="2026-10-18T10:00:01+00:00",
        duration_s=1.0,
        status="failed",
        exit_code=1,
    )
    store.append(record)
    assert store.get("target") == record
    assert store.get("missing") is None


def test_record_run_computes_real_elapsed_duration(tmp_path: Path) -> None:
    store = RunHistoryStore(tmp_path / "run_history.jsonl")
    started = datetime.now(UTC) - timedelta(seconds=2)
    record = record_run(
        store,
        run_type="data_ingest",
        label="warden data ingest",
        started_at=started,
        status="success",
        command=["uv", "run", "warden", "data", "ingest"],
        exit_code=0,
        detail="stored 1322 events",
    )
    assert record.duration_s >= 2.0
    assert record.command == ["uv", "run", "warden", "data", "ingest"]
    assert store.get(record.run_id) == record


def test_record_run_defaults_command_and_extra_to_empty(tmp_path: Path) -> None:
    store = RunHistoryStore(tmp_path / "run_history.jsonl")
    record = record_run(
        store,
        run_type="triage",
        label="triage b1cc9484...",
        started_at=datetime.now(UTC),
        status="success",
        case_id="b1cc948482384b34a472ff591430a9ea",
    )
    assert record.command == []
    assert record.extra == {}
    assert record.case_id == "b1cc948482384b34a472ff591430a9ea"


def test_each_new_run_id_is_distinct() -> None:
    assert new_run_id() != new_run_id()
