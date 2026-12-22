"""ui/verification_center.py (WARDEN judge-ready UI pass): the Verification Center's fixed,
allow-listed check registry and safe subprocess/direct-call execution -- never an arbitrary shell
command. Pytest-subprocess-backed checks are exercised through the internal ``_run_tool``/
``_run_pytest`` helpers with tiny fake commands rather than a real nested pytest invocation, to
keep this test fast and avoid recursive-pytest fragility; the registry wiring itself (which checks
exist, which are live, how ``run_checks`` records history) is what this test verifies end to end.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from warden.governance.run_history import RunHistoryStore
from warden.ingest.event_store import EventStore
from warden.paths import WardenPaths, get_paths
from warden.ui import verification_center as vc


def test_every_check_id_is_unique() -> None:
    ids = [check.check_id for check in vc.CHECKS]
    assert len(ids) == len(set(ids))


def test_checks_by_id_matches_the_registry() -> None:
    assert set(vc.CHECKS_BY_ID) == {check.check_id for check in vc.CHECKS}


def test_safe_offline_check_ids_are_never_live() -> None:
    for check_id in vc.SAFE_OFFLINE_CHECK_IDS:
        assert vc.CHECKS_BY_ID[check_id].is_live is False


def test_exactly_one_check_is_marked_live() -> None:
    live_ids = [check.check_id for check in vc.CHECKS if check.is_live]
    assert live_ids == ["provider_live"]


def test_run_tool_reports_success_and_captures_output() -> None:
    outcome = vc._run_tool(get_paths(), [sys.executable, "-c", "print('hello')"], timeout_s=10.0)
    assert outcome.status == "success"
    assert outcome.exit_code == 0
    assert "hello" in outcome.output_tail


def test_run_tool_reports_failed_on_a_nonzero_exit_code() -> None:
    outcome = vc._run_tool(
        get_paths(), [sys.executable, "-c", "import sys; sys.exit(3)"], timeout_s=10.0
    )
    assert outcome.status == "failed"
    assert outcome.exit_code == 3


def test_run_tool_reports_failed_on_a_timeout_without_raising() -> None:
    outcome = vc._run_tool(
        get_paths(), [sys.executable, "-c", "import time; time.sleep(5)"], timeout_s=0.2
    )
    assert outcome.status == "failed"
    assert outcome.exit_code is None
    assert "timed out" in outcome.detail


def test_check_offline_doctor_runs_and_returns_a_real_detail(tmp_data_dir: Path) -> None:
    outcome = vc._check_offline_doctor(get_paths())
    assert outcome.command == []
    assert "python" in outcome.detail


def test_check_ledger_verify_on_an_empty_ledger_is_success(tmp_data_dir: Path) -> None:
    outcome = vc._check_ledger_verify(get_paths())
    assert outcome.status == "success"
    assert "0 entries" in outcome.detail


def test_check_bench_preview_never_writes_the_manifest(tmp_data_dir: Path) -> None:
    paths = get_paths()
    EventStore(paths.warden_db)  # ensure the db exists, no alerts needed for this check
    outcome = vc._check_bench_preview(paths)
    assert outcome.status == "success"
    assert not paths.bench_manifest_file.exists()


def test_run_checks_records_one_run_history_entry_per_check(tmp_data_dir: Path) -> None:
    paths = get_paths()
    history = RunHistoryStore(paths.run_history_file)
    results = vc.run_checks(paths, ["offline_doctor", "ledger_verify"], history=history)
    assert [spec.check_id for spec, _outcome in results] == ["offline_doctor", "ledger_verify"]
    records = history.list_all()
    assert len(records) == 2
    assert {r.run_type for r in records} == {"doctor_offline", "ledger_verify"}


def test_run_checks_raises_on_an_unknown_check_id_instead_of_skipping_it(tmp_path: Path) -> None:
    paths = WardenPaths(root=tmp_path, data=tmp_path / "data", approver_key_dir=tmp_path / "keys")
    history = RunHistoryStore(paths.run_history_file)
    with pytest.raises(KeyError):
        vc.run_checks(paths, ["not_a_real_check"], history=history)
