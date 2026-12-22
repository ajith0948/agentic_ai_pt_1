"""Retry-safety regression tests for ``graph/runner.py`` (2026-10-24 directive, item 4/5): a
case file's existence must not automatically mean processing succeeded, and retrying a case must
never silently discard a pending human decision or accumulate a previous attempt's stale
``errors``/``evidence`` onto a fresh run.

Drives the *real* ``runner.start()`` against an isolated ``WardenPaths`` (same pattern
``test_replay_case_file_isolation.py`` already uses: a fresh ``tmp_path``-based checkpoint/ledger/
event-store, with the real, checked-in ``config/`` still loading via the real ``root``), so these
tests can never read or write the real project's ``data/`` directory. Checkpoint seeding uses
LangGraph's own ``update_state`` (writes channel values directly, no node runs, no LLM/tool call
needed) against the *real* ``build_graph()`` -- the same graph ``runner.load``/``runner.start``
themselves read and write, so the seeded state has the exact shape those functions expect.
"""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from pathlib import Path

import pytest
from langgraph.checkpoint.sqlite import SqliteSaver

from warden.graph import runner
from warden.graph.build import build_graph
from warden.graph.runner import CaseAlreadyInProgress, reset_checkpoint
from warden.ingest.event_store import EventStore
from warden.models.alerts import Alert
from warden.models.events import FieldValue, NormalizedEvent, Tier
from warden.models.state import NodeError, RunConfig
from warden.paths import WardenPaths, get_paths

BASE = datetime(2026, 10, 3, 12, 0, 0, tzinfo=UTC)
PATCH_COMMAND = (
    r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NonInteractive -File "
    r"C:\ProgramData\PatchMgmt\run-patch.ps1"
)
PATCH_HASH = "SHA256=3F786850E387550FDAB836ED7E6DC881DE23001B"


def _patch_event() -> NormalizedEvent:
    """A fast-path-suppressed event (``config/suppressions.yaml``'s ``SUP-PATCH-MGMT-01``), so a
    run through it never reaches ``field_analyst`` and needs no real or faked LLM call -- same
    fixture shape as ``test_replay_case_file_isolation.py``'s own, duplicated for the same reason
    stated there (no ``tests/__init__.py``, so cross-file import is unreliable here)."""
    fields = {
        "Computer": FieldValue(handle="$F1", path="Computer", value="PATCH-MGMT-01", tier=Tier.T0),
        "EventData.CommandLine": FieldValue(
            handle="$F1", path="EventData.CommandLine", value=PATCH_COMMAND, tier=Tier.T1
        ),
        "EventData.Hashes": FieldValue(
            handle="$F1", path="EventData.Hashes", value=PATCH_HASH, tier=Tier.T0
        ),
    }
    raw = b"patch-mgmt-record"
    return NormalizedEvent(
        event_id="evtx:0",
        source="evtx",
        source_file="patch.evtx",
        source_sha256="c" * 64,
        raw=raw,
        raw_sha256=hashlib.sha256(raw).hexdigest(),
        ts=BASE,
        host="PATCH-MGMT-01",
        channel="Security",
        event_code="4688",
        fields=fields,
    )


def _patch_alert(alert_id: str) -> Alert:
    return Alert(
        alert_id=alert_id,
        rule_id="5f1d8c2e-9a4b-4c1e-8f7a-2b3c4d5e6f70",
        rule_title="Suspicious PowerShell execution",
        rule_level="medium",
        rule_tags=["attack.execution"],
        family="powershell_execution",
        host="PATCH-MGMT-01",
        first_seen=BASE,
        last_seen=BASE,
        trigger_event_ids=["evtx:0"],
        context_event_ids=["evtx:0"],
    )


@pytest.fixture
def isolated_paths(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> WardenPaths:
    real_root = get_paths().root
    paths = WardenPaths(root=real_root, data=tmp_path / "data", approver_key_dir=tmp_path / "keys")
    paths.ensure_dir(paths.data)
    paths.ensure_parent(paths.kb_chunks_file).write_text("", encoding="utf-8")
    monkeypatch.setattr("warden.graph.runner.get_paths", lambda: paths)
    return paths


def _seed_checkpoint(paths: WardenPaths, case_id: str, values: dict) -> None:
    with SqliteSaver.from_conn_string(str(paths.checkpoints_db)) as saver:
        build_graph(checkpointer=saver).update_state(
            {"configurable": {"thread_id": case_id}}, values
        )


def test_start_refuses_a_case_currently_paused_for_human_review(
    isolated_paths: WardenPaths,
) -> None:
    alert_id = "a" * 32
    EventStore(isolated_paths.warden_db).store_alerts([_patch_alert(alert_id)])
    _seed_checkpoint(isolated_paths, alert_id, {"case_id": alert_id})  # no report_path: paused

    with pytest.raises(CaseAlreadyInProgress):
        runner.start(alert_id, RunConfig(config_name="retry-safety-test"))


def test_start_resets_a_failed_cases_checkpoint_so_a_retry_does_not_accumulate_stale_errors(
    isolated_paths: WardenPaths,
) -> None:
    """The bug this guards: LangGraph does not clear a thread's reducer-merged channels just
    because a fresh initial dict is passed to ``invoke`` -- without ``reset_checkpoint``, a
    retried case's ``errors``/``evidence`` would keep piling the previous failed attempt's
    leftovers onto every later run, forever."""
    alert_id = "b" * 32
    store = EventStore(isolated_paths.warden_db)
    store.insert_events([_patch_event()])
    store.store_alerts([_patch_alert(alert_id)])
    stale_error = NodeError(
        node="field_analyst", error_type="NeedsHuman", message="stale: ollama was unavailable"
    )
    # A previous, finished (report_path set) but failed (errors non-empty) attempt.
    _seed_checkpoint(
        isolated_paths,
        alert_id,
        {"case_id": alert_id, "errors": [stale_error], "report_path": "stale/path.md"},
    )

    result = runner.start(alert_id, RunConfig(config_name="retry-safety-test"))

    assert result["errors"] == []
    assert result["fast_path"].suppressed is True
    assert Path(result["report_path"]).is_file()


def test_reset_checkpoint_is_a_no_op_for_an_id_with_no_checkpoint(
    isolated_paths: WardenPaths,
) -> None:
    reset_checkpoint("never-seen-before")  # must not raise
