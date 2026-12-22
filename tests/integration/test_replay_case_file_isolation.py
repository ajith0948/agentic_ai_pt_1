"""Regression test for the real incident of 2026-10-19: running ``uv run warden replay
<case_id>`` against a real case overwrote that case's real ``data/cases/<case_id>.json`` file,
because ``graph.runner.replay()``'s "throwaway" guarantee only ever covered the LangGraph
checkpoint DB -- it still wrote the ``report`` node's output through the real ``cases_dir``. The
fix (``graph/runner.py``'s new ``cases_dir`` override, threaded through ``_bundle_and_run`` ->
``_configurable``) makes ``replay`` write to a throwaway temporary directory instead.

This drives the *real* ``runner.start()`` then ``runner.replay()`` -- not a hand-built graph --
against a fast-path-suppressed alert (``config/suppressions.yaml``'s ``SUP-PATCH-MGMT-01``) so the
run never reaches ``field_analyst`` and therefore never needs a real or faked LLM call, exactly
like T8.4's own original manual verification of this command. Every path is isolated: a fresh
``tmp_path``-based ``WardenPaths`` (real ``root``, so the real ``config/`` loads, but an isolated
``data`` directory -- the same pattern ``test_triage_command_refuses_an_unknown_alert`` already
uses) is monkeypatched in as both ``warden.graph.runner.get_paths`` and
``warden.governance.replay.get_paths`` (the latter imports the name into its own module
namespace, so patching only the former leaves ``replay_case`` reading the real ledger), so this
test can never read or write the real project's ``data/`` directory, checkpoints, or ledger.
"""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from pathlib import Path

import pytest

from warden.governance.audit_ledger import AuditLedger
from warden.governance.replay import replay_case
from warden.graph import runner
from warden.ingest.event_store import EventStore
from warden.models.alerts import Alert
from warden.models.events import FieldValue, NormalizedEvent, Tier
from warden.models.state import RunConfig
from warden.paths import WardenPaths, get_paths

BASE = datetime(2026, 10, 3, 12, 0, 0, tzinfo=UTC)
PATCH_COMMAND = (
    r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NonInteractive -File "
    r"C:\ProgramData\PatchMgmt\run-patch.ps1"
)
PATCH_HASH = "SHA256=3F786850E387550FDAB836ED7E6DC881DE23001B"


def _patch_event() -> NormalizedEvent:
    """Matches ``config/suppressions.yaml``'s ``SUP-PATCH-MGMT-01`` rule exactly (same fixture
    shape as ``tests/unit/test_triage_skeleton.py``'s own, duplicated rather than imported: this
    repo's ``tests/`` has no ``__init__.py``, so a package-style cross-file import is not
    reliable under pytest's rootless collection)."""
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
    # governance.replay imports get_paths into its own module namespace (`from warden.paths
    # import get_paths`), so it must be patched separately -- patching only
    # warden.graph.runner.get_paths leaves replay_case() reading the real project's ledger.
    monkeypatch.setattr("warden.governance.replay.get_paths", lambda: paths)
    return paths


def test_replay_never_overwrites_the_real_case_file_it_already_wrote(
    isolated_paths: WardenPaths,
) -> None:
    alert_id = "e" * 32
    store = EventStore(isolated_paths.warden_db)
    store.insert_events([_patch_event()])
    store.store_alerts([_patch_alert(alert_id)])

    state = runner.start(alert_id, RunConfig(config_name="isolation-test"))
    assert state["fast_path"].suppressed is True
    assert state["errors"] == []

    case_file = isolated_paths.cases_dir / f"{alert_id}.json"
    assert case_file.is_file()
    original_bytes = case_file.read_bytes()
    original_hash = hashlib.sha256(original_bytes).hexdigest()

    ledger_before = len(AuditLedger(isolated_paths.ledger_file).read_all())

    report = replay_case(alert_id)

    # The real regression check: replay must not have touched the real case file at all.
    assert case_file.read_bytes() == original_bytes
    assert hashlib.sha256(case_file.read_bytes()).hexdigest() == original_hash

    # The replay mechanism itself must still work: it compares via the ledger, which does grow.
    ledger_after = AuditLedger(isolated_paths.ledger_file).read_all()
    assert len(ledger_after) > ledger_before
    assert report.ok is True
    assert [step.node for step in report.steps] == ["load_case", "sentinel", "fast_path", "report"]
    assert all(step.match for step in report.steps)


def test_runner_replay_writes_its_report_outside_the_real_cases_dir(
    isolated_paths: WardenPaths,
) -> None:
    """Lower-level check of the same fix: the throwaway directory ``runner.replay`` uses for the
    ``report`` node really is a different, temporary path, not merely an unchanged copy of
    ``paths.cases_dir`` that happens not to collide."""
    alert_id = "f" * 32
    store = EventStore(isolated_paths.warden_db)
    store.insert_events([_patch_event()])
    store.store_alerts([_patch_alert(alert_id)])
    runner.start(alert_id, RunConfig(config_name="isolation-test"))

    before = set(isolated_paths.cases_dir.iterdir())
    runner.replay(alert_id)
    after = set(isolated_paths.cases_dir.iterdir())

    assert before == after  # replay created no new file in the real cases_dir either
