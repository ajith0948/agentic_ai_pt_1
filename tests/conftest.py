"""Shared pytest fixtures (TASKS T0.6).

Tests are hermetic by default: no provider keys leak in from the developer's environment, the
data directory is a temporary path, and settings/path caches are reset around every test.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from warden.ingest.event_store import EventStore
from warden.models.alerts import Alert
from warden.models.events import FieldValue, NormalizedEvent, Tier
from warden.paths import reset_caches

_PROVIDER_ENV_VARS = (
    "GEMINI_API_KEY",
    "GROQ_API_KEY",
    "OPENROUTER_API_KEY",
    "VT_API_KEY",
    "ABUSEIPDB_API_KEY",
    "WARDEN_DATA_DIR",
    "WARDEN_APPROVER_KEY_DIR",
)


@pytest.fixture(autouse=True)
def _hermetic_env(
    request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch
) -> Iterator[None]:
    # `live` tests use the developer's real keys on purpose, so they keep the environment.
    if request.node.get_closest_marker("live") is None:
        for name in _PROVIDER_ENV_VARS:
            monkeypatch.delenv(name, raising=False)
        # The automatic background worker is opt-in. An OS variable outranks `.env` in
        # pydantic-settings, so pinning it here keeps a developer who has enabled the worker in
        # their real `.env` from ever starting a real one inside a test (several UI tests render
        # Overview against the real data directory). A test that needs it on sets it itself.
        monkeypatch.setenv("WARDEN_WORKER_ENABLED", "false")
    reset_caches()
    yield
    reset_caches()


@pytest.fixture
def tmp_data_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A temporary ``WARDEN_DATA_DIR`` so tests never touch the real ``data/`` folder."""
    data = tmp_path / "data"
    monkeypatch.setenv("WARDEN_DATA_DIR", str(data))
    reset_caches()
    return data


# --- one synthetic case for the tool-server tests (TASKS T5.1) ----------------------------------
#
# Alert CASE_ID on host CASE_HOST, first_seen 12:00 and last_seen 12:02 UTC on 2026-10-03.
# Trigger evtx:0. Context evtx:1 and evtx:2. The other events are in the store but not in the case:
#   evtx:3  same host, 12:03, a child of process G1; its own GUID G3 has no handle in the case
#   evtx:4  same host, 13:00, outside a 5-minute window
#   evtx:5  OTHER-HOST, 12:01
#   evtx:6  same host, 12:02, a logon by bob, who has no handle in the case
# An earlier alert, CASE_EARLIER, on the same host and rule, first seen on 2026-10-01.

CASE_ID = "case-1"
CASE_EARLIER = "case-0"
CASE_HOST = "WS-FIN-07"
CASE_RULE = "5f1d8c2e-9a4b-4c1e-8f7a-2b3c4d5e6f70"
CASE_BASE = datetime(2026, 10, 3, 12, 0, 0, tzinfo=UTC)


def _guid(n: int) -> str:
    return f"{{00000000-0000-0000-0000-{n:012d}}}"


def _case_event(
    index: int,
    minutes: int,
    fields: dict[str, str],
    *,
    host: str = CASE_HOST,
    event_code: str = "1",
) -> NormalizedEvent:
    raw = f"<Event {index}>".encode()
    values = {"Computer": host, **fields}
    return NormalizedEvent(
        event_id=f"evtx:{index}",
        source="evtx",
        source_file="case.evtx",
        source_sha256="0" * 64,
        raw=raw,
        raw_sha256=hashlib.sha256(raw).hexdigest(),
        ts=CASE_BASE + timedelta(minutes=minutes),
        host=host,
        channel="Microsoft-Windows-Sysmon/Operational",
        event_code=event_code,
        fields={
            path: FieldValue(handle="$F1", path=path, value=value, tier=Tier.T1)
            for path, value in values.items()
        },
    )


def _case_events() -> list[NormalizedEvent]:
    image = {"EventData.Image": "C:\\Windows\\System32\\WindowsPowerShell\\powershell.exe"}
    return [
        _case_event(
            0,
            0,
            {
                **image,
                "EventData.ParentProcessGuid": _guid(0),
                "EventData.ProcessGuid": _guid(1),
            },
        ),
        _case_event(
            1,
            1,
            {"EventData.ParentProcessGuid": _guid(1), "EventData.ProcessGuid": _guid(2)},
        ),
        _case_event(
            2,
            2,
            {
                "EventData.TargetUserName": "alice",
                "EventData.LogonType": "3",
                "EventData.Status": "0x0",
            },
            event_code="4624",
        ),
        _case_event(
            3,
            3,
            {"EventData.ParentProcessGuid": _guid(1), "EventData.ProcessGuid": _guid(3)},
            event_code="3",
        ),
        _case_event(4, 60, {}),
        _case_event(5, 1, {}, host="OTHER-HOST"),
        _case_event(
            6,
            2,
            {
                "EventData.TargetUserName": "bob",
                "EventData.LogonType": "2",
                "EventData.Status": "0xC000006D",
            },
            event_code="4625",
        ),
    ]


def _alert(
    alert_id: str,
    first: datetime,
    last: datetime,
    trigger: list[str],
    context: list[str],
) -> Alert:
    return Alert(
        alert_id=alert_id,
        rule_id=CASE_RULE,
        rule_title="Encoded PowerShell",
        rule_level="high",
        rule_tags=["attack.execution", "attack.t1059.001"],
        family="powershell_execution",
        host=CASE_HOST,
        first_seen=first,
        last_seen=last,
        trigger_event_ids=trigger,
        context_event_ids=context,
    )


@pytest.fixture
def case_data_dir(tmp_data_dir: Path) -> Path:
    """A data directory whose event store holds the synthetic case described above."""
    tmp_data_dir.mkdir(parents=True)
    store = EventStore(tmp_data_dir / "warden.sqlite")
    store.insert_events(_case_events())
    store.store_alerts(
        [
            _alert(
                CASE_EARLIER,
                datetime(2026, 10, 1, 12, 0, tzinfo=UTC),
                datetime(2026, 10, 1, 12, 1, tzinfo=UTC),
                ["evtx:0"],
                [],
            ),
            _alert(
                CASE_ID,
                CASE_BASE,
                CASE_BASE + timedelta(minutes=2),
                ["evtx:0"],
                ["evtx:1", "evtx:2"],
            ),
        ]
    )
    return tmp_data_dir
