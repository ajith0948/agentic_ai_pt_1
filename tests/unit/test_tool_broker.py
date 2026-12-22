"""Tool Broker logic: the gate, limits, timeouts, cassette, ledger and result schemas (TASKS T5.3).

Test-first. The transport is a fake, so nothing here starts a server or touches the network. The
stdio transport is exercised in tests/integration/test_tool_broker.py.
"""

from __future__ import annotations

import asyncio
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from warden.governance.audit_ledger import AuditLedger
from warden.ingest.event_store import EventStore
from warden.llm.cassette import Cassette
from warden.models.config_models import ToolPolicyConfig
from warden.models.field_analysis import ExtractedIOC
from warden.models.tools import SearchEventsResult
from warden.paths import get_paths
from warden.tools.broker import RESULT_MODELS, RateLimiter, ServerUnavailable, ToolBroker, ToolReply
from warden.tools.case import CaseScope, load_case_scope
from warden.tools.validation import RefusalReason, ToolCallRefused, load_tool_policy

CASE_ID = "case-1"
CASE_HOST = "WS-FIN-07"
RAW_T2 = "powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAG5ldy1vYmplY3Q="
POLICY = load_tool_policy(get_paths().config / "tool_policy.yaml")
EMPTY_SEARCH: dict[str, Any] = {
    "host_handle": "$H1",
    "window_start": "2026-10-03T11:55:00+00:00",
    "window_end": "2026-10-03T12:07:00+00:00",
    "events": [],
    "total": 0,
    "truncated": False,
}


class FakeClock:
    """A monotonic clock that only moves when the broker sleeps."""

    def __init__(self) -> None:
        self.now = 1000.0
        self.slept: list[float] = []

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += seconds


class FakeTransport:
    """Stands in for the stdio transport. Records every call it receives."""

    def __init__(
        self,
        reply: ToolReply | None = None,
        *,
        delay_s: float = 0.0,
        error: Exception | None = None,
    ) -> None:
        self.reply = reply if reply is not None else ToolReply(EMPTY_SEARCH, is_error=False)
        self.delay_s = delay_s
        self.error = error
        self.calls: list[tuple[str, str, dict[str, Any]]] = []
        self.closed = False

    async def call(self, server: str, tool: str, arguments: dict[str, Any]) -> ToolReply:
        self.calls.append((server, tool, dict(arguments)))
        if self.delay_s:
            await asyncio.sleep(self.delay_s)
        if self.error is not None:
            raise self.error
        return self.reply

    async def close(self) -> None:
        self.closed = True


@pytest.fixture
def scope(case_data_dir: Path) -> CaseScope:
    return load_case_scope(EventStore(case_data_dir / "warden.sqlite"), CASE_ID)


@pytest.fixture
def ledger(tmp_path: Path) -> AuditLedger:
    return AuditLedger(tmp_path / "ledger.jsonl")


def _cassette(tmp_path: Path, mode: str = "live") -> Cassette:
    return Cassette(tmp_path / "llm.sqlite", mode=mode)  # type: ignore[arg-type]


def _search(scope: CaseScope) -> dict[str, object]:
    host = scope.handle_for("H", CASE_HOST)
    assert host is not None
    return {"case_id": CASE_ID, "host": host, "window_minutes": 5}


def _broker(
    scope: CaseScope,
    *,
    transport: FakeTransport,
    ledger: AuditLedger,
    cassette: Cassette,
    policy: ToolPolicyConfig = POLICY,
    iocs: list[ExtractedIOC] | None = None,
    clock: FakeClock | None = None,
    timeout_s: float | None = None,
) -> ToolBroker:
    return ToolBroker(
        policy=policy,
        scope=scope,
        iocs=iocs or [],
        cassette=cassette,
        ledger=ledger,
        transport=transport,  # type: ignore[arg-type]
        clock=clock if clock is not None else FakeClock(),
        sleep=clock.sleep if clock is not None else (lambda _seconds: None),
        timeout_s=timeout_s,
    )


def _refusal(
    broker: ToolBroker, node: str, tool: str, arguments: dict[str, object]
) -> RefusalReason:
    with pytest.raises(ToolCallRefused) as excinfo:
        broker.call(node, tool, arguments)
    return excinfo.value.reason


# --- the gate comes first -------------------------------------------------------------------


def test_a_refused_call_never_reaches_the_transport(
    scope: CaseScope, ledger: AuditLedger, tmp_path: Path
) -> None:
    transport = FakeTransport()
    with _broker(scope, transport=transport, ledger=ledger, cassette=_cassette(tmp_path)) as broker:
        reason = _refusal(broker, "field_analyst", "siem.search_events", _search(scope))
    assert reason is RefusalReason.NOT_ALLOWLISTED
    assert transport.calls == []
    assert [entry.data["refusal"] for entry in ledger.read_all()] == ["not_allowlisted"]


def test_an_allowed_call_returns_the_validated_result(
    scope: CaseScope, ledger: AuditLedger, tmp_path: Path
) -> None:
    transport = FakeTransport()
    with _broker(scope, transport=transport, ledger=ledger, cassette=_cassette(tmp_path)) as broker:
        result = broker.call("gather", "siem.search_events", _search(scope))
    assert isinstance(result, SearchEventsResult)
    assert result.total == 0
    assert transport.calls == [("siem", "search_events", _search(scope))]
    entry = ledger.read_all()[0]
    assert entry.kind == "tool_call"
    assert entry.node == "gather"
    assert entry.data["outcome"] == "ok"
    assert entry.data["source"] == "live"


def test_a_raw_t2_argument_is_refused_before_any_call(
    scope: CaseScope, ledger: AuditLedger, tmp_path: Path
) -> None:
    raw_scope = replace(scope, untrusted_values=scope.untrusted_values | {RAW_T2})
    transport = FakeTransport()
    with _broker(
        raw_scope, transport=transport, ledger=ledger, cassette=_cassette(tmp_path)
    ) as broker:
        reason = _refusal(broker, "retrieve_kb", "kb.search", {"query": RAW_T2})
    assert reason is RefusalReason.RAW_UNTRUSTED
    assert transport.calls == []
    # The refusal is ledgered, but the raw text itself is not.
    assert RAW_T2 not in ledger.path.read_text(encoding="utf-8")


def test_one_ledger_entry_is_written_per_call_and_the_chain_verifies(
    scope: CaseScope, ledger: AuditLedger, tmp_path: Path
) -> None:
    transport = FakeTransport()
    with _broker(scope, transport=transport, ledger=ledger, cassette=_cassette(tmp_path)) as broker:
        broker.call("gather", "siem.search_events", _search(scope))
        _refusal(broker, "field_analyst", "siem.search_events", _search(scope))
        broker.call("gather", "siem.search_events", _search(scope) | {"window_minutes": 6})
    entries = ledger.read_all()
    assert [entry.data["outcome"] for entry in entries] == ["ok", "refused", "ok"]
    assert [entry.seq for entry in entries] == [1, 2, 3]
    assert ledger.verify().ok


def test_a_tool_without_a_result_schema_is_refused_before_any_call(
    scope: CaseScope, ledger: AuditLedger, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    transport = FakeTransport()
    iocs = [ExtractedIOC(type="ipv4", value="10.1.2.3", source_handle="$F1")]
    # Every shipped tool has a schema now (TASKS T5.4), so this removes one to reach the branch.
    monkeypatch.delitem(RESULT_MODELS, "intel.local_ti")
    with _broker(
        scope, transport=transport, ledger=ledger, cassette=_cassette(tmp_path), iocs=iocs
    ) as broker:
        reason = _refusal(broker, "gather", "intel.local_ti", {"value": "10.1.2.3"})
    assert reason is RefusalReason.NO_RESULT_SCHEMA
    assert transport.calls == []


# --- the reply is checked before anyone sees it -----------------------------------------------


def test_a_reply_with_an_unexpected_field_is_refused_and_its_text_stays_out_of_the_ledger(
    scope: CaseScope, ledger: AuditLedger, tmp_path: Path
) -> None:
    reply = ToolReply({**EMPTY_SEARCH, "raw_log": RAW_T2}, is_error=False)
    transport = FakeTransport(reply)
    with _broker(scope, transport=transport, ledger=ledger, cassette=_cassette(tmp_path)) as broker:
        reason = _refusal(broker, "gather", "siem.search_events", _search(scope))
    assert reason is RefusalReason.RESULT_INVALID
    assert RAW_T2 not in ledger.path.read_text(encoding="utf-8")


def test_a_reply_without_structured_content_is_refused(
    scope: CaseScope, ledger: AuditLedger, tmp_path: Path
) -> None:
    transport = FakeTransport(ToolReply(None, is_error=False))
    with _broker(scope, transport=transport, ledger=ledger, cassette=_cassette(tmp_path)) as broker:
        reason = _refusal(broker, "gather", "siem.search_events", _search(scope))
    assert reason is RefusalReason.RESULT_INVALID


def test_a_server_that_refuses_the_call_gives_a_refusal_not_a_result(
    scope: CaseScope, ledger: AuditLedger, tmp_path: Path
) -> None:
    transport = FakeTransport(ToolReply(None, is_error=True))
    with _broker(scope, transport=transport, ledger=ledger, cassette=_cassette(tmp_path)) as broker:
        reason = _refusal(broker, "gather", "siem.search_events", _search(scope))
    assert reason is RefusalReason.SERVER_REFUSED


def test_a_server_failure_is_refused_and_its_message_is_not_echoed(
    scope: CaseScope, ledger: AuditLedger, tmp_path: Path
) -> None:
    transport = FakeTransport(error=RuntimeError("secret server detail"))
    with (
        _broker(scope, transport=transport, ledger=ledger, cassette=_cassette(tmp_path)) as broker,
        pytest.raises(ToolCallRefused) as excinfo,
    ):
        broker.call("gather", "siem.search_events", _search(scope))
    assert excinfo.value.reason is RefusalReason.SERVER_ERROR
    assert "secret server detail" not in str(excinfo.value)


def test_a_server_that_is_not_configured_is_refused(
    scope: CaseScope, ledger: AuditLedger, tmp_path: Path
) -> None:
    transport = FakeTransport(error=ServerUnavailable("no server named 'siem'"))
    with _broker(scope, transport=transport, ledger=ledger, cassette=_cassette(tmp_path)) as broker:
        reason = _refusal(broker, "gather", "siem.search_events", _search(scope))
    assert reason is RefusalReason.NO_SERVER


# --- timeouts -----------------------------------------------------------------------------------


def test_a_slow_server_is_refused_on_timeout_and_the_broker_still_answers(
    scope: CaseScope, ledger: AuditLedger, tmp_path: Path
) -> None:
    transport = FakeTransport(delay_s=5.0)
    with _broker(
        scope,
        transport=transport,
        ledger=ledger,
        cassette=_cassette(tmp_path),
        timeout_s=0.2,
    ) as broker:
        reason = _refusal(broker, "gather", "siem.search_events", _search(scope))
        assert reason is RefusalReason.TIMEOUT
        transport.delay_s = 0.0
        result = broker.call("gather", "siem.search_events", _search(scope))
    assert isinstance(result, SearchEventsResult)
    assert [entry.data["outcome"] for entry in ledger.read_all()] == ["refused", "ok"]


# --- rate limits --------------------------------------------------------------------------------


def _rate_policy(timeout_s: float) -> ToolPolicyConfig:
    return ToolPolicyConfig(
        node_allowlist={"gather": ["siem.search_events"]},
        internal_cidrs=["10.0.0.0/8"],
        rate_limit_rpm={"siem.search_events": 2},
        timeout_s=timeout_s,
    )


def test_a_call_over_the_rate_limit_waits_when_the_wait_fits_the_timeout(
    scope: CaseScope, ledger: AuditLedger, tmp_path: Path
) -> None:
    clock = FakeClock()
    transport = FakeTransport()
    with _broker(
        scope,
        transport=transport,
        ledger=ledger,
        cassette=_cassette(tmp_path),
        policy=_rate_policy(timeout_s=100.0),
        clock=clock,
    ) as broker:
        for window in (5, 6, 7):
            broker.call("gather", "siem.search_events", _search(scope) | {"window_minutes": window})
    assert len(transport.calls) == 3
    assert clock.slept == [60.0]


def test_a_call_whose_rate_limit_wait_exceeds_the_timeout_is_refused(
    scope: CaseScope, ledger: AuditLedger, tmp_path: Path
) -> None:
    clock = FakeClock()
    transport = FakeTransport()
    with _broker(
        scope,
        transport=transport,
        ledger=ledger,
        cassette=_cassette(tmp_path),
        policy=_rate_policy(timeout_s=10.0),
        clock=clock,
    ) as broker:
        broker.call("gather", "siem.search_events", _search(scope) | {"window_minutes": 5})
        broker.call("gather", "siem.search_events", _search(scope) | {"window_minutes": 6})
        reason = _refusal(
            broker, "gather", "siem.search_events", _search(scope) | {"window_minutes": 7}
        )
    assert reason is RefusalReason.RATE_LIMITED
    assert len(transport.calls) == 2
    assert clock.slept == []
    assert ledger.read_all()[-1].data["refusal"] == "rate_limited"


def test_a_recorded_answer_is_served_without_using_the_rate_limit(
    scope: CaseScope, ledger: AuditLedger, tmp_path: Path
) -> None:
    clock = FakeClock()
    transport = FakeTransport()
    with _broker(
        scope,
        transport=transport,
        ledger=ledger,
        cassette=_cassette(tmp_path, mode="replay_or_live"),
        policy=_rate_policy(timeout_s=10.0),
        clock=clock,
    ) as broker:
        broker.call("gather", "siem.search_events", _search(scope) | {"window_minutes": 5})
        broker.call("gather", "siem.search_events", _search(scope) | {"window_minutes": 6})
        # The same request as the first call: answered from the cassette, so no slot is needed.
        third = broker.call("gather", "siem.search_events", _search(scope) | {"window_minutes": 5})
    assert isinstance(third, SearchEventsResult)
    assert len(transport.calls) == 2
    assert ledger.read_all()[-1].data["source"] == "cassette"


# --- cassette: record, replay, and replay never reaching the transport ---------------------------


def test_replay_returns_the_recording_and_never_calls_the_transport(
    scope: CaseScope, ledger: AuditLedger, tmp_path: Path
) -> None:
    path = tmp_path / "llm.sqlite"
    with _broker(
        scope, transport=FakeTransport(), ledger=ledger, cassette=Cassette(path, mode="record")
    ) as recorder:
        first = recorder.call("gather", "siem.search_events", _search(scope))

    replay_transport = FakeTransport()
    with _broker(
        scope,
        transport=replay_transport,
        ledger=ledger,
        cassette=Cassette(path, mode="replay"),
    ) as replayer:
        second = replayer.call("gather", "siem.search_events", _search(scope))
    assert second == first
    assert replay_transport.calls == []
    assert ledger.read_all()[-1].data["source"] == "cassette"


def test_a_replay_miss_is_refused_and_never_calls_the_transport(
    scope: CaseScope, ledger: AuditLedger, tmp_path: Path
) -> None:
    transport = FakeTransport()
    with _broker(
        scope,
        transport=transport,
        ledger=ledger,
        cassette=_cassette(tmp_path, mode="replay"),
    ) as broker:
        reason = _refusal(broker, "gather", "siem.search_events", _search(scope))
    assert reason is RefusalReason.CASSETTE_MISS
    assert transport.calls == []


def test_closing_the_broker_closes_its_transport(
    scope: CaseScope, ledger: AuditLedger, tmp_path: Path
) -> None:
    transport = FakeTransport()
    broker = _broker(scope, transport=transport, ledger=ledger, cassette=_cassette(tmp_path))
    broker.close()
    assert transport.closed


# --- threat intel (TASKS T5.4): one key shares one limit, free text is refused --------------------

VT_HASH = "a" * 64
VT_ADDRESS = "203.0.113.7"
VT_DOMAIN = "updates.example.net"
VT_REPLY: dict[str, Any] = {
    "kind": "file",
    "found": True,
    "malicious": 0,
    "suspicious": 0,
    "harmless": 0,
    "undetected": 0,
    "last_analysis_date": None,
}
VT_IOCS = [
    ExtractedIOC(type="sha256", value=VT_HASH, source_handle="$F1"),
    ExtractedIOC(type="ipv4", value=VT_ADDRESS, source_handle="$F2"),
    ExtractedIOC(type="domain", value=VT_DOMAIN, source_handle="$F3"),
]


def test_the_three_virustotal_endpoints_share_one_limit_of_four_a_minute(
    scope: CaseScope, ledger: AuditLedger, tmp_path: Path
) -> None:
    clock = FakeClock()
    transport = FakeTransport(ToolReply(VT_REPLY, is_error=False))
    with _broker(
        scope,
        transport=transport,
        ledger=ledger,
        cassette=_cassette(tmp_path),
        iocs=VT_IOCS,
        clock=clock,
    ) as broker:
        for tool, value in [
            ("intel.virustotal_hash", VT_HASH),
            ("intel.virustotal_ip", VT_ADDRESS),
            ("intel.virustotal_domain", VT_DOMAIN),
            ("intel.virustotal_hash", VT_HASH),
        ]:
            broker.call("gather", tool, {"value": value})
        reason = _refusal(broker, "gather", "intel.virustotal_ip", {"value": VT_ADDRESS})
    assert reason is RefusalReason.RATE_LIMITED
    assert len(transport.calls) == 4
    # The wait for the next slot is 60 s, longer than the 10 s limit, so nothing sleeps.
    assert clock.slept == []


def test_a_virustotal_reply_with_free_text_is_refused_and_the_text_stays_out_of_the_ledger(
    scope: CaseScope, ledger: AuditLedger, tmp_path: Path
) -> None:
    free_text = "SECRET-TAG-XYZ"
    transport = FakeTransport(ToolReply({**VT_REPLY, "tags": [free_text]}, is_error=False))
    with _broker(
        scope, transport=transport, ledger=ledger, cassette=_cassette(tmp_path), iocs=VT_IOCS
    ) as broker:
        reason = _refusal(broker, "gather", "intel.virustotal_hash", {"value": VT_HASH})
    assert reason is RefusalReason.RESULT_INVALID
    assert free_text not in ledger.path.read_text(encoding="utf-8")


def test_a_rate_rule_for_a_group_covers_its_members_and_not_look_alikes() -> None:
    clock = FakeClock()
    limiter = RateLimiter({"intel.virustotal": 1}, clock=clock, sleep=clock.sleep)
    limiter.acquire("intel.virustotal_hash", budget_s=0.0)
    with pytest.raises(ToolCallRefused) as refused:
        limiter.acquire("intel.virustotal_domain", budget_s=0.0)
    assert refused.value.reason is RefusalReason.RATE_LIMITED
    limiter.acquire("intel.virustotalx_domain", budget_s=0.0)  # not a group member
    limiter.acquire("intel.abuseipdb_ip", budget_s=0.0)  # not a group member


def test_a_rule_for_one_tool_takes_precedence_over_its_group() -> None:
    clock = FakeClock()
    limiter = RateLimiter(
        {"intel.virustotal": 1, "intel.virustotal_ip": 2}, clock=clock, sleep=clock.sleep
    )
    limiter.acquire("intel.virustotal_ip", budget_s=0.0)
    limiter.acquire("intel.virustotal_ip", budget_s=0.0)  # its own limit is 2
    with pytest.raises(ToolCallRefused):
        limiter.acquire("intel.virustotal_ip", budget_s=0.0)
    limiter.acquire("intel.virustotal_hash", budget_s=0.0)  # the group's single slot is unused
