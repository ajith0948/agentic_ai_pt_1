"""The Tool Broker over the real stdio servers (TASKS T5.3). Test-first.

A gatherer-style call sequence, one ledger entry per call, a server that hangs or crashes, and a
replay that starts no server at all. The kb test is skipped when the index is not built.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from warden.governance.audit_ledger import AuditLedger
from warden.ingest.event_store import EventStore
from warden.llm.cassette import Cassette
from warden.models.tools import (
    AssetRecord,
    KBSearchResult,
    LogonHistoryResult,
    PriorAlertsResult,
    ProcessTreeResult,
    SearchEventsResult,
)
from warden.paths import get_paths
from warden.tools.broker import ServerSpec, StdioTransport, ToolBroker
from warden.tools.case import CaseScope, load_case_scope
from warden.tools.validation import RefusalReason, ToolCallRefused, load_tool_policy

REAL = get_paths()
POLICY = load_tool_policy(REAL.config / "tool_policy.yaml")
CASE_ID = "case-1"
CASE_HOST = "WS-FIN-07"
CASE_RULE = "5f1d8c2e-9a4b-4c1e-8f7a-2b3c4d5e6f70"
PROCESS_G1 = "{00000000-0000-0000-0000-000000000001}"
RAW_GUID = "{00000000-0000-0000-0000-000000000003}"  # a process GUID with no handle in the case
CACHED_QUERY = "powershell launched with a long base64 string passed to -EncodedCommand"
FAKE_SIEM = Path(__file__).resolve().parents[1] / "fixtures" / "fake_mcp_server.py"

needs_index = pytest.mark.skipif(
    not (REAL.kb_chunks_file.exists() and REAL.qdrant_dir.exists()),
    reason="KB index not built (run `warden kb build`)",
)


def _servers(data_dir: Path) -> dict[str, ServerSpec]:
    env = {"WARDEN_DATA_DIR": str(data_dir)}
    return {
        "siem": ServerSpec(args=("-m", "warden.tools.servers.siem_server"), env=env),
        "assets": ServerSpec(args=("-m", "warden.tools.servers.assets_server"), env=env),
        "kb": ServerSpec(args=("-m", "warden.tools.servers.kb_server")),
    }


def _scope(data_dir: Path) -> CaseScope:
    return load_case_scope(EventStore(data_dir / "warden.sqlite"), CASE_ID)


def _handle(scope: CaseScope, kind: str, value: str) -> str:
    handle = scope.handle_for(kind, value)
    assert handle is not None, f"no {kind} handle for {value!r}"
    return handle


def _broker(
    scope: CaseScope,
    *,
    transport: StdioTransport,
    cassette: Cassette,
    ledger: AuditLedger,
    timeout_s: float | None = None,
) -> ToolBroker:
    return ToolBroker(
        policy=POLICY,
        scope=scope,
        cassette=cassette,
        ledger=ledger,
        transport=transport,
        timeout_s=timeout_s,
    )


def test_a_gatherer_sequence_answers_each_call_and_ledgers_each_one(
    case_data_dir: Path, tmp_path: Path
) -> None:
    scope = _scope(case_data_dir)
    host = _handle(scope, "H", CASE_HOST)
    alice = _handle(scope, "U", "alice")
    process = _handle(scope, "P", PROCESS_G1)
    ledger = AuditLedger(tmp_path / "ledger.jsonl")
    transport = StdioTransport(_servers(case_data_dir), cwd=REAL.root)
    cassette = Cassette(tmp_path / "llm.sqlite", mode="live")
    with _broker(scope, transport=transport, cassette=cassette, ledger=ledger) as broker:
        assets = broker.call("gather", "assets.lookup_host", {"case_id": CASE_ID, "host": host})
        search = broker.call(
            "gather",
            "siem.search_events",
            {"case_id": CASE_ID, "host": host, "window_minutes": 5},
        )
        tree = broker.call("gather", "siem.process_tree", {"case_id": CASE_ID, "process": process})
        prior = broker.call(
            "gather",
            "siem.prior_alerts",
            {"case_id": CASE_ID, "host": host, "rule_id": CASE_RULE, "lookback_days": 30},
        )
        user = broker.call("gather", "assets.lookup_user", {"case_id": CASE_ID, "user": alice})
        logons = broker.call(
            "gather",
            "siem.logon_history",
            {"case_id": CASE_ID, "user": alice, "host": host, "window_minutes": 5},
        )
        with pytest.raises(ToolCallRefused) as refused:
            broker.call("gather", "siem.process_tree", {"case_id": CASE_ID, "process": RAW_GUID})

    assert isinstance(assets, AssetRecord)
    assert assets.found
    assert isinstance(search, SearchEventsResult)
    assert search.total == 5
    assert isinstance(tree, ProcessTreeResult)
    assert {row.event_id for row in tree.processes} == {"evtx:0", "evtx:1", "evtx:3"}
    assert isinstance(prior, PriorAlertsResult)
    assert prior.verdict_counts == {"unreviewed": 1}
    assert isinstance(user, AssetRecord)
    assert user.found
    assert isinstance(logons, LogonHistoryResult)
    assert logons.by_logon_type == {"3": 1}
    assert refused.value.reason is RefusalReason.RAW_UNTRUSTED

    entries = ledger.read_all()
    assert [entry.data["outcome"] for entry in entries] == ["ok"] * 6 + ["refused"]
    assert [entry.data["source"] for entry in entries[:6]] == ["live"] * 6
    assert ledger.verify().ok


@needs_index
def test_the_retrieve_kb_node_gets_hits_for_a_cached_query(
    case_data_dir: Path, tmp_path: Path
) -> None:
    scope = _scope(case_data_dir)
    ledger = AuditLedger(tmp_path / "ledger.jsonl")
    transport = StdioTransport(_servers(case_data_dir), cwd=REAL.root)
    with _broker(
        scope,
        transport=transport,
        cassette=Cassette(tmp_path / "llm.sqlite", mode="live"),
        ledger=ledger,
    ) as broker:
        result = broker.call("retrieve_kb", "kb.search", {"query": CACHED_QUERY, "k": 3})
    assert isinstance(result, KBSearchResult)
    assert len(result.hits) == 3


def test_replay_answers_a_recorded_sequence_and_starts_no_server(
    case_data_dir: Path, tmp_path: Path
) -> None:
    scope = _scope(case_data_dir)
    host = _handle(scope, "H", CASE_HOST)
    search = {"case_id": CASE_ID, "host": host, "window_minutes": 5}
    lookup = {"case_id": CASE_ID, "host": host}
    ledger = AuditLedger(tmp_path / "ledger.jsonl")
    path = tmp_path / "llm.sqlite"

    recorder = StdioTransport(_servers(case_data_dir), cwd=REAL.root)
    with _broker(
        scope, transport=recorder, cassette=Cassette(path, mode="record"), ledger=ledger
    ) as first_run:
        first = [
            first_run.call("gather", "siem.search_events", search),
            first_run.call("gather", "assets.lookup_host", lookup),
        ]
    assert recorder.opened == 2  # one siem session and one assets session, both live

    # No servers at all: a live call would be refused with NO_SERVER, so a pass proves the replay
    # answered from the recording and started nothing.
    silent = StdioTransport({}, cwd=REAL.root)
    with _broker(
        scope, transport=silent, cassette=Cassette(path, mode="replay"), ledger=ledger
    ) as second_run:
        second = [
            second_run.call("gather", "siem.search_events", search),
            second_run.call("gather", "assets.lookup_host", lookup),
        ]
    assert second == first
    assert silent.opened == 0
    assert [entry.data["source"] for entry in ledger.read_all()[-2:]] == ["cassette", "cassette"]


def test_a_server_that_hangs_or_crashes_is_refused_and_the_next_call_still_works(
    case_data_dir: Path, tmp_path: Path
) -> None:
    scope = _scope(case_data_dir)
    process = _handle(scope, "P", PROCESS_G1)
    host = _handle(scope, "H", CASE_HOST)
    search = {"case_id": CASE_ID, "host": host, "window_minutes": 5}
    ledger = AuditLedger(tmp_path / "ledger.jsonl")
    transport = StdioTransport({"siem": ServerSpec(args=(str(FAKE_SIEM),))}, cwd=REAL.root)
    # 3.0 s, not 1.0 s: after the crash, the next call must spawn a brand-new subprocess from
    # scratch, and on this machine that alone (process spawn + MCP initialize, measured directly
    # with no broker involved) takes ~1.0-1.5 s -- at or above a 1.0 s budget, so that call would
    # time out even though nothing is actually hanging. 3.0 s leaves headroom over that measured
    # floor while staying well under process_tree's 5 s sleep, so the TIMEOUT assertion below is
    # still a real timeout, not a disguised success.
    with _broker(
        scope,
        transport=transport,
        cassette=Cassette(tmp_path / "llm.sqlite", mode="live"),
        ledger=ledger,
        timeout_s=3.0,
    ) as broker:
        with pytest.raises(ToolCallRefused) as hang:
            broker.call("gather", "siem.process_tree", {"case_id": CASE_ID, "process": process})
        assert hang.value.reason is RefusalReason.TIMEOUT

        # The same server session still answers: the timeout does not poison it.
        assert isinstance(broker.call("gather", "siem.search_events", search), SearchEventsResult)

        with pytest.raises(ToolCallRefused) as crash:
            broker.call(
                "gather",
                "siem.prior_alerts",
                {"case_id": CASE_ID, "host": host, "rule_id": CASE_RULE, "lookback_days": 30},
            )
        assert crash.value.reason is RefusalReason.SERVER_ERROR

        # The process died, so the broker must start a new session for the next call.
        assert isinstance(broker.call("gather", "siem.search_events", search), SearchEventsResult)

    assert transport.opened == 2
    refusals = [
        entry.data["refusal"] for entry in ledger.read_all() if entry.data["outcome"] == "refused"
    ]
    assert refusals == ["timeout", "server_error"]
