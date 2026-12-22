"""``retrieve_kb`` node: queries from trusted metadata only, top-k per query, deduped chunks
(TASKS T7.1, ARCHITECTURE §5.1 node 3, §9, §10).
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from warden.agents.kb_retrieval import build_queries, retrieve_kb
from warden.governance.audit_ledger import AuditLedger
from warden.models.alerts import Alert
from warden.models.evidence import KBChunk
from warden.models.field_analysis import BehaviorTag, ExtractedIOC, FieldAnalysis
from warden.models.kb import KBHit
from warden.models.state import TriageState
from warden.models.tools import KBSearchResult
from warden.tools.validation import RefusalReason, ToolCallRefused

CASE_ID = "case-1"


def _alert(*, rule_title: str = "Encoded PowerShell", rule_tags: list[str] | None = None) -> Alert:
    return Alert(
        alert_id=CASE_ID,
        rule_id="r",
        rule_title=rule_title,
        rule_level="high",
        rule_tags=rule_tags if rule_tags is not None else ["attack.execution", "attack.t1059.001"],
        family="powershell_execution",
        host="WS-FIN-07",
        first_seen=datetime(2026, 10, 3, 12, 0, tzinfo=UTC),
        last_seen=datetime(2026, 10, 3, 12, 0, tzinfo=UTC),
        trigger_event_ids=[],
        context_event_ids=[],
    )


def _analysis(*behaviors: BehaviorTag) -> FieldAnalysis:
    return FieldAnalysis(
        handle="$F1",
        content_kind="command_line",
        encodings=["none"],
        behaviors=list(behaviors),
        iocs=[],
        risk="medium",
    )


def _state(alert: Alert, *analyses: FieldAnalysis) -> TriageState:
    return {"case_id": CASE_ID, "alert": alert, "field_analyses": list(analyses)}


# --------------------------------------------------------------------------- build_queries


def test_queries_come_from_rule_title_rule_tags_and_behavior_tags_in_order() -> None:
    state = _state(_alert(), _analysis(BehaviorTag.ENCODED_COMMAND))
    assert build_queries(state) == [
        "Encoded PowerShell",
        "execution",
        "t1059.001",
        "encoded command",
    ]


def test_no_technique_tags_are_excluded() -> None:
    state = _state(
        _alert(),
        _analysis(BehaviorTag.NONE, BehaviorTag.BENIGN_ADMIN_PATTERN, BehaviorTag.LSASS_ACCESS),
    )
    queries = build_queries(state)
    assert "lsass access" in queries
    assert "none" not in queries
    assert "benign admin pattern" not in queries


def test_duplicate_queries_across_sources_are_collapsed() -> None:
    state = _state(_alert(rule_title="execution", rule_tags=["attack.execution"]))
    assert build_queries(state) == ["execution"]


def test_behavior_tags_are_deduped_across_multiple_analyses() -> None:
    state = _state(
        _alert(rule_tags=[]),
        _analysis(BehaviorTag.CREDENTIAL_DUMPING),
        _analysis(BehaviorTag.CREDENTIAL_DUMPING),
    )
    assert build_queries(state).count("credential dumping") == 1


def test_queries_never_contain_a_raw_field_value() -> None:
    # Even when the case is soaked in attacker-chosen text (an exfil-shaped IOC on the behaviour),
    # nothing of it reaches the query: only the closed BehaviorTag vocabulary does.
    tainted_ioc = ExtractedIOC(
        type="url", value="http://evil.example.net/x?cmd=whoami", source_handle="$F1"
    )
    analysis = FieldAnalysis(
        handle="$F1",
        content_kind="url",
        encodings=["none"],
        behaviors=[BehaviorTag.EXFIL_PATTERN],
        iocs=[tainted_ioc],
        risk="high",
    )
    state = _state(_alert(rule_title="Suspicious Encoded PowerShell", rule_tags=[]), analysis)
    for query in build_queries(state):
        assert "evil.example.net" not in query
        assert "whoami" not in query


# --------------------------------------------------------------------------- retrieve_kb


class _FakeBroker:
    def __init__(
        self, replies: Mapping[str, KBSearchResult], *, refuse: frozenset[str] = frozenset()
    ) -> None:
        self._replies = replies
        self._refuse = refuse
        self.calls: list[tuple[str, str, dict[str, Any]]] = []

    def call(self, node: str, tool: str, arguments: Mapping[str, Any]) -> KBSearchResult:
        self.calls.append((node, tool, dict(arguments)))
        query = arguments["query"]
        if query in self._refuse:
            raise ToolCallRefused(RefusalReason.TIMEOUT, f"{tool} did not answer in time")
        return self._replies[query]


def _hit(chunk_id: str, score: float) -> KBHit:
    return KBHit(chunk_id=chunk_id, source="attack", ref_id="T1059.001", title="t", score=score)


def _chunk(chunk_id: str) -> KBChunk:
    return KBChunk(
        chunk_id=chunk_id, source="attack", ref_id="T1059.001", title="t", text="body", tactics=[]
    )


def _config(tmp_path: Path, broker: _FakeBroker, kb_chunks: dict[str, KBChunk]) -> dict[str, Any]:
    return {
        "configurable": {
            "broker": broker,
            "kb_chunks": kb_chunks,
            "ledger": AuditLedger(tmp_path / "ledger.jsonl"),
        }
    }


def test_hits_are_deduped_across_queries_keeping_the_first_occurrence(tmp_path: Path) -> None:
    state = _state(_alert(rule_tags=[]), _analysis(BehaviorTag.ENCODED_COMMAND))
    broker = _FakeBroker(
        {
            "Encoded PowerShell": KBSearchResult(hits=[_hit("c1", 0.9), _hit("c2", 0.5)]),
            "encoded command": KBSearchResult(hits=[_hit("c2", 0.8), _hit("c3", 0.3)]),
        }
    )
    kb_chunks = {cid: _chunk(cid) for cid in ("c1", "c2", "c3")}
    update = retrieve_kb(state, _config(tmp_path, broker, kb_chunks))
    assert {chunk.chunk_id for chunk in update["kb_context"]} == {"c1", "c2", "c3"}
    assert not update.get("errors")


def test_a_hit_with_no_matching_chunk_in_the_index_fails_closed(tmp_path: Path) -> None:
    state = _state(_alert(rule_tags=[]), _analysis(BehaviorTag.ENCODED_COMMAND))
    broker = _FakeBroker(
        {
            "Encoded PowerShell": KBSearchResult(hits=[_hit("missing", 0.9)]),
            "encoded command": KBSearchResult(hits=[]),
        }
    )
    update = retrieve_kb(state, _config(tmp_path, broker, {}))
    assert "kb_context" not in update
    assert update["errors"][0].node == "retrieve_kb"


def test_a_refused_query_does_not_discard_hits_already_found_for_other_queries(
    tmp_path: Path,
) -> None:
    """Regression for a confirmed, pre-existing gap: before this fix, a ``ToolCallRefused`` from
    one query propagated uncaught, aborting the whole node and losing every hit already found for
    earlier queries -- unlike ``gather``, which already preserves partial evidence on a refusal.
    A refused query is reported as a structured error; chunks found for other queries survive."""
    state = _state(_alert(rule_title="x", rule_tags=[]), _analysis(BehaviorTag.ENCODED_COMMAND))
    broker = _FakeBroker(
        {"x": KBSearchResult(hits=[_hit("c1", 0.9)])},
        refuse=frozenset({"encoded command"}),
    )
    kb_chunks = {"c1": _chunk("c1")}
    update = retrieve_kb(state, _config(tmp_path, broker, kb_chunks))

    assert {chunk.chunk_id for chunk in update["kb_context"]} == {"c1"}
    (error,) = update["errors"]
    assert error.node == "retrieve_kb"
    assert error.error_type == "ToolCallRefused"
    assert "encoded command" in error.message


def test_one_broker_call_per_distinct_query(tmp_path: Path) -> None:
    state = _state(_alert(rule_title="x", rule_tags=[]), _analysis(BehaviorTag.ENCODED_COMMAND))
    broker = _FakeBroker({"x": KBSearchResult(hits=[]), "encoded command": KBSearchResult(hits=[])})
    retrieve_kb(state, _config(tmp_path, broker, {}))
    assert [call[1:] for call in broker.calls] == [
        ("kb.search", {"query": "x", "k": 5}),
        ("kb.search", {"query": "encoded command", "k": 5}),
    ]
