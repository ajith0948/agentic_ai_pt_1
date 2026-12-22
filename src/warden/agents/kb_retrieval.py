"""``retrieve_kb`` node: build KB queries from trusted metadata only, never case text (TASKS T7.1,
ARCHITECTURE §5.1 node 3, §9, §10, FR-KB-04).

Queries come from three T0 sources, never from a field's own value: the alert's `rule_title`, its
`rule_tags` (Sigma's own ATT&CK tags, e.g. ``"attack.t1059.001"``, with the ``attack.`` prefix
stripped), and the closed `BehaviorTag` vocabulary already set by `field_analyst` (T6.4) on
`state["field_analyses"]`. A tag is a fixed enum member, not case text, so turning it into a query
(``"encoded_command"`` -> ``"encoded command"``) never touches anything attacker-influenced; `none`
and `benign_admin_pattern` name no technique on purpose and are skipped.

Each distinct query goes through the Tool Broker as a `kb.search` call (never `kb.retriever`
directly): `check_call`'s own free-text check on `query` -- it must not equal or contain an 8+
character raw T1/T2 case value -- is a second, independent backstop behind the "code builds the
query from T0 fields and enums" design ARCHITECTURE §10 already names as the gap this node must
close. A `kb.search` hit is a bare `KBHit` (chunk id, source, ref_id, title, score) with no chunk
text of its own (ARCHITECTURE §10's table), so it is hydrated into the full `KBChunk` the rest of
the graph reads from a chunk index built once (`kb.catalog.load_chunk_index` over
`write_knowledge_chunks`'s output) and passed in via `config["configurable"]["kb_chunks"]`. Hits are
deduplicated by chunk id across every query, keeping the first (best-ranked) occurrence.

Graph wiring note: wired into `graph/build.py`'s `DEFAULT_STAGES` as `"retrieve_kb"` (T7.8), right
after `gather`; `graph/runner.py` assembles the live `broker`/`kb_chunks` this node needs.
"""

from __future__ import annotations

from typing import Any

from langchain_core.runnables import RunnableConfig

from warden.agents.base import configured, node
from warden.models.evidence import KBChunk
from warden.models.field_analysis import BehaviorTag
from warden.models.state import NodeError, TriageState
from warden.models.tools import KBSearchResult
from warden.tools.broker import ToolBroker
from warden.tools.validation import ToolCallRefused

TOP_K = 5
_NO_TECHNIQUE = frozenset({BehaviorTag.NONE, BehaviorTag.BENIGN_ADMIN_PATTERN})


def _behavior_queries(state: TriageState) -> list[str]:
    tags = {
        tag
        for analysis in state.get("field_analyses", [])
        for tag in analysis.behaviors
        if tag not in _NO_TECHNIQUE
    }
    return sorted(tag.value.replace("_", " ") for tag in tags)


def rule_tag_queries(state: TriageState) -> list[str]:
    """The alert's own ATT&CK tags with the ``attack.`` prefix stripped (e.g. ``"t1059.001"``).

    Public so other code reads the same T0 source the same way rather than re-parsing
    ``alert.rule_tags`` itself (``citation_verifier``'s KB-relevance check, T7.4).
    """
    return sorted({tag.removeprefix("attack.") for tag in state["alert"].rule_tags if tag})


def build_queries(state: TriageState) -> list[str]:
    """Every distinct query this case's T0 metadata and behaviour tags produce, in a stable order:
    the rule title first, then its ATT&CK tags, then behaviour tags -- never a raw field value."""
    ordered = [state["alert"].rule_title, *rule_tag_queries(state), *_behavior_queries(state)]
    seen: set[str] = set()
    queries: list[str] = []
    for query in ordered:
        if query and query not in seen:
            seen.add(query)
            queries.append(query)
    return queries


@node("retrieve_kb")
def retrieve_kb(state: TriageState, config: RunnableConfig) -> dict[str, Any]:
    """A refused/timed-out ``kb.search`` call for one query must not discard the chunks already
    found for every other query -- the broker's own ``ToolCallRefused`` is caught per query, the
    same "partial success survives a refusal" contract ``gather`` already follows, rather than
    letting the first refusal abort the whole node (confirmed, pre-existing gap: previously any
    refusal here lost every hit already gathered, unlike every other tool-calling node)."""
    broker: ToolBroker = configured(config, "broker")
    kb_chunks: dict[str, KBChunk] = configured(config, "kb_chunks")

    found: dict[str, KBChunk] = {}
    refused_queries: list[str] = []
    for query in build_queries(state):
        try:
            result = broker.call("retrieve_kb", "kb.search", {"query": query, "k": TOP_K})
        except ToolCallRefused as refused:
            refused_queries.append(f"{query!r} ({refused.reason.value})")
            continue
        assert isinstance(result, KBSearchResult)  # guaranteed by RESULT_MODELS["kb.search"]
        for hit in result.hits:
            if hit.chunk_id in found:
                continue
            chunk = kb_chunks.get(hit.chunk_id)
            if chunk is None:
                raise ValueError(f"kb.search returned unknown chunk id {hit.chunk_id!r}")
            found[hit.chunk_id] = chunk

    update: dict[str, Any] = {"kb_context": list(found.values())}
    if refused_queries:
        update["errors"] = [
            NodeError(
                node="retrieve_kb",
                error_type="ToolCallRefused",
                message=f"kb.search refused for: {', '.join(refused_queries)}",
            )
        ]
    return update
