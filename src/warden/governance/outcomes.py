"""The multi-agent investigation's own outcome and per-agent execution record (WARDEN -- Complete
the Three Core Detection Methods, section 5/7).

``multi_agent_outcome`` keys off ``verdict``/``verification``/``fast_path`` -- never the (possibly
later overwritten) ``gate`` -- because a post-verdict failure in ``human_review``/``execute`` must
not retroactively make a completed investigation look like it never concluded (``needs_human.py``
always overwrites ``state["gate"]`` on *any* later error, by design, so ``gate`` alone cannot tell
"the investigation never reached a verdict" apart from "it reached one and something after it
failed"). A refused/timed-out/unavailable tool call (``NodeError.error_type == "ToolCallRefused"``,
the one exception type every tool-calling node already converts a refusal into, per
``tools/broker.py``'s ``RefusalReason``) is a handled, expected condition -- the investigation
correctly recognised it could not gather enough evidence and is asking for a human, which is
``human_verification_required``, not ``error``. ``error`` is reserved for an error this
architecture's own tool-refusal handling did not anticipate (a genuine bug), so it is never
confused with "the investigation ran correctly and flagged its own limitation."

``build_investigation_record`` reads the real, already-persisted sources directly -- the ledger's
``tool_call``/``llm_call`` entries and the state's own ``timings``/``errors`` -- rather than
tracking anything new during the run itself, so a case triaged before this module existed is still
fully reconstructable from its real ledger history (ARCHITECTURE Sec 12: nothing here is a second,
parallel record that could drift from the ledger's own authoritative one).
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from warden.governance.audit_ledger import AuditLedger
from warden.models.outcomes import MethodOutcome

# The nodes that make up the multi-agent investigation itself -- after the deterministic
# load_case/sentinel/fast_path pre-steps, before the post-verdict human_review/execute/report
# machinery Task #2 Sec 2 says to leave alone.
MULTI_AGENT_NODES: tuple[str, ...] = (
    "field_analyst",
    "plan",
    "gather",
    "retrieve_kb",
    "behavioral_analyst",
    "adjudicator",
    "citation_verifier",
    "gate",
)

# Error types a tool-calling node already converts a refusal/timeout/malformed-reply into
# (tools/validation.py's RefusalReason, all raised as this one exception class) -- a handled,
# expected condition, never a bug.
_HANDLED_ERROR_TYPES = frozenset({"ToolCallRefused"})

AgentStatus = Literal["ok", "error", "not_run"]


class ToolCallTally(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    ok: int = Field(ge=0, default=0)
    refused: int = Field(ge=0, default=0)


class AgentExecutionRecord(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    node: str
    status: AgentStatus
    duration_s: float | None = None
    tool_calls: ToolCallTally = Field(default_factory=ToolCallTally)
    llm_calls: int = Field(ge=0, default=0)


class InvestigationRecord(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    outcome: MethodOutcome
    agents: list[AgentExecutionRecord]
    evidence_count: int = Field(ge=0)
    final_assessment: str
    error: str | None = None


def outcome_from_fields(
    *,
    verdict_value: str | None,
    verification_ok: bool | None,
    fast_path_suppressed: bool,
    error_types: Sequence[str],
) -> MethodOutcome:
    """The pure decision table, taking plain primitives so it works identically against a live
    ``TriageState`` and against a historical case file's already-serialised JSON dict -- the two
    call sites below each extract these same four values from their own shape."""
    if verdict_value is None:
        if fast_path_suppressed:
            return "not_run"
        if error_types and all(t in _HANDLED_ERROR_TYPES for t in error_types):
            return "human_verification_required"
        return "error"
    if verification_ok is False:
        return "human_verification_required"
    return "not_detected" if verdict_value == "benign" else "detected"


def multi_agent_outcome(state: Mapping[str, Any]) -> MethodOutcome:
    verdict = state.get("verdict")
    verification = state.get("verification")
    fast_path = state.get("fast_path")
    errors = state.get("errors") or []
    return outcome_from_fields(
        verdict_value=verdict.verdict if verdict is not None else None,
        verification_ok=verification.ok if verification is not None else None,
        fast_path_suppressed=fast_path is not None and fast_path.suppressed,
        error_types=[error.error_type for error in errors],
    )


def tool_and_llm_tallies(
    ledger: AuditLedger, case_id: str
) -> tuple[dict[str, ToolCallTally], dict[str, int]]:
    """Per-node (tool-call ok/refused tally, llm-call count) from the real ledger -- the one
    source both ``build_investigation_record`` (a live state) and
    ``build_investigation_record_from_case_summary`` (a historical case file) read from, so the
    two call sites can never compute a different tally for the same case."""
    tool_tallies: dict[str, ToolCallTally] = {}
    llm_counts: dict[str, int] = {}
    for entry in ledger.read_all():
        if entry.case_id != case_id:
            continue
        if entry.kind == "tool_call":
            tally = tool_tallies.get(entry.node, ToolCallTally())
            if entry.data.get("outcome") == "refused":
                tool_tallies[entry.node] = ToolCallTally(ok=tally.ok, refused=tally.refused + 1)
            else:
                tool_tallies[entry.node] = ToolCallTally(ok=tally.ok + 1, refused=tally.refused)
        elif entry.kind == "llm_call":
            llm_counts[entry.node] = llm_counts.get(entry.node, 0) + 1
    return tool_tallies, llm_counts


def build_investigation_record(
    state: Mapping[str, Any], ledger: AuditLedger
) -> InvestigationRecord:
    timings: dict[str, float] = state.get("timings", {})
    errors = state.get("errors") or []
    error_nodes = {error.node for error in errors}
    tool_tallies, llm_counts = tool_and_llm_tallies(ledger, state["case_id"])

    agents = [
        AgentExecutionRecord(
            node=node,
            status=("error" if node in error_nodes else "ok") if node in timings else "not_run",
            duration_s=timings.get(node),
            tool_calls=tool_tallies.get(node, ToolCallTally()),
            llm_calls=llm_counts.get(node, 0),
        )
        for node in MULTI_AGENT_NODES
    ]

    outcome = multi_agent_outcome(state)
    error_text: str | None = None
    if outcome == "error":
        kinds = sorted({e.error_type for e in errors if e.node in MULTI_AGENT_NODES})
        error_text = f"a prior node reported an error: {', '.join(kinds)}" if kinds else None

    gate = state.get("gate")
    if gate is not None and gate.explanation:
        final_assessment = " ".join(gate.explanation)
    elif outcome == "not_run":
        final_assessment = (
            "Resolved deterministically by fast-path suppression; the multi-agent "
            "investigation was not invoked for this case."
        )
    elif outcome == "human_verification_required":
        final_assessment = (
            "The investigation could not reach a confident automated conclusion "
            "(a tool call was refused, or evidence verification could not be completed)."
        )
    else:
        final_assessment = "The investigation did not produce a final assessment."

    return InvestigationRecord(
        outcome=outcome,
        agents=agents,
        evidence_count=len(state.get("evidence", [])),
        final_assessment=final_assessment,
        error=error_text,
    )


def build_investigation_record_from_case_summary(
    raw: Mapping[str, Any], ledger: AuditLedger, case_id: str
) -> InvestigationRecord:
    """The same record as :func:`build_investigation_record`, but from an already-serialised case
    file's own JSON dict -- for a case triaged before ``reporter.py`` started persisting
    ``"investigation"`` directly. Never re-triages the case: every field comes from the case
    file's own already-written ``gate``/``verdict``/``errors``/``timings`` plus the real ledger's
    own tool_call/llm_call history for this case id, both of which already existed for every case
    regardless of when it was triaged.
    """
    existing = raw.get("investigation")
    if isinstance(existing, dict):
        try:
            return InvestigationRecord.model_validate(existing)
        except Exception:
            existing = None  # an unexpected/corrupt shape falls through to the rebuild below

    gate = raw.get("gate")
    verdict = raw.get("verdict")
    errors = raw.get("errors") or []
    timings = raw.get("timings") or {}
    error_types = [e.get("error_type", "") for e in errors if isinstance(e, dict)]
    outcome = outcome_from_fields(
        verdict_value=verdict.get("verdict") if isinstance(verdict, dict) else None,
        verification_ok=None,  # the legacy case file never persisted this standalone
        fast_path_suppressed=gate is None,
        error_types=error_types,
    )
    error_nodes = {e.get("node") for e in errors if isinstance(e, dict)}
    tool_tallies, llm_counts = tool_and_llm_tallies(ledger, case_id)
    agents = [
        AgentExecutionRecord(
            node=node,
            status=("error" if node in error_nodes else "ok") if node in timings else "not_run",
            duration_s=timings.get(node),
            tool_calls=tool_tallies.get(node, ToolCallTally()),
            llm_calls=llm_counts.get(node, 0),
        )
        for node in MULTI_AGENT_NODES
    ]
    return InvestigationRecord(
        outcome=outcome,
        agents=agents,
        evidence_count=0,  # a legacy case file did not persist a raw evidence count
        final_assessment=(
            " ".join(gate["explanation"])
            if isinstance(gate, dict) and gate.get("explanation")
            else "Rebuilt from this case's own gate/verdict/ledger history; no investigation "
            "record was persisted when this case was originally triaged."
        ),
        error=(
            f"a prior node reported an error: {', '.join(sorted(set(error_types)))}"
            if outcome == "error" and error_types
            else None
        ),
    )
