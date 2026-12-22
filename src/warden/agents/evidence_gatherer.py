"""``gather`` node: run the plan through the Tool Broker and turn its results into evidence
(TASKS T6.5, ARCHITECTURE §4.5, §10.1, §14, FR-AGT-04, FR-TOOL-03).

``tools.playbooks.run_plan`` already ledgers the plan before its first call and runs every step in
order, catching a refusal without stopping the rest (ARCHITECTURE §10.1). What it returns is one
``StepOutcome`` per step, holding the *raw* validated tool-result model (or ``None`` if refused).
This module does the one thing §10.1 explicitly leaves to T6.5: turning each outcome into an
``EvidenceItem`` -- ``kind`` from the tool (or, for an intel lookup, from the IOC type it was
given), ``handles`` from the step's own arguments (every handle, plus the source handle behind any
IOC value), and ``tier`` the *least* trusted of those inputs (``EvidenceItem.tier``'s "minimum
trust of everything it depends on" -- higher ``Tier`` is less trusted, so this is ``max()``, not
``min()``, over the enum's values; see the ARCHITECTURE §10.1 implementation note added with this
task). A refused step still gets an item, ``kind="unavailable"`` (ARCHITECTURE §14's failure
matrix), so later stages see that the lookup was attempted and failed rather than silently missing
it. Every result model already carries no free text of its own (``models/tools.py``), so the
summary is just its own ``model_dump`` -- nothing here reads a raw case value.

A refusal still means ``needs_human`` (ARCHITECTURE §10.1, fail closed): unlike other nodes, this
one must keep its partial success (the evidence gathered so far, including the ``unavailable``
items) so it returns a ``NodeError`` in its own update rather than raising, since raising would
discard the dict the body built and leave the case with no evidence at all to show a person.

Graph wiring note: wired into ``graph/build.py``'s ``DEFAULT_STAGES`` as ``"gather"`` (T7.8), right
after ``plan``; ``graph/runner.py`` assembles the live ``broker`` this node needs.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from langchain_core.runnables import RunnableConfig

from warden.agents.base import configured, node
from warden.canonical import canonical_json, sha256_hex
from warden.governance.audit_ledger import AuditLedger
from warden.models.events import FieldValue, Tier
from warden.models.evidence import EvidenceItem
from warden.models.field_analysis import ExtractedIOC
from warden.models.state import InvestigationPlan, NodeError, PlannedStep, StepOutcome, TriageState
from warden.tools.broker import ToolBroker
from warden.tools.playbooks import run_plan

_ENTITY = re.compile(r"\$[HUPI]\d+")
# siem.* and assets.* tools: the evidence kind follows the tool, not its arguments.
_TOOL_KIND: dict[str, str] = {
    "siem.search_events": "event_field",
    "siem.process_tree": "process_tree",
    "siem.prior_alerts": "prior_alerts",
    "siem.logon_history": "logon_history",
    "assets.lookup_host": "asset",
    "assets.lookup_user": "asset",
}
# intel.* tools: every one takes a single IOC value, so the kind follows the IOC's own type
# instead -- `intel.local_ti` alone can be given any of the three, depending on what it was asked.
_IOC_KIND: dict[str, str] = {
    "ipv4": "ti_ip",
    "ipv6": "ti_ip",
    "md5": "ti_hash",
    "sha1": "ti_hash",
    "sha256": "ti_hash",
    "domain": "ti_domain",
}


def ioc_index(state: TriageState) -> dict[str, ExtractedIOC]:
    return {ioc.value: ioc for analysis in state.get("field_analyses", []) for ioc in analysis.iocs}


def step_provenance(
    step: PlannedStep,
    handle_tiers: Mapping[str, Tier],
    iocs_by_value: Mapping[str, ExtractedIOC],
) -> tuple[list[str], Tier]:
    """The handles this step's evidence is about, and the worst (least trusted) tier among them.

    A step's arguments are handles, IOC values, or trusted literals (window sizes, the rule id, a
    lookback count) -- never raw case text. Only the first two carry a tier; a literal is T0 by
    construction and contributes nothing here.
    """
    handles: set[str] = set()
    tiers: list[Tier] = []
    for value in step.args.values():
        if not isinstance(value, str):
            continue
        if value in handle_tiers:
            handles.add(value)
            tiers.append(handle_tiers[value])
        elif _ENTITY.fullmatch(value):
            tiers.append(Tier.T2)  # no field of the case holds it: fail closed, never trusted
        elif value in iocs_by_value:
            source = iocs_by_value[value].source_handle
            handles.add(source)
            # Fail closed: a source handle missing from this case's own handles is never trusted.
            tiers.append(handle_tiers.get(source, Tier.T2))
    return sorted(handles), max(tiers, default=Tier.T0)


def kind_for(tool: str, step: PlannedStep, iocs_by_value: Mapping[str, ExtractedIOC]) -> str:
    if tool in _TOOL_KIND:
        return _TOOL_KIND[tool]
    value = step.args.get("value")
    ioc = iocs_by_value.get(value) if isinstance(value, str) else None
    if ioc is not None and ioc.type in _IOC_KIND:
        return _IOC_KIND[ioc.type]
    raise ValueError(f"{tool}: no evidence kind for this call")


def evidence_for(
    index: int,
    outcome: StepOutcome,
    step: PlannedStep,
    handle_tiers: Mapping[str, FieldValue],
    iocs_by_value: Mapping[str, ExtractedIOC],
) -> EvidenceItem:
    tiers = {handle: field.tier for handle, field in handle_tiers.items()}
    handles, tier = step_provenance(step, tiers, iocs_by_value)
    if outcome.status == "refused":
        kind = "unavailable"
        summary: dict[str, Any] = {"tool": outcome.tool, "refusal": outcome.refusal}
    else:
        assert outcome.result is not None  # guaranteed by StepOutcome: "ok" always carries a result
        kind = kind_for(outcome.tool, step, iocs_by_value)
        summary = outcome.result.model_dump(mode="json")
    return EvidenceItem(
        evidence_id=f"EV-{index + 1:03d}",
        kind=kind,
        handles=handles,
        summary=summary,
        tier=tier,
        source_tool=outcome.tool,
        sha256=sha256_hex(canonical_json(summary)),
    )


@node("gather")
def gather(state: TriageState, config: RunnableConfig) -> dict[str, Any]:
    broker: ToolBroker = configured(config, "broker")
    ledger: AuditLedger = configured(config, "ledger")
    case_id = state["case_id"]
    investigation_plan: InvestigationPlan = state["plan"]
    run = run_plan(investigation_plan, broker=broker, ledger=ledger, case_id=case_id)
    iocs_by_value = ioc_index(state)
    handles: dict[str, FieldValue] = state.get("handles", {})
    evidence = [
        evidence_for(
            outcome.index, outcome, investigation_plan.steps[outcome.index], handles, iocs_by_value
        )
        for outcome in run.outcomes
    ]
    update: dict[str, Any] = {"evidence": evidence}
    if run.needs_human:
        refused = sorted({o.tool for o in run.outcomes if o.status == "refused"})
        update["errors"] = [
            NodeError(
                node="gather",
                error_type="ToolCallRefused",
                message=f"a planned call was refused: {', '.join(refused)}",
            )
        ]
    return update
