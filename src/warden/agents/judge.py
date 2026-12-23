"""The end of the v2 path: ``judge``, its one extra gather round, and ``to_verdict``
(ARCHITECTURE §17.6, FR-AG2-04, FR-AG2-05, FR-AG2-08).

The judge sees the menu, the checklist, the proposal and the challenge. It may ask for one query
of the plan's ``extra_query_menu`` by number; code chooses the arguments. What that query finds is
added to the end of the menu, so the numbers the other agents used keep their meaning, and the
judge decides again.

``to_verdict`` is code only. It applies the closing rule and turns the selected options into v1
claims for the v1 citation verifier. Where no verdict can be built, the case goes to a human.
"""

from __future__ import annotations

from typing import Any

from langchain_core.runnables import RunnableConfig

from warden.agents.base import configured, node
from warden.agents.closing_rule import apply_closing_rule
from warden.agents.evidence_gatherer import evidence_for, ioc_index
from warden.agents.field_analyst import fields_to_read
from warden.agents.kb_retrieval import rule_tag_queries
from warden.agents.proposer import (
    ask,
    family_checklist,
    menu_for,
    render_checklist,
    render_menu,
    v2_view,
)
from warden.agents.to_verdict import to_verdict
from warden.canonical import canonical_json, sha256_hex
from warden.governance.policy_engine import load_policy
from warden.models.agents_v2 import MAX_MENU_OPTIONS, ClaimMenu, Judgement
from warden.models.evidence import EvidenceItem
from warden.models.state import NodeError, PlannedStep, StepOutcome, TriageState
from warden.observability import get_logger
from warden.paths import get_paths
from warden.security.output_guard import guard_judgement
from warden.tools.broker import ToolBroker
from warden.tools.case import CaseScope, scope_from_events
from warden.tools.playbooks import PROCESS_FIELD, USER_FIELD
from warden.tools.validation import ToolCallRefused

_log = get_logger(__name__)

# The tools an extra round may run, with the window it uses: wider than the playbooks' own, or
# the answer would be the one already held. A tool not listed here is never run.
_EXTRA_WINDOWS = {"siem.search_events": 60, "siem.logon_history": 120}


def _trigger_handle(state: TriageState, scope: CaseScope, path: str, kind: str) -> str | None:
    """The handle of the first trigger event's value at ``path``, if the case has one."""
    triggers = set(state["alert"].trigger_event_ids)
    for event in state.get("events", []):
        field = event.fields.get(path) if event.event_id in triggers else None
        if field is not None and field.value:
            handle = scope.handle_for(kind, field.value)
            if handle is not None:
                return handle
    return None


def _scope(state: TriageState) -> CaseScope:
    return scope_from_events(state["case_id"], state["alert"], state.get("events", []))


@node("judge")
def judge(state: TriageState, config: RunnableConfig) -> dict[str, Any]:
    view = v2_view(state, config)
    menu = state["claim_menu"]
    checklist = family_checklist(state["alert"].family)
    policy = load_policy(get_paths().config / "policy.yaml")
    action_names = frozenset(spec.name for spec in policy.config.actions)
    queries = state["plan"].extra_query_menu
    listed = "\n".join(f"{number}: {tool}" for number, tool in enumerate(queries))
    reply, calls = ask(
        state,
        config,
        "judge",
        {
            "menu": render_menu(menu, view),
            "checklist": render_checklist(checklist),
            "proposal": state["proposal"].model_dump_json(),
            "challenge": state["challenge"].model_dump_json(),
            "action_catalogue": ", ".join(sorted(action_names)),
            "extra_query_menu": listed or "(none offered for this case)",
        },
        Judgement,
        lambda j: guard_judgement(
            j, menu=menu, action_names=action_names, extra_menu_size=len(queries)
        ),
    )
    return {"judgement": reply, "llm_calls": calls, "rejudge": False}


def _extra_args(state: TriageState, tool: str) -> dict[str, str | int | list[str]] | None:
    """Code's arguments for an extra query, or ``None`` when this case cannot fill them."""
    scope = _scope(state)
    host = scope.handle_for("H", state["alert"].host)
    if tool not in _EXTRA_WINDOWS or host is None:
        return None
    args: dict[str, str | int | list[str]] = {
        "case_id": state["case_id"],
        "host": host,
        "window_minutes": _EXTRA_WINDOWS[tool],
    }
    if tool == "siem.logon_history":
        user = _trigger_handle(state, scope, USER_FIELD, "U")
        if user is None:
            return None
        args["user"] = user
    return args


def _extended_menu(
    state: TriageState, config: RunnableConfig, item: EvidenceItem
) -> ClaimMenu | None:
    """The menu with the options that rest on ``item`` alone added at the end, or ``None`` if it
    gives none. A full menu drops its lowest options that no agent has named."""
    evidence = [*state.get("evidence", []), item]
    fresh = menu_for({**state, "evidence": evidence}, config)
    new_evidence = {item.evidence_id}
    added = [o for o in fresh.options if set(o.evidence_ids) == new_evidence]
    if not added:
        return None
    named = {
        *state["proposal"].selected,
        *(i for answer in state["proposal"].answers for i in answer.option_ids),
        *state["challenge"].counter_selected,
        *state["judgement"].selected,
    }
    options = list(state["claim_menu"].options)
    taken = {o.option_id for o in options}
    free = [f"M{n}" for n in range(1, MAX_MENU_OPTIONS + 1) if f"M{n}" not in taken]
    for option in added:
        if not free:
            spare = next(
                (
                    o
                    for o in reversed(options)
                    if o.option_id not in named and set(o.evidence_ids) != new_evidence
                ),
                None,
            )
            if spare is None:
                break
            options.remove(spare)
            free.append(spare.option_id)
        options.append(option.model_copy(update={"option_id": free.pop(0)}))
    alert_id = state["claim_menu"].alert_id
    digest = sha256_hex(
        canonical_json(
            {"alert_id": alert_id, "options": [o.model_dump(mode="json") for o in options]}
        )
    )
    return ClaimMenu(alert_id=alert_id, options=options, menu_sha256=digest)


@node("extra_gather")
def extra_gather(state: TriageState, config: RunnableConfig) -> dict[str, Any]:
    update: dict[str, Any] = {"extra_round": True, "rejudge": False}
    number = state["judgement"].extra_query
    assert number is not None  # routing.route_judge sends no other judgement here
    tool = state["plan"].extra_query_menu[number]
    args = _extra_args(state, tool)
    if args is None:
        _log.warning("extra_query_dropped", case_id=state["case_id"], tool=tool)
        return update
    broker: ToolBroker = configured(config, "broker")
    index = len(state.get("evidence", []))
    try:
        result = broker.call("gather", tool, dict(args))
    except ToolCallRefused as refused:
        outcome = StepOutcome(
            index=index, tool=tool, status="refused", refusal=refused.reason.value
        )
    else:
        outcome = StepOutcome(index=index, tool=tool, status="ok", result=result)
    item = evidence_for(
        index,
        outcome,
        PlannedStep(tool=tool, args=args),
        state.get("handles", {}),
        ioc_index(state),
    )
    update["evidence"] = [item]
    if item.kind == "unavailable":
        update["errors"] = [
            NodeError(
                node="extra_gather",
                error_type="ToolCallRefused",
                message="the judge's extra query was refused",
            )
        ]
        return update
    menu = _extended_menu(state, config, item)
    if menu is not None:
        update["claim_menu"] = menu
        update["rejudge"] = True
    return update


def _action_targets(state: TriageState) -> dict[str, str]:
    """Action name -> the case's handle it would act on. The other catalogued actions act on an
    indicator value, not on a handle, so they get no target and are not recommended. Nor is a host
    that no event of the case holds: the approval page could not name it."""
    scope = _scope(state)
    known = state.get("handles", {})
    found = {
        "isolate_host": scope.handle_for("H", state["alert"].host),
        "disable_account": _trigger_handle(state, scope, USER_FIELD, "U"),
        "kill_process": _trigger_handle(state, scope, PROCESS_FIELD, "P"),
    }
    return {name: handle for name, handle in found.items() if handle in known}


@node("to_verdict")
def decide(state: TriageState, config: RunnableConfig) -> dict[str, Any]:
    alert = state["alert"]
    menu = state["claim_menu"]
    policy = load_policy(get_paths().config / "policy.yaml").config
    _, unread = fields_to_read(state.get("events", []), alert, state.get("taint"))
    judged = apply_closing_rule(
        state["judgement"],
        menu=menu,
        answers=state["proposal"].answers,
        checklist=family_checklist(alert.family),
        unanswered=state["challenge"].unanswered,
        unread_fields=unread,
        policy=policy,
        alert_id=alert.alert_id,
    )
    verdict = to_verdict(
        judged,
        menu=menu,
        policy=policy,
        alert_id=alert.alert_id,
        rule_techniques=rule_tag_queries(state),
        targets=_action_targets(state),
    )
    if verdict is None:
        error = NodeError(
            node="to_verdict",
            error_type="InsufficientEvidence",
            message="no verdict can be built from the selected menu options",
        )
        return {"judgement": judged, "errors": [error]}
    return {"judgement": judged, "verdict": verdict}
