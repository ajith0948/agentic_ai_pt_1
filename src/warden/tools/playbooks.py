"""Playbooks: fixed plan-then-execute steps for one alert family (ARCHITECTURE §10.1, TASKS T5.5).

A playbook is a YAML file in ``config/playbooks``, one per family. It is checked when it is loaded.
Its tools must be allowlisted for the gather node, its arguments must fit the tools, and its
references must resolve to handles or validated IOCs. Nothing here calls a model.

Resolution turns a playbook and one case into an ``InvestigationPlan``. The plan depends only on the
playbook, the case's handles, the validated IOCs and the trigger events' handles. It is fixed before
any model reads case text, and it is the same for the same inputs, whatever order they come in.

Execution sends the plan's calls through the Tool Broker, in order, after the plan is ledgered. A
refused call is recorded and the other calls still run. Any refusal sets ``needs_human``, so the
case goes to a person (fail closed).
"""

from __future__ import annotations

from collections.abc import Collection, Sequence
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, ValidationError

from warden.canonical import sha256_hex
from warden.detection.families import FAMILY_NAMES
from warden.governance.audit_ledger import AuditLedger
from warden.models.config_models import (
    IOC_REFERENCE_TYPES,
    AlertFamiliesConfig,
    Playbook,
    PlaybookStep,
    ToolPolicyConfig,
    ioc_reference_type,
)
from warden.models.events import NormalizedEvent
from warden.models.field_analysis import ExtractedIOC
from warden.models.state import InvestigationPlan, PlannedStep, PlanNote, PlanRun, StepOutcome
from warden.security.ioc import is_internal_ip
from warden.tools.broker import ToolBroker
from warden.tools.case import CaseScope
from warden.tools.validation import TOOL_ARGS, ArgKind, ToolCallRefused, accepted_ioc_types

# Every family needs a playbook. The default family covers alerts that no rule maps to.
DEFAULT_FAMILY = str(AlertFamiliesConfig.model_fields["default_family"].default)
REQUIRED_FAMILIES = frozenset(FAMILY_NAMES) | {DEFAULT_FAMILY}
# The argument kind each non-IOC reference may fill. IOC references are checked per IOC type.
REFERENCE_KINDS: dict[str, ArgKind] = {
    "alert.host": ArgKind.HOST,
    "alert.rule_id": ArgKind.RULE_ID,
    "trigger.process": ArgKind.PROCESS,
    "trigger.user": ArgKind.USER,
}
# The T0 field paths a trigger reference reads (ARCHITECTURE §6).
PROCESS_FIELD = "EventData.ProcessGuid"
USER_FIELD = "EventData.TargetUserName"
IP_IOC_TYPES = frozenset({"ipv4", "ipv6"})


class PlaybookError(ValueError):
    """A playbook is malformed or unsafe, or cannot be planned for a case. Startup stops, or the
    case goes to a person. The message names the file and the step, never a case value."""


class LoadedPlaybook(BaseModel):
    """A playbook that passed every load-time check, with the SHA-256 of its file."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    playbook: Playbook
    sha256: str


def _summary(exc: ValidationError) -> str:
    return "; ".join(
        f"{'.'.join(str(part) for part in error['loc'])}: {error['msg']}"
        for error in exc.errors(include_input=False)
    )


def _check_reference(name: str, index: int, arg: str, value: str, kind: ArgKind) -> None:
    ioc_type = ioc_reference_type(value)
    if ioc_type is not None:
        fits = ioc_type in accepted_ioc_types(kind)
    else:
        fits = REFERENCE_KINDS.get(value.removeprefix("$")) is kind
    if not fits:
        raise PlaybookError(f"{name}: step {index}: {value} cannot fill {arg}")


def _check_steps(name: str, playbook: Playbook, policy: ToolPolicyConfig) -> None:
    gather = set(policy.node_allowlist.get("gather", []))
    for index, step in enumerate(playbook.steps):
        rules = TOOL_ARGS.get(step.tool)
        if rules is None:
            raise PlaybookError(f"{name}: step {index} names unknown tool {step.tool}")
        if step.tool not in gather:
            raise PlaybookError(
                f"{name}: step {index} tool {step.tool} is not allowlisted for gather"
            )
        if "case_id" in step.args:
            raise PlaybookError(f"{name}: step {index} sets case_id, which the case supplies")
        missing = sorted(
            arg
            for arg, spec in rules.items()
            if not spec.optional and arg != "case_id" and arg not in step.args
        )
        if missing:
            raise PlaybookError(f"{name}: step {index} ({step.tool}) is missing {missing}")
        unexpected = sorted(set(step.args) - set(rules))
        if unexpected:
            raise PlaybookError(
                f"{name}: step {index} ({step.tool}) has unexpected arguments {unexpected}"
            )
        for arg, value in step.args.items():
            if isinstance(value, str) and value.startswith("$"):
                _check_reference(name, index, arg, value, rules[arg].kind)
    for tool in playbook.extra_query_menu:
        if tool not in gather:
            raise PlaybookError(f"{name}: extra query menu tool {tool} is not allowlisted")


def load_playbook_file(path: Path, policy: ToolPolicyConfig) -> LoadedPlaybook:
    """Validate one playbook file against the schema, the tool policy and the argument rules."""
    raw: Any = yaml.safe_load(path.read_text(encoding="utf-8"))
    try:
        playbook = Playbook.model_validate(raw)
    except ValidationError as exc:
        raise PlaybookError(f"{path.name} is malformed: {_summary(exc)}") from exc
    _check_steps(path.name, playbook, policy)
    return LoadedPlaybook(playbook=playbook, sha256=sha256_hex(path.read_bytes()))


def load_playbooks(folder: Path, policy: ToolPolicyConfig) -> dict[str, LoadedPlaybook]:
    """Load every playbook in ``folder``. Each file must name its own family, and every family
    must have one. A missing or unknown family stops the load (fail closed)."""
    loaded: dict[str, LoadedPlaybook] = {}
    for path in sorted(folder.glob("*.yaml")):
        item = load_playbook_file(path, policy)
        family = item.playbook.family
        if family != path.stem:
            raise PlaybookError(f"{path.name} names family {family!r}, not its file name")
        if family not in REQUIRED_FAMILIES:
            raise PlaybookError(f"{path.name}: unknown alert family {family!r}")
        loaded[family] = item
    missing = sorted(REQUIRED_FAMILIES - loaded.keys())
    if missing:
        raise PlaybookError(f"no playbook for {missing}")
    return loaded


def _first_handle(
    events: Sequence[NormalizedEvent], path: str, kind: str, scope: CaseScope
) -> str | None:
    """The handle of the first trigger event that carries ``path``, if the case holds that value."""
    for event in events:
        field = event.fields.get(path)
        if field is None or not field.value:
            continue
        handle = scope.handle_for(kind, field.value)
        if handle is not None:
            return handle
    return None


def _planned(
    index: int,
    step: PlaybookStep,
    case_id: str,
    references: dict[str, str | None],
    values: dict[str, list[str]],
    cidrs: Sequence[str],
    notes: list[PlanNote],
) -> list[PlannedStep]:
    """The concrete calls one playbook step plans. An empty list means the step was skipped."""
    # Only the tools that scope to a case take case_id. The intel tools take a value and no case.
    fixed: dict[str, str | int | list[str]] = (
        {"case_id": case_id} if "case_id" in TOOL_ARGS[step.tool] else {}
    )
    fan_arg: str | None = None
    for arg, value in step.args.items():
        if ioc_reference_type(value) is not None:
            fan_arg = arg
        elif isinstance(value, str) and value.startswith("$"):
            resolved = references[value.removeprefix("$")]
            if resolved is None:
                if step.when == "has_field":
                    notes.append(PlanNote(index=index, tool=step.tool, reason="no_field"))
                    return []
                raise PlaybookError(
                    f"step {index} ({step.tool}): {value} does not resolve in this case"
                )
            fixed[arg] = resolved
        else:
            fixed[arg] = value
    if fan_arg is None:
        return [PlannedStep(tool=step.tool, args=fixed, when=step.when)]

    ioc_type = ioc_reference_type(step.args[fan_arg])
    if ioc_type is None or step.max is None:  # the schema guarantees both; fail closed if not
        raise PlaybookError(f"step {index} ({step.tool}): an IOC reference needs a bound")
    pool = values[ioc_type]
    if ioc_type in IP_IOC_TYPES:
        external = [value for value in pool if not is_internal_ip(value, cidrs)]
        if len(external) < len(pool):
            notes.append(
                PlanNote(
                    index=index,
                    tool=step.tool,
                    reason="internal_address",
                    count=len(pool) - len(external),
                )
            )
        pool = external
    if not pool:
        notes.append(PlanNote(index=index, tool=step.tool, reason="no_values"))
        return []
    if len(pool) > step.max:
        notes.append(
            PlanNote(index=index, tool=step.tool, reason="capped", count=len(pool) - step.max)
        )
        pool = pool[: step.max]
    return [
        PlannedStep(tool=step.tool, args={**fixed, fan_arg: value}, when=step.when)
        for value in pool
    ]


def resolve_plan(
    loaded: LoadedPlaybook,
    scope: CaseScope,
    *,
    trigger_events: Sequence[NormalizedEvent],
    iocs: Collection[ExtractedIOC],
    internal_cidrs: Sequence[str],
    unavailable_tools: Collection[str] = (),
) -> InvestigationPlan:
    """Turn a playbook into the concrete, fixed plan for one case. Pure: no tool is called.

    ``iocs`` must be the kept output of ``verify_iocs``. An IOC that is not in it is never planned.

    ``unavailable_tools`` are tools this deployment cannot run -- a keyed threat-intel provider
    whose key is not configured. Any failed call is ``needs_human`` (``run_plan``), so a step that
    can only fail would send every such case to a person before an agent ran. It is not planned,
    and the plan says so with one ``tool_unavailable`` note per step (in the plan digest and the
    ledgered ``plan`` entry), exactly as ``no_field`` and ``no_values`` do. A tool that IS
    configured and then fails is still a refusal and still ``needs_human``.
    """
    unavailable = frozenset(unavailable_tools)
    values = {
        ioc_type: sorted({ioc.value for ioc in iocs if ioc.type == ioc_type})
        for ioc_type in IOC_REFERENCE_TYPES
    }
    references: dict[str, str | None] = {
        "alert.host": scope.handle_for("H", scope.alert.host),
        "alert.rule_id": scope.alert.rule_id,
        "trigger.process": _first_handle(trigger_events, PROCESS_FIELD, "P", scope),
        "trigger.user": _first_handle(trigger_events, USER_FIELD, "U", scope),
    }
    steps: list[PlannedStep] = []
    notes: list[PlanNote] = []
    for index, step in enumerate(loaded.playbook.steps):
        if step.tool in unavailable:
            notes.append(PlanNote(index=index, tool=step.tool, reason="tool_unavailable"))
            continue
        steps.extend(
            _planned(index, step, scope.case_id, references, values, internal_cidrs, notes)
        )
    menu = list(loaded.playbook.extra_query_menu)
    digest = sha256_hex(
        {
            "family": loaded.playbook.family,
            "playbook_sha256": loaded.sha256,
            "steps": [step.model_dump(mode="json") for step in steps],
            "notes": [note.model_dump(mode="json") for note in notes],
            "extra_query_menu": menu,
        }
    )
    return InvestigationPlan(
        family=loaded.playbook.family,
        playbook_sha256=loaded.sha256,
        steps=steps,
        notes=notes,
        extra_query_menu=menu,
        plan_sha256=digest,
    )


def run_plan(
    plan: InvestigationPlan,
    *,
    broker: ToolBroker,
    ledger: AuditLedger,
    case_id: str,
) -> PlanRun:
    """Ledger the plan, then run its calls through the Tool Broker in order.

    A refused call is recorded and the rest still run. Any refusal sets ``needs_human``. An error
    that is not a refusal is not caught here, so the graph's node guard turns it into needs_human.
    """
    ledger.append(
        case_id=case_id,
        node="plan",
        kind="plan",
        data={
            "family": plan.family,
            "playbook_sha256": plan.playbook_sha256,
            "plan_sha256": plan.plan_sha256,
            "steps": len(plan.steps),
            "notes": [note.model_dump(mode="json") for note in plan.notes],
            "extra_query_menu": plan.extra_query_menu,
        },
    )
    outcomes: list[StepOutcome] = []
    for index, step in enumerate(plan.steps):
        try:
            result = broker.call("gather", step.tool, dict(step.args))
        except ToolCallRefused as refused:
            outcomes.append(
                StepOutcome(
                    index=index, tool=step.tool, status="refused", refusal=refused.reason.value
                )
            )
        else:
            outcomes.append(StepOutcome(index=index, tool=step.tool, status="ok", result=result))
    return PlanRun(
        plan_sha256=plan.plan_sha256,
        outcomes=outcomes,
        needs_human=any(outcome.status == "refused" for outcome in outcomes),
    )
