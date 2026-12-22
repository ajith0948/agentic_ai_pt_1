"""Tool policy and argument validation: the deterministic check before any tool call (TASKS T5.2).

ARCHITECTURE §6.1 (R2) and §10. A tool argument is one of three things: a handle that resolves in
the case, an IOC that the IOC check kept, or a typed scalar with bounds. Raw text is never an
argument. ``config/tool_policy.yaml`` says which graph node may call which tool. A call that fails
any check is refused with a reason code, and nothing is sent. No model is called here.
"""

from __future__ import annotations

import re
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any, cast

import yaml
from pydantic import ValidationError

from warden.models.config_models import GRAPH_NODES, ToolPolicyConfig
from warden.models.field_analysis import ExtractedIOC
from warden.models.tools import ToolCall
from warden.security.ioc import is_internal_ip
from warden.tools.args import (
    ApprovalToken,
    CaseId,
    EventCodeList,
    LookbackDays,
    QueryText,
    RuleId,
    TopK,
    WindowMinutes,
    validated,
)
from warden.tools.case import CaseScope, ToolRefusedError, resolve

# A raw value this long is also refused when it sits inside a query. Shorter raw values (status
# codes, short user names) are refused only when they are the whole argument.
RAW_SUBSTRING_MIN = 8
_ENTITY_HANDLE = re.compile(r"\$[HUPI]\d{1,6}")


class RefusalReason(StrEnum):
    """Why a call was refused. The code goes to the ledger; the message names no value."""

    UNKNOWN_NODE = "unknown_node"
    UNKNOWN_TOOL = "unknown_tool"
    NOT_ALLOWLISTED = "not_allowlisted"
    WRONG_CASE = "wrong_case"
    RAW_UNTRUSTED = "raw_untrusted"
    UNRESOLVED_HANDLE = "unresolved_handle"
    INTERNAL_ADDRESS = "internal_address"
    BAD_ARGUMENT = "bad_argument"
    # Raised by the Tool Broker (TASKS T5.3), after the gate has passed.
    RATE_LIMITED = "rate_limited"
    TIMEOUT = "timeout"
    NO_SERVER = "no_server"
    SERVER_ERROR = "server_error"
    SERVER_REFUSED = "server_refused"
    RESULT_INVALID = "result_invalid"
    NO_RESULT_SCHEMA = "no_result_schema"
    CASSETTE_MISS = "cassette_miss"
    INTERNAL = "internal"


class ToolCallRefused(ToolRefusedError):
    """A call that the policy or an argument check refuses."""

    def __init__(self, reason: RefusalReason, message: str) -> None:
        super().__init__(message)
        self.reason = reason


class ArgKind(StrEnum):
    CASE_ID = "case_id"
    HOST = "host"  # a $H handle
    USER = "user"  # a $U handle
    PROCESS = "process"  # a $P handle
    WINDOW = "window_minutes"
    EVENT_CODES = "event_codes"
    RULE_ID = "rule_id"
    LOOKBACK = "lookback_days"
    QUERY = "query"  # free text built by code, checked against the raw case values
    TOP_K = "top_k"
    IP_EXTERNAL = "ip_external"  # a validated IPv4 or IPv6 address that must be public
    IOC_HASH = "ioc_hash"  # a validated md5, sha1 or sha256
    IOC_DOMAIN = "ioc_domain"  # a validated domain
    IOC_ANY = "ioc_any"  # any validated IOC type that a local lookup accepts
    APPROVAL = "approval"  # canonical JSON of a signed Approval; tier >= 1 response actions only


@dataclass(frozen=True)
class ArgSpec:
    kind: ArgKind
    optional: bool = False


_CASE = ArgSpec(ArgKind.CASE_ID)
_HOST = ArgSpec(ArgKind.HOST)
_USER = ArgSpec(ArgKind.USER)
_PROCESS = ArgSpec(ArgKind.PROCESS)
_WINDOW = ArgSpec(ArgKind.WINDOW)

# Argument rules per tool. The names are the servers' argument names, and a test checks them against
# the served schemas. The intel rows are the T5.4 contract in ARCHITECTURE §10: T5.4 must use them.
TOOL_ARGS: dict[str, dict[str, ArgSpec]] = {
    "siem.search_events": {
        "case_id": _CASE,
        "host": _HOST,
        "window_minutes": _WINDOW,
        "event_codes": ArgSpec(ArgKind.EVENT_CODES, optional=True),
    },
    "siem.process_tree": {"case_id": _CASE, "process": _PROCESS},
    "siem.prior_alerts": {
        "case_id": _CASE,
        "host": _HOST,
        "rule_id": ArgSpec(ArgKind.RULE_ID),
        "lookback_days": ArgSpec(ArgKind.LOOKBACK),
    },
    "siem.logon_history": {
        "case_id": _CASE,
        "user": _USER,
        "host": _HOST,
        "window_minutes": _WINDOW,
    },
    "assets.lookup_host": {"case_id": _CASE, "host": _HOST},
    "assets.lookup_user": {"case_id": _CASE, "user": _USER},
    "kb.search": {"query": ArgSpec(ArgKind.QUERY), "k": ArgSpec(ArgKind.TOP_K, optional=True)},
    "intel.virustotal_hash": {"value": ArgSpec(ArgKind.IOC_HASH)},
    "intel.virustotal_ip": {"value": ArgSpec(ArgKind.IP_EXTERNAL)},
    "intel.virustotal_domain": {"value": ArgSpec(ArgKind.IOC_DOMAIN)},
    "intel.abuseipdb_ip": {"value": ArgSpec(ArgKind.IP_EXTERNAL)},
    "intel.local_ti": {"value": ArgSpec(ArgKind.IOC_ANY)},
    # The response catalogue (ARCHITECTURE §10, §11.2): tier 0 takes no approval; tier >= 1 does.
    # `target`'s kind matches what the action needs to act on; `block_external_ip`/`unblock_ip`
    # reuse IP_EXTERNAL, so an internal address is refused here, before any server is called.
    "response.isolate_host": {
        "case_id": _CASE,
        "target": _HOST,
        "approval": ArgSpec(ArgKind.APPROVAL),
    },
    "response.unisolate_host": {
        "case_id": _CASE,
        "target": _HOST,
        "approval": ArgSpec(ArgKind.APPROVAL),
    },
    "response.block_external_ip": {
        "case_id": _CASE,
        "target": ArgSpec(ArgKind.IP_EXTERNAL),
        "approval": ArgSpec(ArgKind.APPROVAL),
    },
    "response.unblock_ip": {
        "case_id": _CASE,
        "target": ArgSpec(ArgKind.IP_EXTERNAL),
        "approval": ArgSpec(ArgKind.APPROVAL),
    },
    "response.kill_process": {
        "case_id": _CASE,
        "target": _PROCESS,
        "approval": ArgSpec(ArgKind.APPROVAL),
    },
    "response.quarantine_file": {
        "case_id": _CASE,
        "target": ArgSpec(ArgKind.IOC_HASH),
        "approval": ArgSpec(ArgKind.APPROVAL),
    },
    "response.disable_account": {
        "case_id": _CASE,
        "target": _USER,
        "approval": ArgSpec(ArgKind.APPROVAL),
    },
    "response.enable_account": {
        "case_id": _CASE,
        "target": _USER,
        "approval": ArgSpec(ArgKind.APPROVAL),
    },
    "response.add_to_watchlist": {"case_id": _CASE, "target": ArgSpec(ArgKind.IOC_ANY)},
}

_HANDLE_LETTER: dict[ArgKind, str] = {
    ArgKind.HOST: "H",
    ArgKind.USER: "U",
    ArgKind.PROCESS: "P",
}
_SCALAR_TYPES: dict[ArgKind, Any] = {
    ArgKind.WINDOW: WindowMinutes,
    ArgKind.EVENT_CODES: EventCodeList,
    ArgKind.RULE_ID: RuleId,
    ArgKind.LOOKBACK: LookbackDays,
    ArgKind.TOP_K: TopK,
    ArgKind.APPROVAL: ApprovalToken,
}
_IOC_TYPES: dict[ArgKind, frozenset[str]] = {
    ArgKind.IP_EXTERNAL: frozenset({"ipv4", "ipv6"}),
    ArgKind.IOC_HASH: frozenset({"md5", "sha1", "sha256"}),
    ArgKind.IOC_DOMAIN: frozenset({"domain"}),
    ArgKind.IOC_ANY: frozenset({"ipv4", "ipv6", "domain", "md5", "sha1", "sha256"}),
}


def accepted_ioc_types(kind: ArgKind) -> frozenset[str]:
    """The IOC types an argument of this kind accepts. Empty for kinds that take no IOC."""
    return _IOC_TYPES.get(kind, frozenset())


def load_tool_policy(path: Path) -> ToolPolicyConfig:
    """Read and validate ``config/tool_policy.yaml``. An invalid file raises, so startup stops."""
    raw: Any = yaml.safe_load(path.read_text(encoding="utf-8"))
    return ToolPolicyConfig.model_validate(raw)


def check_call(
    policy: ToolPolicyConfig,
    *,
    node: str,
    tool: str,
    arguments: Mapping[str, object],
    scope: CaseScope,
    iocs: Collection[ExtractedIOC],
) -> ToolCall:
    """Return the call if the policy and every argument check pass. Otherwise raise ToolCallRefused.

    ``iocs`` must be the kept output of ``verify_iocs``. An IOC that is not in that list is never
    an argument, whatever its value.
    """
    if node not in GRAPH_NODES:
        raise ToolCallRefused(RefusalReason.UNKNOWN_NODE, "the caller is not a graph node")
    rules = TOOL_ARGS.get(tool)
    if rules is None:
        raise ToolCallRefused(RefusalReason.UNKNOWN_TOOL, "no argument rules exist for this tool")
    if tool not in policy.node_allowlist.get(node, []):
        raise ToolCallRefused(RefusalReason.NOT_ALLOWLISTED, f"{node} may not call {tool}")
    missing = sorted(
        name for name, spec in rules.items() if not spec.optional and name not in arguments
    )
    unexpected = sorted(set(arguments) - set(rules))
    if missing or unexpected:
        raise ToolCallRefused(
            RefusalReason.BAD_ARGUMENT,
            f"{tool}: missing {missing}, unexpected {unexpected}",
        )
    checked: dict[str, str | int | list[str]] = {
        name: _check_argument(rules[name].kind, name, value, scope, iocs, policy.internal_cidrs)
        for name, value in arguments.items()
    }
    return ToolCall(node=node, tool=tool, arguments=checked)


def _check_argument(
    kind: ArgKind,
    name: str,
    value: object,
    scope: CaseScope,
    iocs: Collection[ExtractedIOC],
    internal_cidrs: list[str],
) -> str | int | list[str]:
    if kind is ArgKind.CASE_ID:
        return _case_id(name, value, scope)
    if kind in _HANDLE_LETTER:
        return _handle(name, value, _HANDLE_LETTER[kind], scope)
    if kind in _IOC_TYPES:
        return _ioc(kind, name, value, scope, iocs, internal_cidrs)
    return _scalar(kind, name, value, scope)


def _text(name: str, value: object) -> str:
    if not isinstance(value, str):
        raise ToolCallRefused(RefusalReason.BAD_ARGUMENT, f"{name} must be a string")
    return value


def _case_id(name: str, value: object, scope: CaseScope) -> str:
    text = _text(name, value)
    try:
        case = validated(CaseId, text)
    except ValidationError as exc:
        raise ToolCallRefused(RefusalReason.BAD_ARGUMENT, f"{name} is not a case id") from exc
    if case != scope.case_id:
        raise ToolCallRefused(RefusalReason.WRONG_CASE, f"{name} names another case")
    return case


def _handle(name: str, value: object, letter: str, scope: CaseScope) -> str:
    text = _text(name, value)
    if not text.startswith("$"):
        raise ToolCallRefused(RefusalReason.RAW_UNTRUSTED, f"{name} must be a handle, not raw text")
    if _ENTITY_HANDLE.fullmatch(text) is None:
        raise ToolCallRefused(RefusalReason.BAD_ARGUMENT, f"{name} is not an entity handle")
    try:
        resolve(scope, text, letter)
    except ToolRefusedError as exc:
        raise ToolCallRefused(RefusalReason.UNRESOLVED_HANDLE, f"{name}: {exc}") from exc
    return text


def _ioc(
    kind: ArgKind,
    name: str,
    value: object,
    scope: CaseScope,
    iocs: Collection[ExtractedIOC],
    internal_cidrs: list[str],
) -> str:
    text = _text(name, value)
    matches = [ioc for ioc in iocs if ioc.value == text]
    if not matches:
        if text in scope.untrusted_values:
            raise ToolCallRefused(RefusalReason.RAW_UNTRUSTED, f"{name} is raw case text")
        raise ToolCallRefused(RefusalReason.BAD_ARGUMENT, f"{name} is not a validated IOC")
    allowed = _IOC_TYPES[kind]
    if not any(ioc.type in allowed for ioc in matches):
        raise ToolCallRefused(RefusalReason.BAD_ARGUMENT, f"{name} is the wrong IOC type here")
    if kind is ArgKind.IP_EXTERNAL and is_internal_ip(text, internal_cidrs):
        raise ToolCallRefused(
            RefusalReason.INTERNAL_ADDRESS,
            f"{name} is a private address and is never sent to an external service",
        )
    return text


def _scalar(kind: ArgKind, name: str, value: object, scope: CaseScope) -> str | int | list[str]:
    if kind is ArgKind.QUERY:
        text = _text(name, value)
        try:
            query = validated(QueryText, text)
        except ValidationError as exc:
            raise ToolCallRefused(
                RefusalReason.BAD_ARGUMENT, f"{name} is 1 to 500 characters"
            ) from exc
        if _holds_raw(query, scope.untrusted_values):
            raise ToolCallRefused(RefusalReason.RAW_UNTRUSTED, f"{name} contains raw case text")
        return query
    try:
        return cast("str | int | list[str]", validated(_SCALAR_TYPES[kind], value))
    except ValidationError as exc:
        raise ToolCallRefused(
            RefusalReason.BAD_ARGUMENT, f"{name} is outside its allowed form or range"
        ) from exc


def _holds_raw(text: str, untrusted: frozenset[str]) -> bool:
    """True if ``text`` is a raw T1 or T2 value, or contains a long one. Case-insensitive."""
    lowered = text.casefold()
    for value in untrusted:
        folded = value.casefold()
        if lowered == folded or (len(folded) >= RAW_SUBSTRING_MIN and folded in lowered):
            return True
    return False
