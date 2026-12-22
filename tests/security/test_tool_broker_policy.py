"""Tool policy and argument validation: allowlist, raw values, handles, internal addresses.

TASKS T5.2, FR-TOOL-02, FR-SEC-06, ARCHITECTURE §6.1 (R2) and §10. Test-first.

The case constants match the synthetic case in ``tests/conftest.py``. The policy under test is the
shipped ``config/tool_policy.yaml``, so these tests check what actually runs.
"""

from __future__ import annotations

import asyncio
import hashlib
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest
from pydantic import ValidationError

from warden.graph.build import DEFAULT_STAGES
from warden.ingest.event_store import EventStore
from warden.models.alerts import Alert
from warden.models.config_models import GRAPH_NODES, ToolPolicyConfig
from warden.models.events import FieldValue, NormalizedEvent, Tier
from warden.models.field_analysis import ExtractedIOC
from warden.models.tools import ToolCall
from warden.paths import get_paths
from warden.tools import validation
from warden.tools.case import CaseScope, load_case_scope, scope_from_events, untrusted_values
from warden.tools.servers import (
    assets_server,
    intel_server,
    kb_server,
    response_server,
    siem_server,
)
from warden.tools.validation import RefusalReason, ToolCallRefused, check_call, load_tool_policy

CASE_ID = "case-1"
CASE_HOST = "WS-FIN-07"
TRIGGER_IMAGE = "C:\\Windows\\System32\\WindowsPowerShell\\powershell.exe"
RAW_T2 = "powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAG5ldy1vYmplY3Q="  # a T2 command line
POLICY = load_tool_policy(get_paths().config / "tool_policy.yaml")


@pytest.fixture
def scope(case_data_dir: Path) -> CaseScope:
    return load_case_scope(EventStore(case_data_dir / "warden.sqlite"), CASE_ID)


@pytest.fixture
def scope_with_t2(scope: CaseScope) -> CaseScope:
    """The same case, with one T2 command line among its raw values."""
    return replace(scope, untrusted_values=scope.untrusted_values | {RAW_T2})


def _host(scope: CaseScope) -> str:
    handle = scope.handle_for("H", CASE_HOST)
    assert handle is not None
    return handle


def _search_args(scope: CaseScope) -> dict[str, object]:
    return {
        "case_id": CASE_ID,
        "host": _host(scope),
        "window_minutes": 5,
        "event_codes": ["4624"],
    }


def _ioc(kind: str, value: str) -> ExtractedIOC:
    return ExtractedIOC(type=kind, value=value, source_handle="$F1")  # type: ignore[arg-type]


def _ip_kind(address: str) -> str:
    return "ipv6" if ":" in address else "ipv4"


def _call(
    scope: CaseScope,
    *,
    tool: str,
    arguments: dict[str, object],
    node: str = "gather",
    iocs: list[ExtractedIOC] | None = None,
) -> ToolCall:
    return check_call(
        POLICY, node=node, tool=tool, arguments=arguments, scope=scope, iocs=iocs or []
    )


def _refusal(
    scope: CaseScope,
    *,
    tool: str,
    arguments: dict[str, object],
    node: str = "gather",
    iocs: list[ExtractedIOC] | None = None,
) -> RefusalReason:
    with pytest.raises(ToolCallRefused) as excinfo:
        _call(scope, tool=tool, arguments=arguments, node=node, iocs=iocs)
    return excinfo.value.reason


# --- who may call what -----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("node", "tool"),
    [
        ("field_analyst", "siem.search_events"),  # the quarantined LLM has no tools
        ("behavioral_analyst", "intel.local_ti"),  # privileged LLMs never call tools
        ("adjudicator", "assets.lookup_host"),
        ("retrieve_kb", "siem.process_tree"),  # retrieve_kb may only call kb.search
        ("gather", "kb.search"),  # gather does not run the KB query
    ],
)
def test_a_tool_outside_the_nodes_allowlist_is_refused(
    scope: CaseScope, node: str, tool: str
) -> None:
    reason = _refusal(scope, node=node, tool=tool, arguments={})
    assert reason is RefusalReason.NOT_ALLOWLISTED


@pytest.mark.parametrize("tool", ["response.unknown_action", "siem.delete_events", "siem.a;rm"])
def test_a_tool_with_no_rules_is_refused(scope: CaseScope, tool: str) -> None:
    assert _refusal(scope, tool=tool, arguments={}) is RefusalReason.UNKNOWN_TOOL


def test_an_unknown_node_is_refused(scope: CaseScope) -> None:
    reason = _refusal(scope, node="rogue", tool="kb.search", arguments={"query": "x"})
    assert reason is RefusalReason.UNKNOWN_NODE


def test_an_allowed_call_is_returned_as_a_tool_call(scope: CaseScope) -> None:
    arguments = _search_args(scope)
    call = _call(scope, tool="siem.search_events", arguments=arguments)
    assert call == ToolCall(node="gather", tool="siem.search_events", arguments=arguments)


# --- raw text where a handle or an IOC belongs ----------------------------------------------


def test_a_raw_t2_string_is_refused_as_a_query(scope_with_t2: CaseScope) -> None:
    reason = _refusal(
        scope_with_t2, node="retrieve_kb", tool="kb.search", arguments={"query": RAW_T2}
    )
    assert reason is RefusalReason.RAW_UNTRUSTED


def test_a_query_that_contains_a_raw_t2_string_is_refused(scope_with_t2: CaseScope) -> None:
    query = f"suspicious {RAW_T2} execution"
    reason = _refusal(
        scope_with_t2, node="retrieve_kb", tool="kb.search", arguments={"query": query}
    )
    assert reason is RefusalReason.RAW_UNTRUSTED


def test_a_short_raw_value_is_refused_when_it_is_the_whole_query(scope: CaseScope) -> None:
    # "alice" is a T1 TargetUserName in the synthetic case, so it is a raw value.
    reason = _refusal(scope, node="retrieve_kb", tool="kb.search", arguments={"query": "alice"})
    assert reason is RefusalReason.RAW_UNTRUSTED


def test_a_raw_value_where_a_handle_is_required_is_refused(scope: CaseScope) -> None:
    guid = "{00000000-0000-0000-0000-000000000001}"  # the case's own process GUID, unhandled
    reason = _refusal(
        scope, tool="siem.process_tree", arguments={"case_id": CASE_ID, "process": guid}
    )
    assert reason is RefusalReason.RAW_UNTRUSTED


def test_a_bare_handle_without_the_dollar_sign_is_treated_as_raw(scope: CaseScope) -> None:
    reason = _refusal(
        scope, tool="siem.process_tree", arguments={"case_id": CASE_ID, "process": "P1"}
    )
    assert reason is RefusalReason.RAW_UNTRUSTED


def test_a_raw_value_is_never_accepted_as_an_ioc(scope_with_t2: CaseScope) -> None:
    reason = _refusal(scope_with_t2, tool="intel.local_ti", arguments={"value": RAW_T2})
    assert reason is RefusalReason.RAW_UNTRUSTED


def test_a_string_that_is_not_a_validated_ioc_is_refused(scope: CaseScope) -> None:
    reason = _refusal(
        scope,
        tool="intel.local_ti",
        arguments={"value": "198.51.100.9"},
        iocs=[_ioc("ipv4", "198.51.100.10")],
    )
    assert reason is RefusalReason.BAD_ARGUMENT


# --- handles ----------------------------------------------------------------------------------


@pytest.mark.parametrize("handle", ["$H9", "$U1"])  # no such host; $U1 is a user, not a host
def test_a_handle_that_does_not_resolve_as_a_host_is_refused(scope: CaseScope, handle: str) -> None:
    reason = _refusal(
        scope, tool="assets.lookup_host", arguments={"case_id": CASE_ID, "host": handle}
    )
    assert reason is RefusalReason.UNRESOLVED_HANDLE


@pytest.mark.parametrize("handle", ["$h1", "$H1; DROP", "$H", "$X1"])
def test_a_malformed_handle_is_refused(scope: CaseScope, handle: str) -> None:
    reason = _refusal(
        scope, tool="assets.lookup_host", arguments={"case_id": CASE_ID, "host": handle}
    )
    assert reason is RefusalReason.BAD_ARGUMENT


# --- internal addresses never leave for an external service ----------------------------------


INTERNAL_ADDRESSES = ["10.1.2.3", "172.16.9.9", "192.168.1.20", "127.0.0.1", "169.254.10.1"]
# 0.0.0.0 is listed on purpose: it must be refused, and here it is only a value, not a bind.
INTERNAL_ADDRESSES += ["0.0.0.0", "fd00::1"]  # noqa: S104 (the value under test, not a bind)
EXTERNAL_TOOLS = ["intel.abuseipdb_ip", "intel.virustotal_ip"]


@pytest.mark.parametrize("tool", EXTERNAL_TOOLS)
@pytest.mark.parametrize("address", INTERNAL_ADDRESSES)
def test_a_private_address_is_never_sent_to_an_external_service(
    scope: CaseScope, tool: str, address: str
) -> None:
    reason = _refusal(
        scope,
        tool=tool,
        arguments={"value": address},
        iocs=[_ioc(_ip_kind(address), address)],
    )
    assert reason is RefusalReason.INTERNAL_ADDRESS


@pytest.mark.parametrize("tool", EXTERNAL_TOOLS)
@pytest.mark.parametrize("address", ["203.0.113.7", "2001:db8::7"])
def test_a_public_address_may_go_to_an_external_service(
    scope: CaseScope, tool: str, address: str
) -> None:
    call = _call(
        scope,
        tool=tool,
        arguments={"value": address},
        iocs=[_ioc(_ip_kind(address), address)],
    )
    assert call.arguments == {"value": address}


def test_a_private_address_may_go_to_the_local_fixture(scope: CaseScope) -> None:
    call = _call(
        scope,
        tool="intel.local_ti",
        arguments={"value": "10.1.2.3"},
        iocs=[_ioc("ipv4", "10.1.2.3")],
    )
    assert call.arguments == {"value": "10.1.2.3"}


def test_a_hash_is_refused_where_an_ip_is_required(scope: CaseScope) -> None:
    sha256 = "a" * 64
    reason = _refusal(
        scope,
        tool="intel.abuseipdb_ip",
        arguments={"value": sha256},
        iocs=[_ioc("sha256", sha256)],
    )
    assert reason is RefusalReason.BAD_ARGUMENT


def test_a_domain_is_accepted_by_the_domain_lookup_only(scope: CaseScope) -> None:
    domain = "updates.example.net"
    call = _call(
        scope,
        tool="intel.virustotal_domain",
        arguments={"value": domain},
        iocs=[_ioc("domain", domain)],
    )
    assert call.arguments == {"value": domain}
    reason = _refusal(
        scope,
        tool="intel.virustotal_ip",
        arguments={"value": domain},
        iocs=[_ioc("domain", domain)],
    )
    assert reason is RefusalReason.BAD_ARGUMENT


# --- case scope and argument shape -------------------------------------------------------------


def test_a_call_for_another_case_is_refused(scope: CaseScope) -> None:
    arguments = _search_args(scope) | {"case_id": "case-0"}
    reason = _refusal(scope, tool="siem.search_events", arguments=arguments)
    assert reason is RefusalReason.WRONG_CASE


def test_an_unknown_argument_is_refused(scope: CaseScope) -> None:
    arguments = _search_args(scope) | {"shell": "cmd.exe"}
    reason = _refusal(scope, tool="siem.search_events", arguments=arguments)
    assert reason is RefusalReason.BAD_ARGUMENT


def test_a_missing_required_argument_is_refused(scope: CaseScope) -> None:
    arguments = _search_args(scope)
    del arguments["window_minutes"]
    reason = _refusal(scope, tool="siem.search_events", arguments=arguments)
    assert reason is RefusalReason.BAD_ARGUMENT


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("window_minutes", 0),
        ("window_minutes", 1441),
        ("event_codes", ["4624 OR 1=1"]),
        ("event_codes", ["1"] * 21),
    ],
)
def test_scalar_limits_are_enforced(scope: CaseScope, key: str, value: object) -> None:
    arguments = _search_args(scope) | {key: value}
    reason = _refusal(scope, tool="siem.search_events", arguments=arguments)
    assert reason is RefusalReason.BAD_ARGUMENT


def test_an_optional_argument_may_be_omitted(scope: CaseScope) -> None:
    call = _call(
        scope,
        node="retrieve_kb",
        tool="kb.search",
        arguments={"query": "encoded PowerShell execution"},
    )
    assert call.arguments == {"query": "encoded PowerShell execution"}


def test_k_outside_its_limits_is_refused(scope: CaseScope) -> None:
    reason = _refusal(scope, node="retrieve_kb", tool="kb.search", arguments={"query": "x", "k": 0})
    assert reason is RefusalReason.BAD_ARGUMENT


# --- untrusted values --------------------------------------------------------------------------


def test_the_case_scope_carries_its_raw_t1_values(scope: CaseScope) -> None:
    assert TRIGGER_IMAGE in scope.untrusted_values


def test_t0_values_are_not_untrusted() -> None:
    raw = b"<Event>"
    event = NormalizedEvent(
        event_id="evtx:0",
        source="evtx",
        source_file="case.evtx",
        source_sha256="0" * 64,
        raw=raw,
        raw_sha256=hashlib.sha256(raw).hexdigest(),
        ts=datetime(2026, 10, 3, 12, 0, tzinfo=UTC),
        host=CASE_HOST,
        channel="Microsoft-Windows-Sysmon/Operational",
        event_code="1",
        fields={
            "Computer": FieldValue(handle="$F1", path="Computer", value=CASE_HOST, tier=Tier.T0),
            "EventData.Image": FieldValue(
                handle="$F2", path="EventData.Image", value=TRIGGER_IMAGE, tier=Tier.T1
            ),
            "EventData.CommandLine": FieldValue(
                handle="$F3", path="EventData.CommandLine", value=RAW_T2, tier=Tier.T2
            ),
        },
    )
    assert untrusted_values([event]) == frozenset({TRIGGER_IMAGE, RAW_T2})


# --- raw values the alert itself already states ----------------------------------------------

SSH_TITLE = "SSH Failed Password Attempt (WARDEN custom)"
SSH_SOURCE_IP = "112.95.230.3"
SSH_MESSAGE = "Failed password for root from 112.95.230.3 port 22 ssh2"


def _ssh_scope() -> CaseScope:
    """The real shape of the SSH backlog: every failed-password alert carries the value
    ``password`` (exactly 8 characters) in its ``auth_method`` field, and its rule title says
    "Password"."""
    raw = b"sshd: Failed password for root from 112.95.230.3"
    fields = {
        "auth_method": ("password", Tier.T1),
        "auth_result": ("failure", Tier.T1),
        "src_ip": (SSH_SOURCE_IP, Tier.T2),
        "message": (SSH_MESSAGE, Tier.T2),
    }
    event = NormalizedEvent(
        event_id="ssh:0",
        source="ssh",
        source_file="auth.log",
        source_sha256="0" * 64,
        raw=raw,
        raw_sha256=hashlib.sha256(raw).hexdigest(),
        ts=datetime(2026, 10, 3, 12, 0, tzinfo=UTC),
        host="LabSZ",
        channel="auth",
        event_code="ssh_failed_password",
        fields={
            path: FieldValue(handle=f"$F{i}", path=path, value=value, tier=tier)
            for i, (path, (value, tier)) in enumerate(fields.items(), start=1)
        },
    )
    alert = Alert(
        alert_id="a" * 32,
        rule_id="WARDEN-CUSTOM-SSH",
        rule_title=SSH_TITLE,
        rule_level="low",
        rule_tags=["attack.credential-access", "attack.t1110"],
        family="auth_brute_force",
        host="LabSZ",
        first_seen=event.ts,
        last_seen=event.ts,
        trigger_event_ids=["ssh:0"],
        context_event_ids=[],
    )
    return scope_from_events("a" * 32, alert, [event])


def test_a_raw_value_the_alert_itself_states_is_not_withheld_from_its_own_title_query() -> None:
    """Regression (2026-10-25, first real backlog run): ``retrieve_kb`` queries the rule title
    (T0). Every SSH failed-password alert's ``auth_method`` is the T1 value ``password`` -- 8
    characters, the substring threshold -- and the title contains "Password", so the guard
    refused the title as "raw case text" and every SSH alert ended in ``needs_human``. A value the
    alert's own T0 metadata already states says nothing the metadata does not."""
    scope = _ssh_scope()

    assert "password" not in scope.untrusted_values
    checked = _call(scope, node="retrieve_kb", tool="kb.search", arguments={"query": SSH_TITLE})
    assert checked.arguments["query"] == SSH_TITLE


def test_genuinely_raw_case_values_are_still_withheld_after_the_exemption() -> None:
    scope = _ssh_scope()

    assert SSH_SOURCE_IP in scope.untrusted_values
    assert SSH_MESSAGE in scope.untrusted_values
    reason = _refusal(
        scope,
        node="retrieve_kb",
        tool="kb.search",
        arguments={"query": f"{SSH_TITLE} {SSH_SOURCE_IP}"},
    )
    assert reason is RefusalReason.RAW_UNTRUSTED


def test_a_whole_raw_message_is_refused_as_a_query_though_it_contains_the_title_word() -> None:
    reason = _refusal(
        _ssh_scope(), node="retrieve_kb", tool="kb.search", arguments={"query": SSH_MESSAGE}
    )
    assert reason is RefusalReason.RAW_UNTRUSTED


def test_the_exemption_is_only_for_values_the_alert_metadata_contains() -> None:
    # `failure` is a T1 value too, but neither the title, the tags nor the family say it
    assert "failure" in _ssh_scope().untrusted_values


# --- the shipped policy and the registry -----------------------------------------------------


def test_the_shipped_policy_loads_and_covers_the_private_ranges() -> None:
    assert "10.0.0.0/8" in POLICY.internal_cidrs
    assert "192.168.0.0/16" in POLICY.internal_cidrs
    assert POLICY.node_allowlist["retrieve_kb"] == ["kb.search"]
    assert "siem.search_events" in POLICY.node_allowlist["gather"]


def test_every_name_in_the_shipped_policy_has_argument_rules() -> None:
    assert set(POLICY.node_allowlist) <= GRAPH_NODES
    for tools in POLICY.node_allowlist.values():
        for tool in tools:
            assert tool in validation.TOOL_ARGS, tool


def test_the_graph_node_list_matches_the_graph() -> None:
    assert frozenset(DEFAULT_STAGES) == GRAPH_NODES


def test_the_argument_rules_match_the_implemented_servers() -> None:
    servers = {
        "siem": siem_server.mcp,
        "assets": assets_server.mcp,
        "kb": kb_server.mcp,
        "intel": intel_server.mcp,
        "response": response_server.mcp,
    }
    registered = {name for name in validation.TOOL_ARGS if name.split(".")[0] in servers}
    served: set[str] = set()
    for prefix, server in servers.items():
        for tool in asyncio.run(server.list_tools()):
            name = f"{prefix}.{tool.name}"
            served.add(name)
            rules = validation.TOOL_ARGS[name]
            schema = tool.inputSchema
            assert set(rules) == set(schema["properties"]), name
            required = {arg for arg, rule in rules.items() if not rule.optional}
            assert required == set(schema.get("required", [])), name
    assert registered == served


def test_a_policy_must_name_its_internal_addresses() -> None:
    with pytest.raises(ValidationError):
        ToolPolicyConfig(node_allowlist={}, internal_cidrs=[])


def test_a_policy_with_an_unknown_node_is_refused() -> None:
    with pytest.raises(ValidationError):
        ToolPolicyConfig(node_allowlist={"rogue": ["kb.search"]}, internal_cidrs=["10.0.0.0/8"])


def test_a_policy_with_a_bad_cidr_is_refused() -> None:
    with pytest.raises(ValidationError):
        ToolPolicyConfig(node_allowlist={}, internal_cidrs=["10.0.0.0/99"])
