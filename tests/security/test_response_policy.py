"""Policy and argument checks for the response catalogue (TASKS T5.6, ARCHITECTURE §10, §11.2).

These run through ``check_call`` only, with no server. The internal-address refusal for
``block_external_ip``/``unblock_ip`` comes from reusing ``ArgKind.IP_EXTERNAL`` (the same kind the
intel tools use), not a parallel check, so it is proven here the same way it is proven for intel.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from warden.ingest.event_store import EventStore
from warden.models.field_analysis import ExtractedIOC
from warden.paths import get_paths
from warden.tools.case import CaseScope, load_case_scope
from warden.tools.servers import response_server
from warden.tools.validation import RefusalReason, ToolCallRefused, check_call, load_tool_policy

CASE_ID = "case-1"
CASE_HOST = "WS-FIN-07"
REAL = get_paths()
POLICY = load_tool_policy(REAL.config / "tool_policy.yaml")
APPROVAL = "x" * 32  # shape only: check_call never parses it as JSON, that is the server's job

RESPONSE_TOOLS = [
    "response.isolate_host",
    "response.unisolate_host",
    "response.block_external_ip",
    "response.unblock_ip",
    "response.kill_process",
    "response.quarantine_file",
    "response.disable_account",
    "response.enable_account",
    "response.add_to_watchlist",
]
TIER_GE_1_TOOLS = [tool for tool in RESPONSE_TOOLS if tool != "response.add_to_watchlist"]


@pytest.fixture
def scope(case_data_dir: Path) -> CaseScope:
    return load_case_scope(EventStore(case_data_dir / "warden.sqlite"), CASE_ID)


def _host(scope: CaseScope) -> str:
    handle = scope.handle_for("H", CASE_HOST)
    assert handle is not None
    return handle


def _user(scope: CaseScope) -> str:
    handle = scope.handle_for("U", "alice")
    assert handle is not None
    return handle


def _process(scope: CaseScope) -> str:
    handle = scope.handle_for("P", "{00000000-0000-0000-0000-000000000001}")
    assert handle is not None
    return handle


def _ioc(kind: str, value: str) -> ExtractedIOC:
    return ExtractedIOC(type=kind, value=value, source_handle="$F1")  # type: ignore[arg-type]


def _args(scope: CaseScope, tool: str) -> dict[str, object]:
    """A well-formed argument set for ``tool``, so a test can isolate one field to break."""
    base: dict[str, object] = {"case_id": CASE_ID}
    if tool in {"response.isolate_host", "response.unisolate_host"}:
        base["target"] = _host(scope)
    elif tool in {"response.disable_account", "response.enable_account"}:
        base["target"] = _user(scope)
    elif tool == "response.kill_process":
        base["target"] = _process(scope)
    elif tool == "response.quarantine_file":
        base["target"] = "a" * 64
    else:
        base["target"] = "203.0.113.7"
    if tool in TIER_GE_1_TOOLS:
        base["approval"] = APPROVAL
    return base


def _iocs_for(tool: str) -> list[ExtractedIOC]:
    if tool in {"response.block_external_ip", "response.unblock_ip"}:
        return [_ioc("ipv4", "203.0.113.7")]
    if tool == "response.quarantine_file":
        return [_ioc("sha256", "a" * 64)]
    if tool == "response.add_to_watchlist":
        return [_ioc("ipv4", "203.0.113.7")]
    return []


# --- node allowlist: only `execute` may call a response tool -----------------------------------


@pytest.mark.parametrize("tool", RESPONSE_TOOLS)
def test_a_response_tool_is_refused_outside_the_execute_node(scope: CaseScope, tool: str) -> None:
    with pytest.raises(ToolCallRefused) as excinfo:
        check_call(
            POLICY,
            node="gather",
            tool=tool,
            arguments=_args(scope, tool),
            scope=scope,
            iocs=_iocs_for(tool),
        )
    assert excinfo.value.reason is RefusalReason.NOT_ALLOWLISTED


@pytest.mark.parametrize("tool", RESPONSE_TOOLS)
def test_a_response_tool_is_allowed_under_the_execute_node(scope: CaseScope, tool: str) -> None:
    call = check_call(
        POLICY,
        node="execute",
        tool=tool,
        arguments=_args(scope, tool),
        scope=scope,
        iocs=_iocs_for(tool),
    )
    assert call.tool == tool


# --- internal addresses never reach block_external_ip / unblock_ip -----------------------------

INTERNAL_ADDRESSES = ["10.1.2.3", "172.16.9.9", "192.168.1.20", "127.0.0.1", "0.0.0.0"]  # noqa: S104


@pytest.mark.parametrize("tool", ["response.block_external_ip", "response.unblock_ip"])
@pytest.mark.parametrize("address", INTERNAL_ADDRESSES)
def test_an_internal_address_is_refused_for_block_external_ip(
    scope: CaseScope, tool: str, address: str
) -> None:
    arguments = {"case_id": CASE_ID, "target": address, "approval": APPROVAL}
    with pytest.raises(ToolCallRefused) as excinfo:
        check_call(
            POLICY,
            node="execute",
            tool=tool,
            arguments=arguments,
            scope=scope,
            iocs=[_ioc("ipv4", address)],
        )
    assert excinfo.value.reason is RefusalReason.INTERNAL_ADDRESS


@pytest.mark.parametrize("tool", ["response.block_external_ip", "response.unblock_ip"])
def test_a_public_address_is_accepted_for_block_external_ip(scope: CaseScope, tool: str) -> None:
    arguments = {"case_id": CASE_ID, "target": "203.0.113.7", "approval": APPROVAL}
    call = check_call(
        POLICY,
        node="execute",
        tool=tool,
        arguments=arguments,
        scope=scope,
        iocs=[_ioc("ipv4", "203.0.113.7")],
    )
    assert call.arguments["target"] == "203.0.113.7"


# --- approval is required for tier >= 1, forbidden for tier 0 ----------------------------------


@pytest.mark.parametrize("tool", TIER_GE_1_TOOLS)
def test_a_missing_approval_is_refused_for_a_tier_ge_1_tool(scope: CaseScope, tool: str) -> None:
    arguments = _args(scope, tool)
    del arguments["approval"]
    with pytest.raises(ToolCallRefused) as excinfo:
        check_call(
            POLICY,
            node="execute",
            tool=tool,
            arguments=arguments,
            scope=scope,
            iocs=_iocs_for(tool),
        )
    assert excinfo.value.reason is RefusalReason.BAD_ARGUMENT


def test_an_approval_argument_is_refused_for_the_tier_0_tool(scope: CaseScope) -> None:
    arguments = _args(scope, "response.add_to_watchlist") | {"approval": APPROVAL}
    with pytest.raises(ToolCallRefused) as excinfo:
        check_call(
            POLICY,
            node="execute",
            tool="response.add_to_watchlist",
            arguments=arguments,
            scope=scope,
            iocs=_iocs_for("response.add_to_watchlist"),
        )
    assert excinfo.value.reason is RefusalReason.BAD_ARGUMENT


@pytest.mark.parametrize("token", ["", "x" * 4097])
def test_an_approval_token_outside_its_length_bounds_is_refused(
    scope: CaseScope, token: str
) -> None:
    arguments = {"case_id": CASE_ID, "target": "203.0.113.7", "approval": token}
    with pytest.raises(ToolCallRefused) as excinfo:
        check_call(
            POLICY,
            node="execute",
            tool="response.block_external_ip",
            arguments=arguments,
            scope=scope,
            iocs=[_ioc("ipv4", "203.0.113.7")],
        )
    assert excinfo.value.reason is RefusalReason.BAD_ARGUMENT


# --- target kind and case scope -----------------------------------------------------------------


def test_a_user_handle_is_refused_where_a_host_is_required(scope: CaseScope) -> None:
    arguments = {"case_id": CASE_ID, "target": _user(scope), "approval": APPROVAL}
    with pytest.raises(ToolCallRefused) as excinfo:
        check_call(
            POLICY,
            node="execute",
            tool="response.isolate_host",
            arguments=arguments,
            scope=scope,
            iocs=[],
        )
    assert excinfo.value.reason is RefusalReason.UNRESOLVED_HANDLE


def test_a_hash_is_refused_where_an_ip_is_required(scope: CaseScope) -> None:
    sha256 = "a" * 64
    arguments = {"case_id": CASE_ID, "target": sha256, "approval": APPROVAL}
    with pytest.raises(ToolCallRefused) as excinfo:
        check_call(
            POLICY,
            node="execute",
            tool="response.block_external_ip",
            arguments=arguments,
            scope=scope,
            iocs=[_ioc("sha256", sha256)],
        )
    assert excinfo.value.reason is RefusalReason.BAD_ARGUMENT


def test_a_call_for_another_case_is_refused(scope: CaseScope) -> None:
    arguments = _args(scope, "response.add_to_watchlist") | {"case_id": "case-0"}
    with pytest.raises(ToolCallRefused) as excinfo:
        check_call(
            POLICY,
            node="execute",
            tool="response.add_to_watchlist",
            arguments=arguments,
            scope=scope,
            iocs=_iocs_for("response.add_to_watchlist"),
        )
    assert excinfo.value.reason is RefusalReason.WRONG_CASE


# --- the shipped policy -------------------------------------------------------------------------


def test_the_shipped_policy_allowlists_every_response_tool_under_execute() -> None:
    assert set(POLICY.node_allowlist["execute"]) == set(RESPONSE_TOOLS)


def test_the_argument_rules_match_the_served_response_schema() -> None:
    import asyncio

    from warden.tools import validation

    served = {f"response.{tool.name}" for tool in asyncio.run(response_server.mcp.list_tools())}
    assert served == set(RESPONSE_TOOLS)
    for tool in RESPONSE_TOOLS:
        assert tool in validation.TOOL_ARGS
