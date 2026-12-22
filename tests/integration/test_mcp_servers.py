"""Each MCP server runs over stdio and answers its tools (TASKS T5.1). Test-first.

Servers are separate processes, started as python -m warden.tools.servers.<name> with the same
interpreter as the tests. The siem and assets servers read a temporary data directory that holds
the synthetic case. The kb server reads the real index and cache. Its query is one of the 50
labelled queries, so its vector is already cached and nothing is sent to the network. The kb test
is skipped when the index is not built.
"""

from __future__ import annotations

import os
import sys
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.types import CallToolResult

from warden.ingest.event_store import EventStore
from warden.paths import get_paths
from warden.tools.case import load_case_scope

REAL = get_paths()
CASE_ID = "case-1"
CACHED_QUERY = "powershell launched with a long base64 string passed to -EncodedCommand"

needs_index = pytest.mark.skipif(
    not (REAL.kb_chunks_file.exists() and REAL.qdrant_dir.exists()),
    reason="KB index not built (run `warden kb build`)",
)


@asynccontextmanager
async def _server(module: str, *, data_dir: Path | None) -> AsyncIterator[ClientSession]:
    env = dict(os.environ)
    env.pop("WARDEN_DATA_DIR", None)
    if data_dir is not None:
        env["WARDEN_DATA_DIR"] = str(data_dir)
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", module],
        env=env,
        cwd=str(REAL.root),
    )
    async with stdio_client(params) as (read, write), ClientSession(read, write) as session:
        await session.initialize()
        yield session


def _payload(result: CallToolResult) -> dict[str, Any]:
    data: dict[str, Any] = dict(result.structuredContent or {})
    # FastMCP may wrap a non-object return value under "result"; unwrap it either way.
    return data.get("result", data) if set(data) == {"result"} else data


def _host_handle(data_dir: Path) -> str:
    scope = load_case_scope(EventStore(data_dir / "warden.sqlite"), CASE_ID)
    handle = scope.handle_for("H", "WS-FIN-07")
    assert handle is not None
    return handle


def _user_handle(data_dir: Path, user: str) -> str:
    scope = load_case_scope(EventStore(data_dir / "warden.sqlite"), CASE_ID)
    handle = scope.handle_for("U", user)
    assert handle is not None
    return handle


async def test_each_server_lists_exactly_its_tools(case_data_dir: Path) -> None:
    expected = {
        "warden.tools.servers.siem_server": {
            "search_events",
            "process_tree",
            "prior_alerts",
            "logon_history",
        },
        "warden.tools.servers.assets_server": {"lookup_host", "lookup_user"},
        "warden.tools.servers.kb_server": {"search"},
    }
    for module, names in expected.items():
        async with _server(module, data_dir=case_data_dir) as session:
            listed = await session.list_tools()
            assert {tool.name for tool in listed.tools} == names, module


async def test_the_siem_server_answers_search_and_refuses_a_wrong_handle(
    case_data_dir: Path,
) -> None:
    host = _host_handle(case_data_dir)
    async with _server("warden.tools.servers.siem_server", data_dir=case_data_dir) as session:
        ok = await session.call_tool(
            "search_events",
            {"case_id": CASE_ID, "host": host, "window_minutes": 5},
        )
        assert ok.isError is False
        event_ids = {event["event_id"] for event in _payload(ok)["events"]}
        assert {"evtx:0", "evtx:1", "evtx:2"} <= event_ids
        assert "evtx:5" not in event_ids  # another host

        refused = await session.call_tool(
            "search_events",
            {
                "case_id": CASE_ID,
                "host": _user_handle(case_data_dir, "alice"),
                "window_minutes": 5,
            },
        )
        assert refused.isError is True


async def test_the_siem_server_rejects_a_window_outside_its_limits(case_data_dir: Path) -> None:
    host = _host_handle(case_data_dir)
    async with _server("warden.tools.servers.siem_server", data_dir=case_data_dir) as session:
        result = await session.call_tool(
            "search_events",
            {"case_id": CASE_ID, "host": host, "window_minutes": 100000},
        )
        assert result.isError is True


async def test_the_assets_server_looks_up_the_case_host_and_user(case_data_dir: Path) -> None:
    async with _server("warden.tools.servers.assets_server", data_dir=case_data_dir) as session:
        host = await session.call_tool(
            "lookup_host",
            {"case_id": CASE_ID, "host": _host_handle(case_data_dir)},
        )
        assert host.isError is False
        assert _payload(host)["found"] is True
        assert _payload(host)["crown_jewel"] is False

        user = await session.call_tool(
            "lookup_user",
            {"case_id": CASE_ID, "user": _user_handle(case_data_dir, "alice")},
        )
        assert user.isError is False
        assert _payload(user)["found"] is True


@needs_index
async def test_the_kb_server_answers_a_cached_query_and_refuses_k_zero() -> None:
    async with _server("warden.tools.servers.kb_server", data_dir=None) as session:
        ok = await session.call_tool("search", {"query": CACHED_QUERY, "k": 3})
        assert ok.isError is False
        assert len(_payload(ok)["hits"]) == 3

        bad = await session.call_tool("search", {"query": CACHED_QUERY, "k": 0})
        assert bad.isError is True
