"""The ``intel`` MCP server: threat-intel lookups over stdio (ARCHITECTURE §10, TASKS T5.4).

Run with ``python -m warden.tools.servers.intel_server``. Each provider key comes from the
environment this server was started with (``VT_API_KEY``, ``ABUSEIPDB_API_KEY``), which the Tool
Broker sets per server. ``Settings`` is not used, because it would read ``.env`` from the working
directory.
``WARDEN_VT_BASE_URL`` and ``WARDEN_ABUSEIPDB_BASE_URL`` only redirect the providers, for tests.
Provider calls run in a worker thread, so one slow lookup does not block the other tools.
"""

from __future__ import annotations

import asyncio
import os
from collections.abc import Callable

from mcp.server.fastmcp import FastMCP

from warden.models.tools import AbuseIPDBResult, LocalTIResult, VirusTotalResult
from warden.paths import get_paths
from warden.tools.intel.abuseipdb import ABUSEIPDB_BASE_URL, AbuseIPDBClient
from warden.tools.intel.base import ANY_KINDS, IntelError, checked_ioc
from warden.tools.intel.local_ti import LocalTI
from warden.tools.intel.virustotal import VT_BASE_URL, VirusTotalClient

mcp = FastMCP("warden-intel")


def _key(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise IntelError(f"{name} is not set for this server")
    return value


def _virustotal(look_up: Callable[[VirusTotalClient], VirusTotalResult]) -> VirusTotalResult:
    base = os.environ.get("WARDEN_VT_BASE_URL", VT_BASE_URL)
    with VirusTotalClient(_key("VT_API_KEY"), base_url=base) as client:
        return look_up(client)


def _abuseipdb(value: str) -> AbuseIPDBResult:
    base = os.environ.get("WARDEN_ABUSEIPDB_BASE_URL", ABUSEIPDB_BASE_URL)
    with AbuseIPDBClient(_key("ABUSEIPDB_API_KEY"), base_url=base) as client:
        return client.check(value)


@mcp.tool()
async def virustotal_hash(value: str) -> VirusTotalResult:
    """VirusTotal's report for a file hash: detection counts and the last scan date only."""
    return await asyncio.to_thread(_virustotal, lambda client: client.file(value))


@mcp.tool()
async def virustotal_ip(value: str) -> VirusTotalResult:
    """VirusTotal's report for a public IP address: detection counts and the last scan date only."""
    return await asyncio.to_thread(_virustotal, lambda client: client.ip(value))


@mcp.tool()
async def virustotal_domain(value: str) -> VirusTotalResult:
    """VirusTotal's report for a domain: detection counts and the last scan date only."""
    return await asyncio.to_thread(_virustotal, lambda client: client.domain(value))


@mcp.tool()
async def abuseipdb_ip(value: str) -> AbuseIPDBResult:
    """AbuseIPDB's confidence score, report count, country and Tor flag for a public address."""
    return await asyncio.to_thread(_abuseipdb, value)


@mcp.tool()
async def local_ti(value: str) -> LocalTIResult:
    """A lookup in the local threat-intel fixture. A miss is found=False, not an error."""
    checked = checked_ioc(value, ANY_KINDS)
    return await asyncio.to_thread(lambda: LocalTI.load(get_paths().ti_fixture).lookup(checked))


if __name__ == "__main__":
    mcp.run("stdio")
