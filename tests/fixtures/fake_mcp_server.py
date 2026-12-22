"""A stand-in siem server for the Tool Broker's stdio tests (TASKS T5.3). Not a real server.

``search_events`` answers at once. ``process_tree`` sleeps past the broker's timeout.
``prior_alerts`` ends the process, as a crashed server would.
"""

from __future__ import annotations

import asyncio
import os
from datetime import UTC, datetime

from mcp.server.fastmcp import FastMCP

from warden.models.tools import PriorAlertsResult, ProcessTreeResult, SearchEventsResult

mcp = FastMCP("fake-siem")
_NOW = datetime(2026, 10, 3, 12, 0, tzinfo=UTC)


@mcp.tool()
def search_events(
    case_id: str, host: str, window_minutes: int, event_codes: list[str] | None = None
) -> SearchEventsResult:
    return SearchEventsResult(
        host_handle=host, window_start=_NOW, window_end=_NOW, events=[], total=0, truncated=False
    )


@mcp.tool()
async def process_tree(case_id: str, process: str) -> ProcessTreeResult:
    await asyncio.sleep(5)
    return ProcessTreeResult(process_handle=process, processes=[], total=0, truncated=False)


@mcp.tool()
def prior_alerts(case_id: str, host: str, rule_id: str, lookback_days: int) -> PriorAlertsResult:
    os._exit(3)


if __name__ == "__main__":
    mcp.run("stdio")
