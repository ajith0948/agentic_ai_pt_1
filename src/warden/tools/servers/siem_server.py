"""The ``siem`` MCP server: four questions about a case, over stdio (ARCHITECTURE §10, TASKS T5.1).

Run with ``python -m warden.tools.servers.siem_server``. The server reads the event store under
``WARDEN_DATA_DIR`` and never writes to it. Every answer is scoped to the case named by ``case_id``.
"""

from __future__ import annotations

from mcp.server.fastmcp import FastMCP

from warden.models.tools import (
    LogonHistoryResult,
    PriorAlertsResult,
    ProcessTreeResult,
    SearchEventsResult,
)
from warden.tools import siem_tools
from warden.tools.args import (
    CaseId,
    EntityHandle,
    EventCodeList,
    LookbackDays,
    RuleId,
    WindowMinutes,
)
from warden.tools.case import load_case_scope, open_store

mcp = FastMCP("warden-siem")


@mcp.tool()
def search_events(
    case_id: CaseId,
    host: EntityHandle,
    window_minutes: WindowMinutes,
    event_codes: EventCodeList | None = None,
) -> SearchEventsResult:
    """Events on the case host, inside the case span widened by window_minutes.

    Returns event ids and T0 metadata only. No raw record or field value is included.
    """
    store = open_store()
    scope = load_case_scope(store, case_id)
    return siem_tools.search_events(
        store,
        scope,
        host=host,
        window_minutes=window_minutes,
        event_codes=event_codes,
    )


@mcp.tool()
def process_tree(case_id: CaseId, process: EntityHandle) -> ProcessTreeResult:
    """A process and its children on the case host, linked by process handles.

    A GUID that the case does not hold is withheld, and its link is counted in unresolved_links.
    """
    store = open_store()
    scope = load_case_scope(store, case_id)
    return siem_tools.process_tree(store, scope, process=process)


@mcp.tool()
def prior_alerts(
    case_id: CaseId,
    host: EntityHandle,
    rule_id: RuleId,
    lookback_days: LookbackDays,
) -> PriorAlertsResult:
    """Counts of earlier alerts on the case host for one rule, by verdict.

    The window ends the moment the case was first seen, so the case itself is never counted.
    """
    store = open_store()
    scope = load_case_scope(store, case_id)
    return siem_tools.prior_alerts(
        store,
        scope,
        host=host,
        rule_id=rule_id,
        lookback_days=lookback_days,
    )


@mcp.tool()
def logon_history(
    case_id: CaseId,
    user: EntityHandle,
    host: EntityHandle,
    window_minutes: WindowMinutes,
) -> LogonHistoryResult:
    """Logons by one user on the case host inside the case span, by logon type and outcome."""
    store = open_store()
    scope = load_case_scope(store, case_id)
    return siem_tools.logon_history(
        store,
        scope,
        user=user,
        host=host,
        window_minutes=window_minutes,
    )


if __name__ == "__main__":
    mcp.run("stdio")
