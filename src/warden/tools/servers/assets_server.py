"""The ``assets`` MCP server: host and user criticality from the inventory (ARCHITECTURE §10, T5.1).

Run with ``python -m warden.tools.servers.assets_server``. Names come from ``config/assets.yaml``
and never from the case, so the answer carries the caller's handle and the inventory's facts.
"""

from __future__ import annotations

from mcp.server.fastmcp import FastMCP

from warden.models.tools import AssetRecord
from warden.paths import get_paths
from warden.tools.args import CaseId, EntityHandle
from warden.tools.assets import load_inventory, lookup
from warden.tools.case import load_case_scope, open_store, resolve

mcp = FastMCP("warden-assets")


@mcp.tool()
def lookup_host(case_id: CaseId, host: EntityHandle) -> AssetRecord:
    """Role, criticality, owner and crown-jewel flag of a host in the case.

    A host that is not in the inventory is returned as unknown. It is never returned as low.
    """
    scope = load_case_scope(open_store(), case_id)
    value = resolve(scope, host, "H")
    inventory = load_inventory(get_paths().config / "assets.yaml")
    return lookup(inventory, "host", value, handle=host)


@mcp.tool()
def lookup_user(case_id: CaseId, user: EntityHandle) -> AssetRecord:
    """Role, criticality and owner of a user in the case, from the inventory."""
    scope = load_case_scope(open_store(), case_id)
    value = resolve(scope, user, "U")
    inventory = load_inventory(get_paths().config / "assets.yaml")
    return lookup(inventory, "user", value, handle=user)


if __name__ == "__main__":
    mcp.run("stdio")
