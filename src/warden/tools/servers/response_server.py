"""The ``response`` MCP server: mock EDR/firewall/IdP actions over stdio (ARCHITECTURE §10, §11.2;
TASKS T5.6).

Run with ``python -m warden.tools.servers.response_server``. Every mutation lands in
``data/mock_edr_state.json`` under ``WARDEN_DATA_DIR``; nothing here ever reaches a real host,
firewall or account (CLAUDE.md rule 4). Tier >= 1 tools take a signed ``Approval`` (canonical JSON)
and verify it themselves against ``config/approvers/*.pub`` and the nonce store, even though the
caller is expected to have checked it already (defence in depth, ARCHITECTURE §10).
"""

from __future__ import annotations

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from mcp.server.fastmcp import FastMCP

from warden.governance.approvals import NonceStore, load_public_keys
from warden.models.actions import ActionResult
from warden.paths import get_paths
from warden.tools import response_tools
from warden.tools.args import ApprovalToken, CaseId, EntityHandle
from warden.tools.case import load_case_scope, open_store

mcp = FastMCP("warden-response")


def _keys() -> dict[str, Ed25519PublicKey]:
    return load_public_keys(get_paths().config / "approvers")


def _nonces() -> NonceStore:
    return NonceStore(get_paths().approval_nonces_db)


@mcp.tool()
def isolate_host(case_id: CaseId, target: EntityHandle, approval: ApprovalToken) -> ActionResult:
    """Isolate the case host from the network. Tier 3: always needs a signed approval."""
    scope = load_case_scope(open_store(), case_id)
    return response_tools.isolate_host(
        scope,
        target,
        approval,
        state_path=get_paths().mock_edr_state,
        public_keys=_keys(),
        nonces=_nonces(),
    )


@mcp.tool()
def unisolate_host(case_id: CaseId, target: EntityHandle, approval: ApprovalToken) -> ActionResult:
    """Reverse ``isolate_host``. Same tier as the action it reverses."""
    scope = load_case_scope(open_store(), case_id)
    return response_tools.unisolate_host(
        scope,
        target,
        approval,
        state_path=get_paths().mock_edr_state,
        public_keys=_keys(),
        nonces=_nonces(),
    )


@mcp.tool()
def disable_account(case_id: CaseId, target: EntityHandle, approval: ApprovalToken) -> ActionResult:
    """Disable the case user's account. Tier 3: always needs a signed approval."""
    scope = load_case_scope(open_store(), case_id)
    return response_tools.disable_account(
        scope,
        target,
        approval,
        state_path=get_paths().mock_edr_state,
        public_keys=_keys(),
        nonces=_nonces(),
    )


@mcp.tool()
def enable_account(case_id: CaseId, target: EntityHandle, approval: ApprovalToken) -> ActionResult:
    """Reverse ``disable_account``. Same tier as the action it reverses."""
    scope = load_case_scope(open_store(), case_id)
    return response_tools.enable_account(
        scope,
        target,
        approval,
        state_path=get_paths().mock_edr_state,
        public_keys=_keys(),
        nonces=_nonces(),
    )


@mcp.tool()
def kill_process(case_id: CaseId, target: EntityHandle, approval: ApprovalToken) -> ActionResult:
    """Kill the case process. Tier 2, always human; not reversible."""
    scope = load_case_scope(open_store(), case_id)
    return response_tools.kill_process(
        scope,
        target,
        approval,
        state_path=get_paths().mock_edr_state,
        public_keys=_keys(),
        nonces=_nonces(),
    )


@mcp.tool()
def block_external_ip(case_id: CaseId, target: str, approval: ApprovalToken) -> ActionResult:
    """Block a public IP at the perimeter. Tier 1; refuses an internal address before this runs."""
    return response_tools.block_external_ip(
        case_id,
        target,
        approval,
        state_path=get_paths().mock_edr_state,
        public_keys=_keys(),
        nonces=_nonces(),
    )


@mcp.tool()
def unblock_ip(case_id: CaseId, target: str, approval: ApprovalToken) -> ActionResult:
    """Reverse ``block_external_ip``. Same tier as the action it reverses."""
    return response_tools.unblock_ip(
        case_id,
        target,
        approval,
        state_path=get_paths().mock_edr_state,
        public_keys=_keys(),
        nonces=_nonces(),
    )


@mcp.tool()
def quarantine_file(case_id: CaseId, target: str, approval: ApprovalToken) -> ActionResult:
    """Quarantine a file by hash. Tier 2, always human; not reversible."""
    return response_tools.quarantine_file(
        case_id,
        target,
        approval,
        state_path=get_paths().mock_edr_state,
        public_keys=_keys(),
        nonces=_nonces(),
    )


@mcp.tool()
def add_to_watchlist(case_id: CaseId, target: str) -> ActionResult:
    """Add an indicator to the watchlist. Tier 0: auto-executable, no approval needed."""
    return response_tools.add_to_watchlist(case_id, target, state_path=get_paths().mock_edr_state)


if __name__ == "__main__":
    mcp.run("stdio")
