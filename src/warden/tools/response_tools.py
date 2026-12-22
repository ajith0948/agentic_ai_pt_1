"""Mock EDR/firewall/IdP response actions (ARCHITECTURE §7.3, §10, §11.2; TASKS T5.6).

Every action reads and writes ``data/mock_edr_state.json`` idempotently: calling the same action on
the same target twice returns ``noop`` the second time. A paired reverse action (``unisolate_host``,
``unblock_ip``, ``enable_account``) restores the prior state. ``kill_process``, ``quarantine_file``
and ``add_to_watchlist`` have no reverse tool, matching the catalogue in ARCHITECTURE §10.

Tier >= 1 actions require a valid signed ``Approval`` (ARCHITECTURE §11.2), checked here even though
the caller (the Tool Broker's ``execute`` node, T7.6) is expected to check it too: defence in depth,
so a bypassed or buggy caller still cannot act without one. The approval's ``case_id``/``action``/
``target`` are matched against the call *before* the signature and nonce are checked, so a validly
signed approval that is merely misrouted (wrong target, replayed into another call) never burns its
nonce; only a successfully matched and verified approval consumes it.

No action here touches a real host, firewall or account (CLAUDE.md rule 4): every mutation is a
local JSON file.
"""

from __future__ import annotations

import os
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import BaseModel, ConfigDict, ValidationError

from warden.canonical import canonical_json
from warden.governance.approvals import NonceStore, verify_approval
from warden.models.actions import ActionResult, Approval
from warden.models.config_models import PolicyConfig
from warden.tools.case import CaseScope, resolve

# Reversal tools are not in policy.yaml's action catalogue (only the actions the gate recommends
# are). A reversal is exactly as consequential as undoing it, so it inherits its forward tier.
_REVERSAL_OF: dict[str, str] = {
    "unisolate_host": "isolate_host",
    "unblock_ip": "block_external_ip",
    "enable_account": "disable_account",
}


def tier_for(action: str, policy: PolicyConfig) -> int:
    """The approval tier for a response action, including its reversals."""
    spec = policy.action(_REVERSAL_OF.get(action, action))
    if spec is None:
        raise KeyError(f"no policy entry for action {action!r}")
    return spec.tier


class MockEdrState(BaseModel):
    """The simulated EDR/firewall/IdP state. Frozen; a change replaces it with a new instance."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    isolated_hosts: tuple[str, ...] = ()
    blocked_ips: tuple[str, ...] = ()
    killed_processes: tuple[str, ...] = ()
    quarantined_files: tuple[str, ...] = ()
    disabled_accounts: tuple[str, ...] = ()
    watchlist: tuple[str, ...] = ()


def load_state(path: Path) -> MockEdrState:
    if not path.exists():
        return MockEdrState()
    return MockEdrState.model_validate_json(path.read_bytes())


def save_state(path: Path, state: MockEdrState) -> None:
    """Write ``state`` atomically: a reader never sees a half-written file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.tmp")
    tmp.write_bytes(canonical_json(state))
    os.replace(tmp, path)


def _authorize(
    *,
    action: str,
    target: str,
    case_id: str,
    approval_json: str,
    public_keys: dict[str, Ed25519PublicKey],
    nonces: NonceStore,
) -> tuple[str | None, str]:
    """Check an approval for one tier >= 1 call. Returns ``(nonce_consumed, detail)``.

    ``nonce_consumed`` is None unless the approval matched this exact call and its signature,
    approver and nonce all checked out (whether the decision itself was "approve" or "deny").
    """
    try:
        approval = Approval.model_validate_json(approval_json)
    except ValidationError:
        return None, "approval_malformed"
    if (approval.case_id, approval.action, approval.target) != (case_id, action, target):
        return None, "approval_mismatch"
    check = verify_approval(approval, public_keys=public_keys, nonces=nonces)
    if not check.ok:
        return None, f"approval_{check.reason}"
    if approval.decision != "approve":
        return approval.nonce, "approval_denied"
    return approval.nonce, "approval_verified"


def _toggle(
    action: str,
    target: str,
    case_id: str,
    approval_json: str,
    *,
    field: str,
    add: bool,
    state_path: Path,
    public_keys: dict[str, Ed25519PublicKey],
    nonces: NonceStore,
) -> ActionResult:
    nonce, detail = _authorize(
        action=action,
        target=target,
        case_id=case_id,
        approval_json=approval_json,
        public_keys=public_keys,
        nonces=nonces,
    )
    if detail != "approval_verified":
        return ActionResult(
            action=action, target=target, status="refused", detail=detail, approval_nonce=nonce
        )
    state = load_state(state_path)
    members: tuple[str, ...] = getattr(state, field)
    if (target in members) == add:
        return ActionResult(
            action=action,
            target=target,
            status="noop",
            detail=f"{action}: already in the desired state",
            approval_nonce=nonce,
        )
    updated = (*members, target) if add else tuple(v for v in members if v != target)
    save_state(state_path, state.model_copy(update={field: updated}))
    return ActionResult(
        action=action,
        target=target,
        status="executed",
        detail=f"{action}: applied",
        approval_nonce=nonce,
    )


def _mark(
    action: str,
    target: str,
    case_id: str,
    approval_json: str,
    *,
    field: str,
    state_path: Path,
    public_keys: dict[str, Ed25519PublicKey],
    nonces: NonceStore,
) -> ActionResult:
    return _toggle(
        action,
        target,
        case_id,
        approval_json,
        field=field,
        add=True,
        state_path=state_path,
        public_keys=public_keys,
        nonces=nonces,
    )


def isolate_host(
    scope: CaseScope,
    target: str,
    approval_json: str,
    *,
    state_path: Path,
    public_keys: dict[str, Ed25519PublicKey],
    nonces: NonceStore,
) -> ActionResult:
    host = resolve(scope, target, "H")
    return _toggle(
        "isolate_host",
        host,
        scope.case_id,
        approval_json,
        field="isolated_hosts",
        add=True,
        state_path=state_path,
        public_keys=public_keys,
        nonces=nonces,
    )


def unisolate_host(
    scope: CaseScope,
    target: str,
    approval_json: str,
    *,
    state_path: Path,
    public_keys: dict[str, Ed25519PublicKey],
    nonces: NonceStore,
) -> ActionResult:
    host = resolve(scope, target, "H")
    return _toggle(
        "unisolate_host",
        host,
        scope.case_id,
        approval_json,
        field="isolated_hosts",
        add=False,
        state_path=state_path,
        public_keys=public_keys,
        nonces=nonces,
    )


def disable_account(
    scope: CaseScope,
    target: str,
    approval_json: str,
    *,
    state_path: Path,
    public_keys: dict[str, Ed25519PublicKey],
    nonces: NonceStore,
) -> ActionResult:
    user = resolve(scope, target, "U")
    return _toggle(
        "disable_account",
        user,
        scope.case_id,
        approval_json,
        field="disabled_accounts",
        add=True,
        state_path=state_path,
        public_keys=public_keys,
        nonces=nonces,
    )


def enable_account(
    scope: CaseScope,
    target: str,
    approval_json: str,
    *,
    state_path: Path,
    public_keys: dict[str, Ed25519PublicKey],
    nonces: NonceStore,
) -> ActionResult:
    user = resolve(scope, target, "U")
    return _toggle(
        "enable_account",
        user,
        scope.case_id,
        approval_json,
        field="disabled_accounts",
        add=False,
        state_path=state_path,
        public_keys=public_keys,
        nonces=nonces,
    )


def kill_process(
    scope: CaseScope,
    target: str,
    approval_json: str,
    *,
    state_path: Path,
    public_keys: dict[str, Ed25519PublicKey],
    nonces: NonceStore,
) -> ActionResult:
    process = resolve(scope, target, "P")
    return _mark(
        "kill_process",
        process,
        scope.case_id,
        approval_json,
        field="killed_processes",
        state_path=state_path,
        public_keys=public_keys,
        nonces=nonces,
    )


def block_external_ip(
    case_id: str,
    target: str,
    approval_json: str,
    *,
    state_path: Path,
    public_keys: dict[str, Ed25519PublicKey],
    nonces: NonceStore,
) -> ActionResult:
    return _toggle(
        "block_external_ip",
        target,
        case_id,
        approval_json,
        field="blocked_ips",
        add=True,
        state_path=state_path,
        public_keys=public_keys,
        nonces=nonces,
    )


def unblock_ip(
    case_id: str,
    target: str,
    approval_json: str,
    *,
    state_path: Path,
    public_keys: dict[str, Ed25519PublicKey],
    nonces: NonceStore,
) -> ActionResult:
    return _toggle(
        "unblock_ip",
        target,
        case_id,
        approval_json,
        field="blocked_ips",
        add=False,
        state_path=state_path,
        public_keys=public_keys,
        nonces=nonces,
    )


def quarantine_file(
    case_id: str,
    target: str,
    approval_json: str,
    *,
    state_path: Path,
    public_keys: dict[str, Ed25519PublicKey],
    nonces: NonceStore,
) -> ActionResult:
    return _mark(
        "quarantine_file",
        target,
        case_id,
        approval_json,
        field="quarantined_files",
        state_path=state_path,
        public_keys=public_keys,
        nonces=nonces,
    )


def add_to_watchlist(case_id: str, target: str, *, state_path: Path) -> ActionResult:
    """Tier 0: auto-executable, no approval checked or accepted (ARCHITECTURE §7.3)."""
    state = load_state(state_path)
    if target in state.watchlist:
        return ActionResult(
            action="add_to_watchlist",
            target=target,
            status="noop",
            detail="already on the watchlist",
        )
    save_state(state_path, state.model_copy(update={"watchlist": (*state.watchlist, target)}))
    return ActionResult(
        action="add_to_watchlist",
        target=target,
        status="executed",
        detail="added to the watchlist",
    )
