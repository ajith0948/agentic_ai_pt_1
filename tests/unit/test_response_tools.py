"""The response action engine: idempotency, reversal, tiers, approvals (TASKS T5.6). Test-first.

Exercises ``src/warden/tools/response_tools.py`` directly, with no MCP server and no Tool Broker.
The case constants match the synthetic case in ``tests/conftest.py``.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from warden.governance.approvals import (
    NonceStore,
    create_approver_keys,
    load_public_keys,
    sign_approval,
)
from warden.governance.policy_engine import load_policy
from warden.ingest.event_store import EventStore
from warden.models.actions import Approval
from warden.paths import get_paths
from warden.tools import response_tools
from warden.tools.case import CaseScope, ToolRefusedError, load_case_scope

PASSPHRASE = "unit-test-pass"
APPROVER = "alice_approver"
CASE_ID = "case-1"
CASE_HOST = "WS-FIN-07"
REAL = get_paths()
POLICY = load_policy(REAL.config / "policy.yaml").config


@pytest.fixture
def keys(tmp_path: Path) -> tuple[Path, Path]:
    key_dir, pub_dir = tmp_path / "keys", tmp_path / "pub"
    create_approver_keys(APPROVER, key_dir=key_dir, pub_dir=pub_dir, passphrase=PASSPHRASE)
    return key_dir, pub_dir


@pytest.fixture
def nonces(tmp_path: Path) -> NonceStore:
    return NonceStore(tmp_path / "nonces.sqlite")


@pytest.fixture
def public_keys(keys: tuple[Path, Path]) -> dict[str, object]:
    _, pub_dir = keys
    return load_public_keys(pub_dir)  # type: ignore[return-value]


@pytest.fixture
def state_path(tmp_path: Path) -> Path:
    return tmp_path / "mock_edr_state.json"


@pytest.fixture
def scope(case_data_dir: Path) -> CaseScope:
    return load_case_scope(EventStore(case_data_dir / "warden.sqlite"), CASE_ID)


def _approval(
    *,
    action: str,
    target: str,
    case_id: str = CASE_ID,
    decision: str = "approve",
    nonce: str = "n-1",
    approver_id: str = APPROVER,
) -> Approval:
    return Approval(
        case_id=case_id,
        action=action,
        target=target,
        verdict_sha256="0" * 64,
        approver_id=approver_id,
        decision=decision,  # type: ignore[arg-type]
        ts=datetime(2026, 10, 12, 12, 0, tzinfo=UTC),
        nonce=nonce,
        signature_b64="",
    )


def _signed(keys: tuple[Path, Path], **kwargs: object) -> str:
    key_dir, _ = keys
    approval = sign_approval(_approval(**kwargs), key_dir=key_dir, passphrase=PASSPHRASE)  # type: ignore[arg-type]
    return approval.model_dump_json()


# --- the mock state file --------------------------------------------------------------------


def test_a_missing_state_file_loads_as_empty(state_path: Path) -> None:
    state = response_tools.load_state(state_path)
    assert state.isolated_hosts == ()
    assert state.watchlist == ()


def test_save_then_load_round_trips(state_path: Path) -> None:
    state = response_tools.MockEdrState(isolated_hosts=("WS-1",), blocked_ips=("203.0.113.7",))
    response_tools.save_state(state_path, state)
    assert response_tools.load_state(state_path) == state


# --- tiers -----------------------------------------------------------------------------------


def test_tier_for_matches_the_policy_catalogue() -> None:
    assert response_tools.tier_for("add_to_watchlist", POLICY) == 0
    assert response_tools.tier_for("block_external_ip", POLICY) == 1
    assert response_tools.tier_for("kill_process", POLICY) == 2
    assert response_tools.tier_for("quarantine_file", POLICY) == 2
    assert response_tools.tier_for("disable_account", POLICY) == 3
    assert response_tools.tier_for("isolate_host", POLICY) == 3


def test_tier_for_a_reversal_matches_its_forward_action() -> None:
    assert response_tools.tier_for("unisolate_host", POLICY) == 3
    assert response_tools.tier_for("unblock_ip", POLICY) == 1
    assert response_tools.tier_for("enable_account", POLICY) == 3


def test_tier_for_an_unknown_action_raises() -> None:
    with pytest.raises(KeyError):
        response_tools.tier_for("delete_everything", POLICY)


# --- tier 0: add_to_watchlist needs no approval ------------------------------------------------


def test_add_to_watchlist_executes_with_no_approval(state_path: Path) -> None:
    result = response_tools.add_to_watchlist(CASE_ID, "203.0.113.9", state_path=state_path)
    assert result.status == "executed"
    assert result.approval_nonce is None


def test_add_to_watchlist_is_idempotent(state_path: Path) -> None:
    response_tools.add_to_watchlist(CASE_ID, "203.0.113.9", state_path=state_path)
    before = state_path.read_bytes()
    second = response_tools.add_to_watchlist(CASE_ID, "203.0.113.9", state_path=state_path)
    assert second.status == "noop"
    assert state_path.read_bytes() == before


# --- tier >= 1: block_external_ip / unblock_ip (no case-scope target) --------------------------


def test_block_external_ip_executes_with_a_valid_approval(
    state_path: Path, keys: tuple[Path, Path], public_keys: dict[str, object], nonces: NonceStore
) -> None:
    approval = _signed(keys, action="block_external_ip", target="203.0.113.7")
    result = response_tools.block_external_ip(
        CASE_ID,
        "203.0.113.7",
        approval,
        state_path=state_path,
        public_keys=public_keys,  # type: ignore[arg-type]
        nonces=nonces,
    )
    assert result.status == "executed"
    assert result.approval_nonce == "n-1"
    assert "203.0.113.7" in response_tools.load_state(state_path).blocked_ips


def test_double_execute_is_a_noop_and_leaves_the_state_unchanged(
    state_path: Path, keys: tuple[Path, Path], public_keys: dict[str, object], nonces: NonceStore
) -> None:
    first_approval = _signed(keys, action="block_external_ip", target="203.0.113.7", nonce="n-1")
    first = response_tools.block_external_ip(
        CASE_ID,
        "203.0.113.7",
        first_approval,
        state_path=state_path,
        public_keys=public_keys,  # type: ignore[arg-type]
        nonces=nonces,
    )
    before = state_path.read_bytes()
    second_approval = _signed(keys, action="block_external_ip", target="203.0.113.7", nonce="n-2")
    second = response_tools.block_external_ip(
        CASE_ID,
        "203.0.113.7",
        second_approval,
        state_path=state_path,
        public_keys=public_keys,  # type: ignore[arg-type]
        nonces=nonces,
    )
    assert first.status == "executed"
    assert second.status == "noop"
    assert state_path.read_bytes() == before


def test_unblock_ip_reverses_block_external_ip(
    state_path: Path, keys: tuple[Path, Path], public_keys: dict[str, object], nonces: NonceStore
) -> None:
    block = _signed(keys, action="block_external_ip", target="203.0.113.7", nonce="n-1")
    response_tools.block_external_ip(
        CASE_ID,
        "203.0.113.7",
        block,
        state_path=state_path,
        public_keys=public_keys,  # type: ignore[arg-type]
        nonces=nonces,
    )
    unblock = _signed(keys, action="unblock_ip", target="203.0.113.7", nonce="n-2")
    result = response_tools.unblock_ip(
        CASE_ID,
        "203.0.113.7",
        unblock,
        state_path=state_path,
        public_keys=public_keys,  # type: ignore[arg-type]
        nonces=nonces,
    )
    assert result.status == "executed"
    assert response_tools.load_state(state_path).blocked_ips == ()


def test_unblock_ip_on_an_ip_that_is_not_blocked_is_a_noop(
    state_path: Path, keys: tuple[Path, Path], public_keys: dict[str, object], nonces: NonceStore
) -> None:
    unblock = _signed(keys, action="unblock_ip", target="203.0.113.7")
    result = response_tools.unblock_ip(
        CASE_ID,
        "203.0.113.7",
        unblock,
        state_path=state_path,
        public_keys=public_keys,  # type: ignore[arg-type]
        nonces=nonces,
    )
    assert result.status == "noop"


def test_quarantine_file_has_no_reversal_tool() -> None:
    assert not hasattr(response_tools, "unquarantine_file")


# --- approval refusals (bypass attempts) --------------------------------------------------------


def test_a_missing_approval_signature_is_refused(state_path: Path, nonces: NonceStore) -> None:
    unsigned = _approval(action="block_external_ip", target="203.0.113.7").model_dump_json()
    result = response_tools.block_external_ip(
        CASE_ID, "203.0.113.7", unsigned, state_path=state_path, public_keys={}, nonces=nonces
    )
    assert result.status == "refused"
    assert result.approval_nonce is None


def test_a_tampered_signature_is_refused(
    state_path: Path, keys: tuple[Path, Path], public_keys: dict[str, object], nonces: NonceStore
) -> None:
    key_dir, _ = keys
    approval = sign_approval(
        _approval(action="block_external_ip", target="203.0.113.7"),
        key_dir=key_dir,
        passphrase=PASSPHRASE,
    )
    payload = json.loads(approval.model_dump_json())
    payload["signature_b64"] = payload["signature_b64"][:-4] + "AAAA"
    result = response_tools.block_external_ip(
        CASE_ID,
        "203.0.113.7",
        json.dumps(payload),
        state_path=state_path,
        public_keys=public_keys,  # type: ignore[arg-type]
        nonces=nonces,
    )
    assert result.status == "refused"
    assert result.detail == "approval_bad_signature"
    assert result.approval_nonce is None


def test_an_unknown_approver_is_refused(
    state_path: Path, keys: tuple[Path, Path], nonces: NonceStore
) -> None:
    approval = _signed(keys, action="block_external_ip", target="203.0.113.7")
    result = response_tools.block_external_ip(
        CASE_ID, "203.0.113.7", approval, state_path=state_path, public_keys={}, nonces=nonces
    )
    assert result.status == "refused"
    assert result.detail == "approval_unknown_approver"
    assert result.approval_nonce is None


def test_a_replayed_nonce_is_refused_on_the_second_use(
    state_path: Path, keys: tuple[Path, Path], public_keys: dict[str, object], nonces: NonceStore
) -> None:
    approval = _signed(keys, action="block_external_ip", target="203.0.113.7", nonce="n-reuse")
    first = response_tools.block_external_ip(
        CASE_ID,
        "203.0.113.7",
        approval,
        state_path=state_path,
        public_keys=public_keys,  # type: ignore[arg-type]
        nonces=nonces,
    )
    second = response_tools.block_external_ip(
        CASE_ID,
        "203.0.113.7",
        approval,
        state_path=state_path,
        public_keys=public_keys,  # type: ignore[arg-type]
        nonces=nonces,
    )
    assert first.status == "executed"
    assert second.status == "refused"
    assert second.detail == "approval_replayed_nonce"


def test_an_approval_denial_is_honoured_and_refused(
    state_path: Path, keys: tuple[Path, Path], public_keys: dict[str, object], nonces: NonceStore
) -> None:
    approval = _signed(keys, action="block_external_ip", target="203.0.113.7", decision="deny")
    result = response_tools.block_external_ip(
        CASE_ID,
        "203.0.113.7",
        approval,
        state_path=state_path,
        public_keys=public_keys,  # type: ignore[arg-type]
        nonces=nonces,
    )
    assert result.status == "refused"
    assert result.detail == "approval_denied"
    assert result.approval_nonce == "n-1"  # the signed denial is still verified, so its nonce burns


@pytest.mark.parametrize(
    ("field", "value"),
    [("target", "198.51.100.1"), ("action", "unblock_ip"), ("case_id", "case-0")],
)
def test_an_approval_bound_to_a_different_call_is_refused_without_burning_its_nonce(
    state_path: Path,
    keys: tuple[Path, Path],
    public_keys: dict[str, object],
    nonces: NonceStore,
    field: str,
    value: str,
) -> None:
    key_dir, _ = keys
    fields: dict[str, str] = {"action": "block_external_ip", "target": "203.0.113.7"}
    fields[field] = value
    approval = sign_approval(_approval(**fields), key_dir=key_dir, passphrase=PASSPHRASE)  # type: ignore[arg-type]
    misrouted = response_tools.block_external_ip(
        CASE_ID,
        "203.0.113.7",
        approval.model_dump_json(),
        state_path=state_path,
        public_keys=public_keys,  # type: ignore[arg-type]
        nonces=nonces,
    )
    assert misrouted.status == "refused"
    assert misrouted.detail == "approval_mismatch"
    assert misrouted.approval_nonce is None

    # The real approval (same nonce, correctly bound) must still work: the mismatch above never
    # touched the nonce store.
    real_approval = _signed(keys, action="block_external_ip", target="203.0.113.7", nonce="n-1")
    real = response_tools.block_external_ip(
        CASE_ID,
        "203.0.113.7",
        real_approval,
        state_path=state_path,
        public_keys=public_keys,  # type: ignore[arg-type]
        nonces=nonces,
    )
    assert real.status == "executed"


def test_a_malformed_approval_json_is_refused(state_path: Path, nonces: NonceStore) -> None:
    result = response_tools.block_external_ip(
        CASE_ID, "203.0.113.7", "not json", state_path=state_path, public_keys={}, nonces=nonces
    )
    assert result.status == "refused"
    assert result.detail == "approval_malformed"


# --- host/user/process targets (resolved through the case scope) -------------------------------


def test_isolate_host_resolves_the_handle_and_stores_the_real_value(
    scope: CaseScope,
    state_path: Path,
    keys: tuple[Path, Path],
    public_keys: dict[str, object],
    nonces: NonceStore,
) -> None:
    handle = scope.handle_for("H", CASE_HOST)
    assert handle is not None
    approval = _signed(keys, action="isolate_host", target=CASE_HOST)
    result = response_tools.isolate_host(
        scope,
        handle,
        approval,
        state_path=state_path,
        public_keys=public_keys,  # type: ignore[arg-type]
        nonces=nonces,
    )
    assert result.status == "executed"
    assert result.target == CASE_HOST
    assert CASE_HOST in response_tools.load_state(state_path).isolated_hosts


def test_unisolate_host_reverses_isolate_host(
    scope: CaseScope,
    state_path: Path,
    keys: tuple[Path, Path],
    public_keys: dict[str, object],
    nonces: NonceStore,
) -> None:
    handle = scope.handle_for("H", CASE_HOST)
    assert handle is not None
    isolate = _signed(keys, action="isolate_host", target=CASE_HOST, nonce="n-1")
    response_tools.isolate_host(
        scope,
        handle,
        isolate,
        state_path=state_path,
        public_keys=public_keys,  # type: ignore[arg-type]
        nonces=nonces,
    )
    unisolate = _signed(keys, action="unisolate_host", target=CASE_HOST, nonce="n-2")
    result = response_tools.unisolate_host(
        scope,
        handle,
        unisolate,
        state_path=state_path,
        public_keys=public_keys,  # type: ignore[arg-type]
        nonces=nonces,
    )
    assert result.status == "executed"
    assert response_tools.load_state(state_path).isolated_hosts == ()


def test_disable_then_enable_account_round_trips(
    scope: CaseScope,
    state_path: Path,
    keys: tuple[Path, Path],
    public_keys: dict[str, object],
    nonces: NonceStore,
) -> None:
    handle = scope.handle_for("U", "alice")
    assert handle is not None
    disable = _signed(keys, action="disable_account", target="alice", nonce="n-1")
    response_tools.disable_account(
        scope,
        handle,
        disable,
        state_path=state_path,
        public_keys=public_keys,  # type: ignore[arg-type]
        nonces=nonces,
    )
    enable = _signed(keys, action="enable_account", target="alice", nonce="n-2")
    result = response_tools.enable_account(
        scope,
        handle,
        enable,
        state_path=state_path,
        public_keys=public_keys,  # type: ignore[arg-type]
        nonces=nonces,
    )
    assert result.status == "executed"
    assert response_tools.load_state(state_path).disabled_accounts == ()


def test_kill_process_is_idempotent_and_has_no_reversal(
    scope: CaseScope,
    state_path: Path,
    keys: tuple[Path, Path],
    public_keys: dict[str, object],
    nonces: NonceStore,
) -> None:
    process = scope.handle_for("P", "{00000000-0000-0000-0000-000000000001}")
    assert process is not None
    first = _signed(
        keys, action="kill_process", target="{00000000-0000-0000-0000-000000000001}", nonce="n-1"
    )
    response_tools.kill_process(
        scope,
        process,
        first,
        state_path=state_path,
        public_keys=public_keys,  # type: ignore[arg-type]
        nonces=nonces,
    )
    second = _signed(
        keys, action="kill_process", target="{00000000-0000-0000-0000-000000000001}", nonce="n-2"
    )
    result = response_tools.kill_process(
        scope,
        process,
        second,
        state_path=state_path,
        public_keys=public_keys,  # type: ignore[arg-type]
        nonces=nonces,
    )
    assert result.status == "noop"


def test_an_unresolved_handle_fails_closed(
    scope: CaseScope,
    state_path: Path,
    keys: tuple[Path, Path],
    public_keys: dict[str, object],
    nonces: NonceStore,
) -> None:
    approval = _signed(keys, action="isolate_host", target="NO-SUCH-HOST")
    with pytest.raises(ToolRefusedError):
        response_tools.isolate_host(
            scope,
            "$H9",
            approval,
            state_path=state_path,
            public_keys=public_keys,  # type: ignore[arg-type]
            nonces=nonces,
        )
