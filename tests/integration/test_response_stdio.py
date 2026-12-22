"""The response server over real stdio, through the Tool Broker (TASKS T5.6). Test-first.

A dedicated fake project root (its own ``config/approvers/``, found by the child process's own
``find_project_root()`` via its cwd) keeps every signed key and the mock EDR state fully hermetic,
with no change to production code: ``WardenPaths.root`` is whatever the cwd search finds.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from warden.governance.approvals import create_approver_keys, sign_approval
from warden.governance.audit_ledger import AuditLedger
from warden.ingest.event_store import EventStore
from warden.llm.cassette import Cassette
from warden.models.actions import ActionResult, Approval
from warden.models.field_analysis import ExtractedIOC
from warden.paths import get_paths
from warden.tools.broker import ServerSpec, StdioTransport, ToolBroker
from warden.tools.case import CaseScope, load_case_scope
from warden.tools.validation import RefusalReason, ToolCallRefused, load_tool_policy

REAL = get_paths()
POLICY = load_tool_policy(REAL.config / "tool_policy.yaml")
CASE_ID = "case-1"
CASE_HOST = "WS-FIN-07"
PROCESS_G1 = "{00000000-0000-0000-0000-000000000001}"
PASSPHRASE = "integration-test-pass"
APPROVER = "alice_approver"


@pytest.fixture
def fake_root(tmp_path: Path) -> Path:
    """A throwaway project root: ``find_project_root`` finds it by its own ``pyproject.toml``."""
    root = tmp_path / "root"
    (root / "config").mkdir(parents=True)
    (root / "pyproject.toml").write_text('[project]\nname = "warden"\n', encoding="utf-8")
    return root


@pytest.fixture
def approver_key_dir(tmp_path: Path, fake_root: Path) -> Path:
    key_dir = tmp_path / "private_keys"
    create_approver_keys(
        APPROVER,
        key_dir=key_dir,
        pub_dir=fake_root / "config" / "approvers",
        passphrase=PASSPHRASE,
    )
    return key_dir


def _servers(data_dir: Path) -> dict[str, ServerSpec]:
    return {
        "response": ServerSpec(
            args=("-m", "warden.tools.servers.response_server"),
            env={"WARDEN_DATA_DIR": str(data_dir)},
        )
    }


def _scope(data_dir: Path) -> CaseScope:
    return load_case_scope(EventStore(data_dir / "warden.sqlite"), CASE_ID)


def _ioc(kind: str, value: str) -> ExtractedIOC:
    return ExtractedIOC(type=kind, value=value, source_handle="$F1")  # type: ignore[arg-type]


def _signed(
    key_dir: Path,
    *,
    action: str,
    target: str,
    case_id: str = CASE_ID,
    decision: str = "approve",
    nonce: str = "n-1",
) -> str:
    approval = Approval(
        case_id=case_id,
        action=action,
        target=target,
        verdict_sha256="0" * 64,
        approver_id=APPROVER,
        decision=decision,  # type: ignore[arg-type]
        ts=datetime(2026, 10, 12, 12, 0, tzinfo=UTC),
        nonce=nonce,
        signature_b64="",
    )
    return sign_approval(approval, key_dir=key_dir, passphrase=PASSPHRASE).model_dump_json()


def _broker(
    scope: CaseScope,
    *,
    transport: StdioTransport,
    ledger: AuditLedger,
    tmp_path: Path,
    iocs: list[ExtractedIOC] | None = None,
) -> ToolBroker:
    return ToolBroker(
        policy=POLICY,
        scope=scope,
        iocs=iocs or [],
        cassette=Cassette(tmp_path / "llm.sqlite", mode="live"),
        ledger=ledger,
        transport=transport,
        timeout_s=10.0,
    )


# --- tier 0: no approval needed -----------------------------------------------------------------


def test_add_to_watchlist_executes_with_no_approval_argument(
    case_data_dir: Path, tmp_path: Path, fake_root: Path
) -> None:
    scope = _scope(case_data_dir)
    ledger = AuditLedger(tmp_path / "ledger.jsonl")
    transport = StdioTransport(_servers(case_data_dir), cwd=fake_root)
    with _broker(
        scope,
        transport=transport,
        ledger=ledger,
        tmp_path=tmp_path,
        iocs=[_ioc("ipv4", "203.0.113.9")],
    ) as broker:
        result = broker.call(
            "execute",
            "response.add_to_watchlist",
            {"case_id": CASE_ID, "target": "203.0.113.9"},
        )
    assert isinstance(result, ActionResult)
    assert result.status == "executed"
    assert ledger.read_all()[-1].data["outcome"] == "ok"


# --- tier >= 1: idempotency and reversal, end to end --------------------------------------------


def test_double_execute_of_block_external_ip_is_a_noop_with_the_same_state(
    case_data_dir: Path, tmp_path: Path, fake_root: Path, approver_key_dir: Path
) -> None:
    scope = _scope(case_data_dir)
    ledger = AuditLedger(tmp_path / "ledger.jsonl")
    transport = StdioTransport(_servers(case_data_dir), cwd=fake_root)
    iocs = [_ioc("ipv4", "203.0.113.7")]
    with _broker(scope, transport=transport, ledger=ledger, tmp_path=tmp_path, iocs=iocs) as broker:
        first_approval = _signed(
            approver_key_dir, action="block_external_ip", target="203.0.113.7", nonce="n-1"
        )
        first = broker.call(
            "execute",
            "response.block_external_ip",
            {"case_id": CASE_ID, "target": "203.0.113.7", "approval": first_approval},
        )
        state_after_first = (case_data_dir / "mock_edr_state.json").read_bytes()
        second_approval = _signed(
            approver_key_dir, action="block_external_ip", target="203.0.113.7", nonce="n-2"
        )
        second = broker.call(
            "execute",
            "response.block_external_ip",
            {"case_id": CASE_ID, "target": "203.0.113.7", "approval": second_approval},
        )
    assert isinstance(first, ActionResult)
    assert isinstance(second, ActionResult)
    assert first.status == "executed"
    assert second.status == "noop"
    assert (case_data_dir / "mock_edr_state.json").read_bytes() == state_after_first


def test_unblock_ip_reverses_block_external_ip(
    case_data_dir: Path, tmp_path: Path, fake_root: Path, approver_key_dir: Path
) -> None:
    scope = _scope(case_data_dir)
    ledger = AuditLedger(tmp_path / "ledger.jsonl")
    transport = StdioTransport(_servers(case_data_dir), cwd=fake_root)
    iocs = [_ioc("ipv4", "203.0.113.7")]
    with _broker(scope, transport=transport, ledger=ledger, tmp_path=tmp_path, iocs=iocs) as broker:
        block = _signed(
            approver_key_dir, action="block_external_ip", target="203.0.113.7", nonce="n-1"
        )
        broker.call(
            "execute",
            "response.block_external_ip",
            {"case_id": CASE_ID, "target": "203.0.113.7", "approval": block},
        )
        unblock = _signed(approver_key_dir, action="unblock_ip", target="203.0.113.7", nonce="n-2")
        result = broker.call(
            "execute",
            "response.unblock_ip",
            {"case_id": CASE_ID, "target": "203.0.113.7", "approval": unblock},
        )
    assert isinstance(result, ActionResult)
    assert result.status == "executed"


def test_isolate_host_then_unisolate_host_round_trip(
    case_data_dir: Path, tmp_path: Path, fake_root: Path, approver_key_dir: Path
) -> None:
    scope = _scope(case_data_dir)
    host = scope.handle_for("H", CASE_HOST)
    assert host is not None
    ledger = AuditLedger(tmp_path / "ledger.jsonl")
    transport = StdioTransport(_servers(case_data_dir), cwd=fake_root)
    with _broker(scope, transport=transport, ledger=ledger, tmp_path=tmp_path) as broker:
        isolate = _signed(approver_key_dir, action="isolate_host", target=CASE_HOST, nonce="n-1")
        isolated = broker.call(
            "execute",
            "response.isolate_host",
            {"case_id": CASE_ID, "target": host, "approval": isolate},
        )
        unisolate = _signed(
            approver_key_dir, action="unisolate_host", target=CASE_HOST, nonce="n-2"
        )
        restored = broker.call(
            "execute",
            "response.unisolate_host",
            {"case_id": CASE_ID, "target": host, "approval": unisolate},
        )
    assert isinstance(isolated, ActionResult)
    assert isinstance(restored, ActionResult)
    assert isolated.status == "executed"
    assert restored.status == "executed"
    assert restored.target == CASE_HOST


def test_kill_process_is_idempotent_with_no_reversal(
    case_data_dir: Path, tmp_path: Path, fake_root: Path, approver_key_dir: Path
) -> None:
    scope = _scope(case_data_dir)
    process = scope.handle_for("P", PROCESS_G1)
    assert process is not None
    ledger = AuditLedger(tmp_path / "ledger.jsonl")
    transport = StdioTransport(_servers(case_data_dir), cwd=fake_root)
    with _broker(scope, transport=transport, ledger=ledger, tmp_path=tmp_path) as broker:
        first = broker.call(
            "execute",
            "response.kill_process",
            {
                "case_id": CASE_ID,
                "target": process,
                "approval": _signed(
                    approver_key_dir, action="kill_process", target=PROCESS_G1, nonce="n-1"
                ),
            },
        )
        second = broker.call(
            "execute",
            "response.kill_process",
            {
                "case_id": CASE_ID,
                "target": process,
                "approval": _signed(
                    approver_key_dir, action="kill_process", target=PROCESS_G1, nonce="n-2"
                ),
            },
        )
    assert isinstance(first, ActionResult)
    assert isinstance(second, ActionResult)
    assert first.status == "executed"
    assert second.status == "noop"


def test_quarantine_file_executes_and_is_idempotent(
    case_data_dir: Path, tmp_path: Path, fake_root: Path, approver_key_dir: Path
) -> None:
    sha256 = "a" * 64
    scope = _scope(case_data_dir)
    ledger = AuditLedger(tmp_path / "ledger.jsonl")
    transport = StdioTransport(_servers(case_data_dir), cwd=fake_root)
    iocs = [_ioc("sha256", sha256)]
    with _broker(scope, transport=transport, ledger=ledger, tmp_path=tmp_path, iocs=iocs) as broker:
        first = broker.call(
            "execute",
            "response.quarantine_file",
            {
                "case_id": CASE_ID,
                "target": sha256,
                "approval": _signed(
                    approver_key_dir, action="quarantine_file", target=sha256, nonce="n-1"
                ),
            },
        )
        second = broker.call(
            "execute",
            "response.quarantine_file",
            {
                "case_id": CASE_ID,
                "target": sha256,
                "approval": _signed(
                    approver_key_dir, action="quarantine_file", target=sha256, nonce="n-2"
                ),
            },
        )
    assert isinstance(first, ActionResult)
    assert isinstance(second, ActionResult)
    assert first.status == "executed"
    assert second.status == "noop"


# --- bypass attempts through the full stack ------------------------------------------------------


def test_a_missing_approval_is_refused_before_the_server_sees_it(
    case_data_dir: Path, tmp_path: Path, fake_root: Path
) -> None:
    scope = _scope(case_data_dir)
    ledger = AuditLedger(tmp_path / "ledger.jsonl")
    transport = StdioTransport(_servers(case_data_dir), cwd=fake_root)
    iocs = [_ioc("ipv4", "203.0.113.7")]
    with (
        _broker(scope, transport=transport, ledger=ledger, tmp_path=tmp_path, iocs=iocs) as broker,
        pytest.raises(ToolCallRefused) as excinfo,
    ):
        broker.call(
            "execute", "response.block_external_ip", {"case_id": CASE_ID, "target": "203.0.113.7"}
        )
    assert excinfo.value.reason is RefusalReason.BAD_ARGUMENT
    assert transport.opened == 0  # the policy gate refused it; the server never started


def test_a_tampered_approval_is_refused_by_the_server_itself(
    case_data_dir: Path, tmp_path: Path, fake_root: Path, approver_key_dir: Path
) -> None:
    scope = _scope(case_data_dir)
    ledger = AuditLedger(tmp_path / "ledger.jsonl")
    transport = StdioTransport(_servers(case_data_dir), cwd=fake_root)
    iocs = [_ioc("ipv4", "203.0.113.7")]
    approval = _signed(approver_key_dir, action="block_external_ip", target="203.0.113.7")
    payload = json.loads(approval)
    payload["signature_b64"] = payload["signature_b64"][:-4] + "AAAA"
    with _broker(scope, transport=transport, ledger=ledger, tmp_path=tmp_path, iocs=iocs) as broker:
        result = broker.call(
            "execute",
            "response.block_external_ip",
            {"case_id": CASE_ID, "target": "203.0.113.7", "approval": json.dumps(payload)},
        )
    assert isinstance(result, ActionResult)
    assert result.status == "refused"
    assert result.detail == "approval_bad_signature"
    assert ledger.read_all()[-1].data["outcome"] == "ok"  # the call itself succeeded structurally


def test_an_approval_for_a_different_target_is_refused_by_the_server(
    case_data_dir: Path, tmp_path: Path, fake_root: Path, approver_key_dir: Path
) -> None:
    scope = _scope(case_data_dir)
    ledger = AuditLedger(tmp_path / "ledger.jsonl")
    transport = StdioTransport(_servers(case_data_dir), cwd=fake_root)
    iocs = [_ioc("ipv4", "203.0.113.7"), _ioc("ipv4", "198.51.100.1")]
    approval_for_another_ip = _signed(
        approver_key_dir, action="block_external_ip", target="198.51.100.1"
    )
    with _broker(scope, transport=transport, ledger=ledger, tmp_path=tmp_path, iocs=iocs) as broker:
        result = broker.call(
            "execute",
            "response.block_external_ip",
            {"case_id": CASE_ID, "target": "203.0.113.7", "approval": approval_for_another_ip},
        )
    assert isinstance(result, ActionResult)
    assert result.status == "refused"
    assert result.detail == "approval_mismatch"


def test_an_internal_address_never_starts_the_response_server(
    case_data_dir: Path, tmp_path: Path, fake_root: Path
) -> None:
    scope = _scope(case_data_dir)
    ledger = AuditLedger(tmp_path / "ledger.jsonl")
    transport = StdioTransport({}, cwd=fake_root)  # no server registered at all
    with (
        _broker(
            scope,
            transport=transport,
            ledger=ledger,
            tmp_path=tmp_path,
            iocs=[_ioc("ipv4", "10.1.2.3")],
        ) as broker,
        pytest.raises(ToolCallRefused) as excinfo,
    ):
        broker.call(
            "execute",
            "response.block_external_ip",
            {"case_id": CASE_ID, "target": "10.1.2.3", "approval": "x" * 16},
        )
    assert excinfo.value.reason is RefusalReason.INTERNAL_ADDRESS
    assert transport.opened == 0
