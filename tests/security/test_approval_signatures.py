"""Ed25519 approval signatures and nonce replay protection (TASKS T2.5, FR-GOV-03). Test-first.

A tampered payload, an unknown or wrong key, and a reused nonce must each be refused.
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest

from warden.governance.approvals import (
    NonceStore,
    create_approver_keys,
    load_public_keys,
    sign_approval,
    verify_approval,
    verify_signature,
)
from warden.models.actions import Approval

TS = datetime(2026, 10, 3, 12, 0, tzinfo=UTC)
PASSPHRASE = "test-passphrase"  # test-only; never a real credential


@pytest.fixture
def keys(tmp_path: Path) -> tuple[Path, Path]:
    key_dir = tmp_path / "private-keys"
    pub_dir = tmp_path / "approvers"
    create_approver_keys("alice", key_dir=key_dir, pub_dir=pub_dir, passphrase=PASSPHRASE)
    create_approver_keys("mallory", key_dir=key_dir, pub_dir=pub_dir, passphrase=PASSPHRASE)
    return key_dir, pub_dir


def _unsigned(nonce: str = "n-001", decision: str = "approve") -> Approval:
    return Approval(
        case_id="C-7",
        action="isolate_host",
        target="WS-FIN-07",
        verdict_sha256="d" * 64,
        approver_id="alice",
        decision=decision,  # type: ignore[arg-type]
        ts=TS,
        nonce=nonce,
        signature_b64="",
    )


def test_signed_approval_verifies(keys: tuple[Path, Path], tmp_path: Path) -> None:
    key_dir, pub_dir = keys
    signed = sign_approval(_unsigned(), key_dir=key_dir, passphrase=PASSPHRASE)
    result = verify_approval(
        signed,
        public_keys=load_public_keys(pub_dir),
        nonces=NonceStore(tmp_path / "nonces.sqlite"),
    )
    assert result.ok, result.reason


def test_deny_decisions_are_signed_and_verified_too(
    keys: tuple[Path, Path], tmp_path: Path
) -> None:
    key_dir, pub_dir = keys
    signed = sign_approval(_unsigned(decision="deny"), key_dir=key_dir, passphrase=PASSPHRASE)
    result = verify_approval(
        signed, public_keys=load_public_keys(pub_dir), nonces=NonceStore(tmp_path / "n.sqlite")
    )
    assert result.ok


def test_tampered_target_is_rejected(keys: tuple[Path, Path], tmp_path: Path) -> None:
    key_dir, pub_dir = keys
    signed = sign_approval(_unsigned(), key_dir=key_dir, passphrase=PASSPHRASE)
    tampered = signed.model_copy(update={"target": "DC-01"})
    result = verify_approval(
        tampered, public_keys=load_public_keys(pub_dir), nonces=NonceStore(tmp_path / "n.sqlite")
    )
    assert not result.ok
    assert result.reason == "bad_signature"


def test_unknown_approver_is_rejected(keys: tuple[Path, Path], tmp_path: Path) -> None:
    key_dir, pub_dir = keys
    signed = sign_approval(_unsigned(), key_dir=key_dir, passphrase=PASSPHRASE)
    stranger = signed.model_copy(update={"approver_id": "eve"})
    result = verify_approval(
        stranger, public_keys=load_public_keys(pub_dir), nonces=NonceStore(tmp_path / "n.sqlite")
    )
    assert not result.ok
    assert result.reason == "unknown_approver"


def test_signature_by_another_approver_key_is_rejected(
    keys: tuple[Path, Path], tmp_path: Path
) -> None:
    key_dir, pub_dir = keys
    signed_by_mallory = sign_approval(
        _unsigned().model_copy(update={"approver_id": "mallory"}),
        key_dir=key_dir,
        passphrase=PASSPHRASE,
    )
    claimed_as_alice = signed_by_mallory.model_copy(update={"approver_id": "alice"})
    result = verify_approval(
        claimed_as_alice,
        public_keys=load_public_keys(pub_dir),
        nonces=NonceStore(tmp_path / "n.sqlite"),
    )
    assert not result.ok
    assert result.reason == "bad_signature"


def test_reused_nonce_is_rejected_as_replay(keys: tuple[Path, Path], tmp_path: Path) -> None:
    key_dir, pub_dir = keys
    signed = sign_approval(_unsigned(nonce="once"), key_dir=key_dir, passphrase=PASSPHRASE)
    nonces = NonceStore(tmp_path / "n.sqlite")
    public_keys = load_public_keys(pub_dir)
    assert verify_approval(signed, public_keys=public_keys, nonces=nonces).ok
    second = verify_approval(signed, public_keys=public_keys, nonces=nonces)
    assert not second.ok
    assert second.reason == "replayed_nonce"


def test_private_key_is_written_only_to_the_given_key_dir(keys: tuple[Path, Path]) -> None:
    key_dir, pub_dir = keys
    assert (key_dir / "alice.key").exists()
    assert not any(path.name.endswith(".key") for path in pub_dir.iterdir())


def test_private_key_is_passphrase_encrypted(keys: tuple[Path, Path]) -> None:
    key_dir, _ = keys
    pem = (key_dir / "alice.key").read_bytes()
    assert b"ENCRYPTED PRIVATE KEY" in pem


def test_wrong_passphrase_cannot_sign(keys: tuple[Path, Path]) -> None:
    key_dir, _ = keys
    with pytest.raises(ValueError, match="Incorrect password"):
        sign_approval(_unsigned(), key_dir=key_dir, passphrase="wrong")


# --- verify_signature / NonceStore.seen (TASKS T7.6): non-consuming pre-checks for the executor --


def test_verify_signature_accepts_a_validly_signed_approval_without_touching_any_nonce_store(
    keys: tuple[Path, Path],
) -> None:
    key_dir, pub_dir = keys
    signed = sign_approval(_unsigned(), key_dir=key_dir, passphrase=PASSPHRASE)
    assert verify_signature(signed, public_keys=load_public_keys(pub_dir)) is True


def test_verify_signature_rejects_a_tampered_field(keys: tuple[Path, Path]) -> None:
    key_dir, pub_dir = keys
    signed = sign_approval(_unsigned(), key_dir=key_dir, passphrase=PASSPHRASE)
    tampered = signed.model_copy(update={"target": "DC-01"})
    assert verify_signature(tampered, public_keys=load_public_keys(pub_dir)) is False


def test_verify_signature_rejects_an_unknown_approver(keys: tuple[Path, Path]) -> None:
    key_dir, pub_dir = keys
    signed = sign_approval(_unsigned(), key_dir=key_dir, passphrase=PASSPHRASE)
    stranger = signed.model_copy(update={"approver_id": "eve"})
    assert verify_signature(stranger, public_keys=load_public_keys(pub_dir)) is False


def test_verify_signature_never_consumes_the_nonce_so_the_real_check_still_passes_once(
    keys: tuple[Path, Path], tmp_path: Path
) -> None:
    key_dir, pub_dir = keys
    signed = sign_approval(_unsigned(nonce="n-shared"), key_dir=key_dir, passphrase=PASSPHRASE)
    public_keys = load_public_keys(pub_dir)
    nonces = NonceStore(tmp_path / "n.sqlite")
    # A caller's own pre-check, run any number of times, must never burn the nonce the real,
    # authoritative check (verify_approval, called once by the mock tool) still needs to consume.
    assert verify_signature(signed, public_keys=public_keys) is True
    assert verify_signature(signed, public_keys=public_keys) is True
    assert nonces.seen("n-shared") is False
    result = verify_approval(signed, public_keys=public_keys, nonces=nonces)
    assert result.ok, result.reason


def test_nonce_store_seen_is_false_until_consumed_then_true(tmp_path: Path) -> None:
    nonces = NonceStore(tmp_path / "n.sqlite")
    assert nonces.seen("n-1") is False
    assert nonces.consume("n-1", first_seen="2026-10-13T00:00:00+00:00") is True
    assert nonces.seen("n-1") is True


def test_nonce_store_seen_never_mutates_the_store(tmp_path: Path) -> None:
    nonces = NonceStore(tmp_path / "n.sqlite")
    assert nonces.seen("n-1") is False
    assert nonces.seen("n-1") is False  # peeking twice does not itself consume it
    assert nonces.consume("n-1", first_seen="2026-10-13T00:00:00+00:00") is True
