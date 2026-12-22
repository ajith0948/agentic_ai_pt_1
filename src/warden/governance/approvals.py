"""Ed25519 approver keys, signatures and replay protection (ARCHITECTURE §11.2, FR-GOV-03).

Private keys are PKCS#8 with a passphrase and live outside the repository. Public keys are
committed under ``config/approvers``. The payload signed is the canonical JSON of the approval
without its signature, so any field change invalidates it. Nonces are consumed only after the
signature checks, so a forged approval cannot burn a legitimate nonce.
"""

from __future__ import annotations

import base64
import os
import re
import sqlite3
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from warden.canonical import canonical_json, sha256_hex
from warden.models.actions import Approval
from warden.models.state import TriageState
from warden.models.verdict import ActionRequest, Verdict

_APPROVER_ID = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")


@dataclass(frozen=True)
class ApprovalCheck:
    ok: bool
    reason: str | None  # "unknown_approver", "bad_signature", "replayed_nonce" or None


def _payload(approval: Approval) -> bytes:
    return canonical_json(approval.model_dump(mode="json", exclude={"signature_b64"}))


def verdict_sha256(verdict: Verdict) -> str:
    """What a signed ``Approval.verdict_sha256`` must match (ARCHITECTURE §11.2, TASKS T7.6).

    The one place this is computed: ``action_executor.execute`` checks a resumed approval against
    it, and the Approvals page (T8.3) computes it the same way to fill in an unsigned ``Approval``
    before asking the approver to sign -- both must use this exact function, or a legitimately
    approved action would be refused as a hash mismatch.
    """
    return sha256_hex(canonical_json(verdict.model_dump(mode="json")))


# The three handle-resolved response tools (isolate_host, disable_account, kill_process) resolve
# their $H/$U/$P argument to the real host/user/process string *before* comparing it against the
# signed Approval's own ``target`` (``response_tools._toggle``/``_mark`` -> ``_authorize``) -- a
# human approves "isolate host WS-FIN-07", never "isolate host $H3". The three IOC-kind tools
# (block_external_ip, quarantine_file, add_to_watchlist) never resolve anything: their
# ``target_handle`` already *is* the literal IOC value. Both ``action_executor.execute`` (checking
# a resumed approval) and the Approvals page (T8.3, filling one in before it is signed) must agree
# on this resolution, or a legitimately signed approval for a host/user/process action would be
# refused as a mismatch.
HANDLE_RESOLVED_ACTIONS = frozenset({"isolate_host", "disable_account", "kill_process"})


def resolved_target(action: ActionRequest, state: TriageState) -> str:
    if action.action not in HANDLE_RESOLVED_ACTIONS:
        return action.target_handle
    field = state.get("handles", {}).get(action.target_handle)
    return field.value if field is not None else action.target_handle


def create_approver_keys(
    approver_id: str, *, key_dir: Path, pub_dir: Path, passphrase: str
) -> None:
    """Create an Ed25519 keypair. Refuses to overwrite an existing key."""
    if _APPROVER_ID.fullmatch(approver_id) is None:
        raise ValueError(f"approver id {approver_id!r} must match {_APPROVER_ID.pattern}")
    private_path = key_dir / f"{approver_id}.key"
    public_path = pub_dir / f"{approver_id}.pub"
    if private_path.exists() or public_path.exists():
        raise FileExistsError(f"keys for approver {approver_id!r} already exist")

    key = Ed25519PrivateKey.generate()
    private_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(passphrase.encode("utf-8")),
    )
    public_pem = key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    key_dir.mkdir(parents=True, exist_ok=True)
    pub_dir.mkdir(parents=True, exist_ok=True)
    private_path.write_bytes(private_pem)
    if os.name == "posix":
        os.chmod(private_path, 0o600)
    public_path.write_bytes(public_pem)


def verify_signature(approval: Approval, *, public_keys: dict[str, Ed25519PublicKey]) -> bool:
    """A pure Ed25519 signature check: no nonce store, nothing consumed, never raises.

    ``verify_approval`` is the one place a nonce is actually consumed (inside the mock response
    tool, T5.6), so a second, independent caller (the executor, T7.6) that wants its own signature
    check before bothering to call the tool must not go through ``verify_approval`` itself -- doing
    so would consume the nonce there and make the tool's own, authoritative check fail as a replay
    on the very first legitimate use. This function gives that caller the same cryptographic check
    with no side effect at all.
    """
    key = public_keys.get(approval.approver_id)
    if key is None:
        return False
    try:
        signature = base64.b64decode(approval.signature_b64, validate=True)
        key.verify(signature, _payload(approval))
    except (InvalidSignature, ValueError):
        return False
    return True


def load_public_keys(pub_dir: Path) -> dict[str, Ed25519PublicKey]:
    keys: dict[str, Ed25519PublicKey] = {}
    if not pub_dir.exists():
        return keys
    for path in sorted(pub_dir.glob("*.pub")):
        loaded = serialization.load_pem_public_key(path.read_bytes())
        if not isinstance(loaded, Ed25519PublicKey):
            raise ValueError(f"{path.name} is not an Ed25519 public key")
        keys[path.stem] = loaded
    return keys


def sign_approval(approval: Approval, *, key_dir: Path, passphrase: str) -> Approval:
    """Return a copy of ``approval`` signed with the approver's private key.

    Raises ``ValueError`` if the passphrase is wrong (cryptography reports it that way).
    """
    pem = (key_dir / f"{approval.approver_id}.key").read_bytes()
    loaded = serialization.load_pem_private_key(pem, password=passphrase.encode("utf-8"))
    if not isinstance(loaded, Ed25519PrivateKey):
        raise ValueError("private key is not Ed25519")
    signature = loaded.sign(_payload(approval))
    return approval.model_copy(
        update={"signature_b64": base64.b64encode(signature).decode("ascii")}
    )


class NonceStore:
    """Single-use nonces in SQLite. ``consume`` is atomic: the primary key rejects a second use."""

    def __init__(self, path: Path) -> None:
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(path)) as connection, connection:
            connection.execute(
                "CREATE TABLE IF NOT EXISTS approval_nonces "
                "(nonce TEXT PRIMARY KEY, first_seen TEXT NOT NULL)"
            )

    def consume(self, nonce: str, first_seen: str) -> bool:
        with closing(sqlite3.connect(self.path)) as connection, connection:
            try:
                connection.execute(
                    "INSERT INTO approval_nonces (nonce, first_seen) VALUES (?, ?)",
                    (nonce, first_seen),
                )
            except sqlite3.IntegrityError:
                return False
        return True

    def seen(self, nonce: str) -> bool:
        """A non-consuming peek: true if ``nonce`` is already recorded. Never mutates the store.

        For a caller (the executor, T7.6) that wants to fail fast on an obviously-reused nonce
        without itself consuming it -- the tool call that follows still does the real, atomic
        check, so this is a cheap pre-check only, never the authoritative one.
        """
        with closing(sqlite3.connect(self.path)) as connection:
            row = connection.execute(
                "SELECT 1 FROM approval_nonces WHERE nonce = ?", (nonce,)
            ).fetchone()
        return row is not None


def verify_approval(
    approval: Approval,
    *,
    public_keys: dict[str, Ed25519PublicKey],
    nonces: NonceStore,
) -> ApprovalCheck:
    """Check the approver, the signature, then consume the nonce. Never raises on bad input."""
    key = public_keys.get(approval.approver_id)
    if key is None:
        return ApprovalCheck(ok=False, reason="unknown_approver")
    try:
        signature = base64.b64decode(approval.signature_b64, validate=True)
        key.verify(signature, _payload(approval))
    except (InvalidSignature, ValueError):
        return ApprovalCheck(ok=False, reason="bad_signature")
    if not nonces.consume(approval.nonce, first_seen=approval.ts.isoformat()):
        return ApprovalCheck(ok=False, reason="replayed_nonce")
    return ApprovalCheck(ok=True, reason=None)
