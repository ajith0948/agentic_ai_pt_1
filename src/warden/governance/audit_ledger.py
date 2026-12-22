"""Hash-chained append-only audit ledger (ARCHITECTURE §11.1, FR-GOV-04, ADR-012).

Each JSONL line is one canonical-JSON entry. ``entry_hash`` is SHA-256 over the canonical form of
the entry without its own hash, and ``prev_hash`` links to the previous entry, so editing,
deleting, reordering or truncating lines is detectable. Anchor files record periodic head hashes so
that truncating the tail is detectable too, even by someone who recomputes the chain.
"""

from __future__ import annotations

import json
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from warden.canonical import canonical_json, sha256_hex

GENESIS_HASH = "0" * 64


class LedgerEntry(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    seq: int = Field(ge=1)
    ts: str  # ISO 8601, UTC, millisecond precision
    case_id: str
    node: str
    kind: str
    data: dict[str, Any]
    prev_hash: str
    entry_hash: str


class VerifyResult(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    ok: bool
    count: int
    head_hash: str
    first_bad_seq: int | None = None
    error: str | None = None


class AuditLedger:
    """Append-only JSONL ledger. One process-wide lock serialises writers (ARCHITECTURE §11.1)."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = threading.Lock()

    def _load_head(self) -> tuple[int, str]:
        if not self.path.exists():
            return 0, GENESIS_HASH
        last_line = ""
        with self.path.open("r", encoding="utf-8") as handle:
            for line in handle:
                if line.strip():
                    last_line = line
        if not last_line:
            return 0, GENESIS_HASH
        entry = LedgerEntry.model_validate_json(last_line)
        return entry.seq, entry.entry_hash

    def append(self, *, case_id: str, node: str, kind: str, data: dict[str, Any]) -> LedgerEntry:
        """Append one entry. Raises ``ValueError`` before writing if ``data`` is not canonical.

        Canonical here means canonical JSON. Nothing is written when ``data`` fails that check.
        """
        with self._lock:
            seq, prev_hash = self._load_head()
            body: dict[str, Any] = {
                "seq": seq + 1,
                "ts": datetime.now(UTC).isoformat(timespec="milliseconds"),
                "case_id": case_id,
                "node": node,
                "kind": kind,
                "data": data,
                "prev_hash": prev_hash,
            }
            entry_hash = sha256_hex(body)
            entry = LedgerEntry(**body, entry_hash=entry_hash)
            line = canonical_json(entry.model_dump(mode="json")).decode("utf-8")
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8", newline="\n") as handle:
                handle.write(line + "\n")
                handle.flush()
            return entry

    def read_all(self) -> list[LedgerEntry]:
        if not self.path.exists():
            return []
        entries: list[LedgerEntry] = []
        with self.path.open("r", encoding="utf-8") as handle:
            for line in handle:
                if line.strip():
                    entries.append(LedgerEntry.model_validate_json(line))
        return entries

    def write_anchor(self, anchors_file: Path) -> LedgerEntry | None:
        """Record the current head as ``seq entry_hash``. Returns the head, or None if empty."""
        entries = self.read_all()
        if not entries:
            return None
        head = entries[-1]
        anchors_file.parent.mkdir(parents=True, exist_ok=True)
        with anchors_file.open("a", encoding="utf-8", newline="\n") as handle:
            handle.write(f"{head.seq} {head.entry_hash} {head.ts}\n")
        return head

    def verify(self, anchors_file: Path | None = None) -> VerifyResult:
        """Recompute the chain. Reports the first bad sequence number instead of raising."""
        if not self.path.exists():
            return VerifyResult(ok=True, count=0, head_hash=GENESIS_HASH)
        hashes: dict[int, str] = {}
        prev_hash = GENESIS_HASH
        count = 0
        with self.path.open("r", encoding="utf-8") as handle:
            for line_number, raw in enumerate(handle, start=1):
                if not raw.strip():
                    continue
                expected_seq = count + 1
                try:
                    entry = LedgerEntry.model_validate(json.loads(raw))
                except (json.JSONDecodeError, ValidationError):
                    return _failure(line_number, count, prev_hash, "unparseable entry")
                if entry.seq != expected_seq:
                    return _failure(
                        expected_seq, count, prev_hash, f"sequence gap: found seq {entry.seq}"
                    )
                if entry.prev_hash != prev_hash:
                    return _failure(entry.seq, count, prev_hash, "prev_hash does not link")
                body = entry.model_dump(exclude={"entry_hash"})
                if sha256_hex(body) != entry.entry_hash:
                    return _failure(entry.seq, count, prev_hash, "entry_hash does not match")
                count += 1
                prev_hash = entry.entry_hash
                hashes[entry.seq] = entry.entry_hash
        if anchors_file is not None and anchors_file.exists():
            anchor_error = _check_anchors(anchors_file, hashes)
            if anchor_error is not None:
                return VerifyResult(ok=False, count=count, head_hash=prev_hash, error=anchor_error)
        return VerifyResult(ok=True, count=count, head_hash=prev_hash)


def _failure(seq: int, count: int, head: str, reason: str) -> VerifyResult:
    return VerifyResult(
        ok=False,
        count=count,
        head_hash=head,
        first_bad_seq=seq,
        error=f"seq {seq}: {reason}",
    )


def _check_anchors(anchors_file: Path, hashes: dict[int, str]) -> str | None:
    for raw in anchors_file.read_text(encoding="utf-8").splitlines():
        if not raw.strip():
            continue
        seq_text, anchored_hash = raw.split()[:2]
        seq = int(seq_text)
        if seq not in hashes:
            return f"anchor at seq {seq} is beyond the ledger head (tail truncated?)"
        if hashes[seq] != anchored_hash:
            return f"anchor mismatch at seq {seq}"
    return None
