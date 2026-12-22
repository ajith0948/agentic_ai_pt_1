"""Audit ledger tamper evidence (TASKS T2.5, FR-GOV-04). Test-first.

Any modification, deletion, reordering or truncation of the hash chain must be detected, and the
verifier must point at the first bad sequence number.
"""

from __future__ import annotations

import hashlib
import itertools
from pathlib import Path

import pytest

from warden.canonical import canonical_json
from warden.governance.audit_ledger import GENESIS_HASH, AuditLedger


def _ledger(tmp_path: Path) -> AuditLedger:
    return AuditLedger(tmp_path / "ledger.jsonl")


def _fill(ledger: AuditLedger, count: int = 5) -> None:
    for index in range(count):
        ledger.append(
            case_id="C-1",
            node=f"node{index}",
            kind="llm_call",
            data={"tokens_in": 100 + index, "latency_ms": 50},
        )


def _lines(path: Path) -> list[str]:
    return path.read_text(encoding="utf-8").splitlines()


def _write(path: Path, lines: list[str]) -> None:
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def test_fresh_chain_verifies_and_first_entry_links_to_genesis(tmp_path: Path) -> None:
    ledger = _ledger(tmp_path)
    _fill(ledger)
    result = ledger.verify()
    assert result.ok, result.error
    assert result.count == 5
    first = ledger.read_all()[0]
    assert first.seq == 1
    assert first.prev_hash == GENESIS_HASH


def test_each_entry_links_to_the_previous_entry_hash(tmp_path: Path) -> None:
    ledger = _ledger(tmp_path)
    _fill(ledger)
    entries = ledger.read_all()
    for previous, current in itertools.pairwise(entries):
        assert current.prev_hash == previous.entry_hash


def test_editing_one_byte_is_detected_at_that_sequence(tmp_path: Path) -> None:
    ledger = _ledger(tmp_path)
    _fill(ledger)
    lines = _lines(ledger.path)
    lines[2] = lines[2].replace('"tokens_in":102', '"tokens_in":103')
    _write(ledger.path, lines)
    result = ledger.verify()
    assert not result.ok
    assert result.first_bad_seq == 3


def test_deleting_a_line_is_detected(tmp_path: Path) -> None:
    ledger = _ledger(tmp_path)
    _fill(ledger)
    lines = _lines(ledger.path)
    del lines[1]
    _write(ledger.path, lines)
    result = ledger.verify()
    assert not result.ok
    assert result.first_bad_seq == 2


def test_swapping_two_lines_is_detected(tmp_path: Path) -> None:
    ledger = _ledger(tmp_path)
    _fill(ledger)
    lines = _lines(ledger.path)
    lines[1], lines[2] = lines[2], lines[1]
    _write(ledger.path, lines)
    result = ledger.verify()
    assert not result.ok
    assert result.first_bad_seq == 2


def test_truncating_the_tail_is_detected_by_anchor(tmp_path: Path) -> None:
    ledger = _ledger(tmp_path)
    _fill(ledger)
    anchor = tmp_path / "anchors.txt"
    ledger.write_anchor(anchor)
    lines = _lines(ledger.path)
    _write(ledger.path, lines[:-2])
    result = ledger.verify(anchors_file=anchor)
    assert not result.ok
    assert "anchor" in (result.error or "")


def test_unparseable_line_is_reported_not_raised(tmp_path: Path) -> None:
    ledger = _ledger(tmp_path)
    _fill(ledger, count=3)
    lines = _lines(ledger.path)
    lines[1] = lines[1][:-4]
    _write(ledger.path, lines)
    result = ledger.verify()
    assert not result.ok
    assert result.first_bad_seq == 2


def test_entry_hash_is_sha256_of_canonical_entry_without_its_hash(tmp_path: Path) -> None:
    ledger = _ledger(tmp_path)
    _fill(ledger, count=1)
    entry = ledger.read_all()[0]
    body = entry.model_dump(exclude={"entry_hash"})
    assert entry.entry_hash == hashlib.sha256(canonical_json(body)).hexdigest()


def test_append_rejects_non_finite_numbers(tmp_path: Path) -> None:
    ledger = _ledger(tmp_path)
    with pytest.raises(ValueError, match="not JSON compliant"):
        ledger.append(case_id="C-1", node="n", kind="k", data={"value": float("nan")})
