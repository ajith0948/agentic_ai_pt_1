"""Cassette record/replay for LLM and tool calls (ARCHITECTURE §8.3, TASKS T3.3, C-6)."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
import respx

from warden.llm.cassette import Cassette, CassetteMiss, canonical_request, request_key

REQUEST: dict[str, Any] = {
    "messages": [{"role": "system", "content": "classify"}, {"role": "user", "content": "x"}],
    "temperature": 0,
}


def _never_live() -> bytes:
    raise AssertionError("live call attempted")


def _cassette(root: Path, mode: str) -> Cassette:
    return Cassette(root / "llm.sqlite", mode=mode)  # type: ignore[arg-type]


def _call(
    cassette: Cassette, live: Callable[[], bytes], request: dict[str, Any] = REQUEST
) -> tuple[bytes, bool]:
    return cassette.call(kind="llm", provider="groq", model="m", request=request, live=live)


def test_replay_miss_raises_cassette_miss(tmp_path: Path) -> None:
    with pytest.raises(CassetteMiss):
        _call(_cassette(tmp_path, "replay"), _never_live)


def test_record_then_replay_returns_identical_bytes(tmp_path: Path) -> None:
    response = b'{"verdict": "malicious", "note": "caf\xc3\xa9"}'
    _call(_cassette(tmp_path, "record"), lambda: response)

    with respx.mock(assert_all_mocked=True) as network:
        replayed, from_cache = _call(_cassette(tmp_path, "replay"), _never_live)

    assert replayed == response
    assert from_cache is True
    assert network.calls.call_count == 0, "replay must never touch the network"


def test_replay_never_calls_live(tmp_path: Path) -> None:
    _call(_cassette(tmp_path, "record"), lambda: b"{}")
    _call(_cassette(tmp_path, "replay"), _never_live)  # would raise if it went live


def test_live_mode_does_not_record(tmp_path: Path) -> None:
    cassette = _cassette(tmp_path, "live")
    assert _call(cassette, lambda: b"{}") == (b"{}", False)
    assert (
        cassette.get(request_key(kind="llm", provider="groq", model="m", request=REQUEST)) is None
    )


def test_record_mode_always_calls_live_and_overwrites(tmp_path: Path) -> None:
    _call(_cassette(tmp_path, "record"), lambda: b'{"v": 1}')
    assert _call(_cassette(tmp_path, "record"), lambda: b'{"v": 2}') == (b'{"v": 2}', False)
    replayed, _ = _call(_cassette(tmp_path, "replay"), _never_live)
    assert replayed == b'{"v": 2}'


def test_replay_or_live_records_a_miss_then_serves_from_cache(tmp_path: Path) -> None:
    calls = 0

    def live() -> bytes:
        nonlocal calls
        calls += 1
        return b'{"ok": true}'

    cassette = _cassette(tmp_path, "replay_or_live")
    assert _call(cassette, live) == (b'{"ok": true}', False)
    assert _call(cassette, live) == (b'{"ok": true}', True)
    assert calls == 1


def test_volatile_headers_do_not_change_the_key() -> None:
    with_headers = {**REQUEST, "authorization": "Bearer abc", "x-request-id": "r-1"}
    assert canonical_request(with_headers) == canonical_request(REQUEST)
    key_a = request_key(kind="llm", provider="groq", model="m", request=with_headers)
    key_b = request_key(kind="llm", provider="groq", model="m", request=REQUEST)
    assert key_a == key_b


def test_key_changes_with_content_provider_model_and_kind() -> None:
    base = request_key(kind="llm", provider="groq", model="m", request=REQUEST)
    changed_message = {**REQUEST, "messages": [{"role": "user", "content": "y"}]}
    assert request_key(kind="llm", provider="groq", model="m", request=changed_message) != base
    assert request_key(kind="llm", provider="gemini", model="m", request=REQUEST) != base
    assert request_key(kind="llm", provider="groq", model="n", request=REQUEST) != base
    assert request_key(kind="tool", provider="groq", model="m", request=REQUEST) != base


def test_message_order_is_part_of_the_key() -> None:
    reversed_messages = {**REQUEST, "messages": list(reversed(REQUEST["messages"]))}
    reordered_key = request_key(kind="llm", provider="groq", model="m", request=reversed_messages)
    assert reordered_key != request_key(kind="llm", provider="groq", model="m", request=REQUEST)


def test_key_ignores_dict_insertion_order() -> None:
    reordered = {"temperature": 0, "messages": REQUEST["messages"]}
    assert request_key(kind="llm", provider="groq", model="m", request=reordered) == (
        request_key(kind="llm", provider="groq", model="m", request=REQUEST)
    )


def test_export_and_import_round_trip_a_subset(tmp_path: Path) -> None:
    source = _cassette(tmp_path / "a", "record")
    _call(source, lambda: b'{"n": 1}')
    export_path = tmp_path / "fixtures" / "subset.jsonl"
    assert source.export_to(export_path, kinds={"llm"}) == 1

    target = _cassette(tmp_path / "b", "replay")
    assert target.import_from(export_path) == 1
    replayed, _ = _call(target, _never_live)
    assert replayed == b'{"n": 1}'


def test_unknown_mode_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="mode"):
        Cassette(tmp_path / "x.sqlite", mode="sometimes")  # type: ignore[arg-type]
