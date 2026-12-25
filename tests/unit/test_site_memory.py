"""The answers of people about recurring patterns of their own site (ARCHITECTURE §17.13)."""

from __future__ import annotations

from pathlib import Path

import pytest

from warden.models.web_request import WebRequest
from warden.paths import get_paths
from warden.web.signals import SignalSet, load_signals
from warden.web.site_memory import NEEDED, SiteMemory, SiteMemoryError, page, pattern_of


@pytest.fixture(scope="module")
def signals() -> SignalSet:
    return load_signals(get_paths().config / "web_signals.json")


def _report(day: int, where: str = "status = 1") -> WebRequest:
    query = f"initCond=select+*+from+orders+where+{where.replace(' ', '+')}+and+day={day}"
    return WebRequest(method="POST", url=f"/erp/orders/{day}/find", body=query)


def test_the_same_pattern_has_one_key_and_others_have_their_own(signals: SignalSet) -> None:
    key = pattern_of(signals, _report(1))
    assert pattern_of(signals, _report(2)) == key
    other_page = _report(1).model_copy(update={"url": "/erp/users/1/find"})
    other_field = _report(1).model_copy(update={"body": "name=select+*+from+orders+where+a=1"})
    other_kind = _report(1).model_copy(update={"body": "initCond=<script>alert(1)</script>"})
    assert len({key, *(pattern_of(signals, r) for r in (other_page, other_field, other_kind))}) == 4


def test_ids_in_a_path_do_not_make_a_new_page() -> None:
    assert page("/a/123/b?x=1") == page("/a/7/b") == "/a/*/b"
    assert page("/v2/479e5c321685f6e20cbbf93c38ae334c54ade580/x") == "/v0/*/x"
    assert page("/report12") == "/report0"


def test_a_pattern_is_known_after_enough_equal_answers() -> None:
    memory, key = SiteMemory(), "a" * 64
    for _ in range(NEEDED):
        assert memory.known(key) is None
        memory.add(key, "benign")
    assert memory.known(key) == "benign"
    assert memory.known("b" * 64) is None


def test_a_different_answer_makes_it_unknown_until_people_agree_again() -> None:
    memory, key = SiteMemory(), "a" * 64
    for _ in range(5):
        memory.add(key, "benign")
    memory.add(key, "attack")
    assert memory.known(key) is None
    memory.add(key, "attack")
    assert memory.known(key) == "attack"


def test_answers_are_kept_without_any_text_of_the_request(
    signals: SignalSet, tmp_path: Path
) -> None:
    path = tmp_path / "web" / "answers.jsonl"
    key = pattern_of(signals, _report(1))
    for _ in range(NEEDED):
        SiteMemory(path).add(key, "benign")
    assert SiteMemory(path).known(key) == "benign"
    text = path.read_text(encoding="utf-8")
    assert "initCond" not in text
    assert "orders" not in text


def test_a_damaged_file_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "answers.jsonl"
    path.write_text('{"pattern": "x", "label": "benign"}\n', encoding="utf-8")
    with pytest.raises(SiteMemoryError):
        SiteMemory(path)
