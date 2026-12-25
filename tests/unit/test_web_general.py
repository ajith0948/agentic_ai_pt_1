"""Reading labelled requests and counting the web layer's answers (ARCHITECTURE §17.13)."""

from __future__ import annotations

import hashlib
import random
from collections import Counter
from collections.abc import Iterator
from pathlib import Path

import pytest

from warden.datasets import DatasetError, fetch_pinned
from warden.eval import web_general as wg
from warden.eval import web_sealed as sealed
from warden.eval import web_sources as ws
from warden.llm.router import NeedsHuman
from warden.models.bench_v2 import BinaryLabel
from warden.models.web_request import WebRequest, WebScore
from warden.models.web_sources import LabelledRequest, WebResult
from warden.paths import WardenPaths
from warden.web.values import request_values


def test_a_raw_request_is_read_as_sent() -> None:
    found = ws.raw_request("POST http://h:80/a?b=1 x HTTP/1.1\r\nHost: h\r\nX: a:b\r\n\r\nc=2\r\n")
    assert found == WebRequest(
        method="POST", url="/a?b=1 x", headers=(("Host", "h"), ("X", "a:b")), body="c=2"
    )
    assert ws.raw_request("nonsense") is None


def test_a_bare_payload_comes_back_out_of_its_parameter() -> None:
    for seed in range(20):
        request = ws.in_parameter(random.Random(seed), "1' or \ud8cf 1=1&x")  # noqa: S311
        texts = [v.text for v in request_values(request) if v.place == "argument"]
        assert len(texts) == 1
        assert texts[0].startswith("1%27+or+")


def _row(number: int, label: BinaryLabel, group: str) -> LabelledRequest:
    request = WebRequest(method="GET", url=f"/{number}")
    return LabelledRequest(source="s", group=group, label=label, request=request)


def test_a_sample_is_balanced_seeded_and_spread_over_groups() -> None:
    rows = [_row(i, "attack", "big" if i < 90 else f"g{i}") for i in range(100)]
    rows += [_row(i, "benign", "b") for i in range(100, 200)]
    chosen = ws.sample(rows, 20, seed=1)
    assert Counter(row.label for row in chosen) == {"attack": 20, "benign": 20}
    assert sum(row.group == "big" for row in chosen) == 10
    assert ws.sample(rows, 20, seed=1) == chosen != ws.sample(rows, 20, seed=2)


def _result(label: BinaryLabel, combined: BinaryLabel | None, number: int = 0) -> WebResult:
    return WebResult(
        source="s",
        number=number,
        group=f"g{number % 3}",
        kind="",
        label=label,
        ml="attack",
        ml_score=1.0,
        reader=combined,
        combined=combined,
        why="",
    )


def test_no_answer_counts_as_wrong() -> None:
    rows = [_result("attack", "attack"), _result("benign", "benign"), _result("benign", None)]
    lines = list(wg.summary(rows))
    [combined] = [line for line in lines if line.startswith("combined s")]
    assert "right  66.7%" in combined
    assert "found 1/1" in combined
    assert "no answer 1" in combined


def test_the_interval_holds_the_share_and_is_repeatable() -> None:
    rows = [_result("attack", "attack" if i % 4 else "benign", i) for i in range(60)]
    low, high = wg.interval(rows, wg.ANSWERS["combined"])
    assert low <= 0.75 <= high
    assert (low, high) == wg.interval(rows, wg.ANSWERS["combined"])


def test_a_stopped_run_goes_on_and_a_silent_model_is_no_answer(
    tmp_path: Path, tmp_data_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    class _Fixed:
        def score(self, signals: object, request: WebRequest) -> WebScore:
            return WebScore(score=-1.0, signals=(), place="path")

    def silent(*args: object, **kwargs: object) -> None:
        raise NeedsHuman("web_reader", "no reply")

    monkeypatch.setattr(wg, "decide", silent)
    monkeypatch.setattr(wg, "read_request", silent)
    rows = [_row(i, "attack", "g") for i in range(25)]
    path = tmp_path / "s.jsonl"
    signals = wg.signal_set()
    wg.answer_all(path, rows[:12], signals, _Fixed)  # type: ignore[arg-type]
    first = path.read_text(encoding="utf-8")
    wg.answer_all(path, rows, signals, _Fixed)  # type: ignore[arg-type]
    found = wg.results(path)
    assert path.read_text(encoding="utf-8").startswith(first)
    assert [row.number for row in found] == list(range(25))
    assert all(row.combined is None and row.why == "no answer" for row in found)


def test_a_change_after_the_freeze_stops_the_test(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    part = tmp_path / "prompt.md"
    part.write_bytes(b"one\r\ntwo")
    monkeypatch.setattr(wg, "frozen_files", lambda: {"prompt.md": part})
    monkeypatch.setattr(wg, "freeze_path", lambda: tmp_path / "freeze.json")
    with pytest.raises(wg.WebGeneralError, match="nothing is frozen"):
        wg.check_freeze()
    wg.freeze()
    part.write_bytes(b"one\ntwo")  # another checkout, the same text
    wg.check_freeze()
    with pytest.raises(wg.WebGeneralError, match="already frozen"):
        wg.freeze()
    part.write_bytes(b"one\nthree")
    with pytest.raises(wg.WebGeneralError, match=r"prompt\.md"):
        wg.check_freeze()


def test_a_sheet_is_read_across_chunk_borders() -> None:
    cell = '<c r="{}" t="inlineStr"><is><t>{}</t></is></c>'
    head = '<row r="1">' + cell.format("A1", "id") + cell.format("B1", "body") + "</row>"
    row = '<row r="2">' + cell.format("A2", "7") + cell.format("B2", "a&lt;b&amp;c") + "</row>"
    empty = '<row r="3"><c r="A3" t="inlineStr"><is><t>8</t></is></c><c r="B3"/></row>'
    data = f"<sheetData>{head}{row}{empty}</sheetData>".encode()
    for size in (1, 7, 1000):
        chunks = [data[i : i + size] for i in range(0, len(data), size)]
        assert list(sealed.sheet_rows(chunks)) == [
            {"id": "7", "body": "a<b&c"},
            {"id": "8", "body": ""},
        ]


def test_the_final_sample_leaves_out_known_requests_and_takes_half_odd_ones() -> None:
    rows = [_row(i, "benign", f"g{i % 9}") for i in range(400)]
    for i in range(400, 800):
        request = WebRequest(method="GET", url=f"/{i}?q=select+a+from+b+where+c")
        rows.append(LabelledRequest(source="s", group="odd", label="benign", request=request))
    rows += [_row(i, "attack", f"a{i % 5}") for i in range(800, 1200)]
    kept = sealed.fresh([*rows, *rows], {sealed.key(rows[0].request)})
    assert len(kept) == len(rows) - 1
    chosen = sealed.draw(kept)
    assert Counter(row.label for row in chosen) == {"attack": 150, "benign": 150}
    assert sum(row.group == "odd" for row in chosen) == 75
    assert chosen == sealed.draw(kept)


def test_every_learning_source_is_pinned() -> None:
    found = ws.archives()
    assert len({archive.local for archive in found}) == len(found) >= 6


def test_a_source_with_another_hash_is_not_kept(tmp_path: Path) -> None:
    dest = tmp_path / "a" / "b.zip"
    good = hashlib.sha256(b"good").hexdigest()
    url = "https://example.org/b.zip"
    with pytest.raises(DatasetError, match="mismatch"):
        fetch_pinned(url, dest, sha256=good, size_bytes=9, fetch=lambda _: iter([b"evil"]))
    with pytest.raises(DatasetError, match="larger"):
        fetch_pinned(url, dest, sha256=good, size_bytes=3, fetch=lambda _: iter([b"good"]))
    assert not list(dest.parent.iterdir())
    assert (
        fetch_pinned(url, dest, sha256=good, size_bytes=4, fetch=lambda _: iter([b"good"]))
        == "downloaded"
    )

    def never(url: str) -> Iterator[bytes]:
        raise AssertionError("asked again")

    assert fetch_pinned(url, dest, sha256=good, size_bytes=4, fetch=never) == "present"


def test_training_says_what_to_run_when_a_source_is_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    files = [tmp_path / archive.name for _, archive in ws._pinned()]
    pinned = [(tmp_path / archive.name, archive) for _, archive in ws._pinned()]
    assert "secalertbench" in {path.name for path in files}
    monkeypatch.setattr(ws, "_pinned", lambda: iter(pinned))
    for path in files[1:]:
        path.write_bytes(b"")
    with pytest.raises(ws.SourceError, match=f"{files[0].name}; run: warden web download"):
        ws.check_ready()
    files[0].write_bytes(b"")
    empty = WardenPaths(root=tmp_path, data=tmp_path / "data", approver_key_dir=tmp_path)
    monkeypatch.setattr(ws, "get_paths", lambda: empty)
    with pytest.raises(ws.SourceError, match="warden bench init"):
        ws.check_ready()
