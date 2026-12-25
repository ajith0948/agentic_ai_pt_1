"""The sealed sources of the final web test (ARCHITECTURE §17.13, reports/final/general/PLAN.md).

Written after the design was frozen. ``web_general.final_test`` is the only caller; it refuses to
run when anything that decides an answer has changed since the freeze.

The files are untrusted data: they are parsed, never run, and no message repeats their text.
"""

from __future__ import annotations

import csv
import html
import io
import random
import re
import zipfile
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from pathlib import Path

import yaml

from warden.eval.new_data import looks_odd, raw_root
from warden.eval.web_sources import (
    SEED,
    header_lines,
    make_request,
    open_archive,
    raw_request,
    sites,
)
from warden.models.bench_v2 import BinaryLabel
from warden.models.web_request import WebRequest
from warden.models.web_sources import LabelledRequest

PER_LABEL = 150
SMALL = 40  # brute force: one request cannot show it, so a few are enough to say so
MAIN = ("blazehttp", "modsecwp", "popovic", "wafworth")  # these make the main number
_CELL = re.compile(rb'<c r="([A-Z]+)\d+"[^>]*?(?:/>|>(.*?)</c>)', re.DOTALL)
_TAG = re.compile(rb"<[^>]+>")
_POPOVIC = {"1": "xss", "2": "sqli", "3": "cmdi", "4": "lfi", "5": "ssrf"}


def _page(request: WebRequest) -> str:
    return re.sub(r"\d+", "0", request.url.partition("?")[0])[:80]


def _row(source: str, kind: str, label: BinaryLabel, request: WebRequest) -> LabelledRequest:
    return LabelledRequest(
        source=source, group=f"{kind} {_page(request)}", kind=kind, label=label, request=request
    )


def _blazehttp() -> Iterator[LabelledRequest]:
    with open_archive("sealed_blazehttp") as archive:
        for member in archive.namelist():
            kind = Path(member).suffix
            if "/testcases/" not in member or kind not in (".white", ".black"):
                continue
            request = raw_request(archive.read(member).decode("utf-8", "replace"))
            if request is not None:
                label: BinaryLabel = "attack" if kind == ".black" else "benign"
                yield _row("blazehttp", kind[1:], label, request)


def _wafworth() -> Iterator[LabelledRequest]:
    with open_archive("sealed_wafworth") as archive:
        for member in archive.namelist():
            if "/testcases/" not in member or not member.endswith(".yaml"):
                continue
            for test in yaml.safe_load(archive.read(member))["tests"]:
                sent = test["request"]
                query = sent.get("query_string")
                headers = list((sent.get("headers") or {}).items())
                if sent.get("content_type"):
                    headers.append(("Content-Type", sent["content_type"]))
                request = make_request(
                    sent["method"],
                    sent["path"] + (f"?{query}" if query else ""),
                    headers,
                    sent.get("body"),
                )
                label: BinaryLabel = "attack" if test["expected"]["action"] == "block" else "benign"
                kind = member.split("/")[-2]
                yield LabelledRequest(
                    source="wafworth", group=kind, kind=kind, label=label, request=request
                )


def _csv_requests(name: str) -> Iterator[tuple[str, WebRequest]]:
    text = (raw_root() / "sealed_popovic" / name).read_text(encoding="utf-8", errors="replace")
    csv.field_size_limit(10_000_000)
    for row in csv.DictReader(io.StringIO(text)):
        yield row["label"], make_request(row["method"], row["url"], (), row["payload"])


def _popovic() -> Iterator[LabelledRequest]:
    for label, request in _csv_requests("baseline_dataset.csv"):
        attack = label != "0"
        yield _row(
            "popovic",
            _POPOVIC[label] if attack else "normal",
            "attack" if attack else "benign",
            request,
        )


def _popovic_rewritten() -> Iterator[LabelledRequest]:
    """The same attacks, rewritten by language models to get past detectors."""
    for path in sorted((raw_root() / "sealed_popovic").glob("llm_*.csv")):
        for label, request in _csv_requests(path.name):
            yield LabelledRequest(
                source="popovic_rewritten",
                group=f"{path.stem} {_POPOVIC[label]}",
                kind=path.stem,
                label="attack",
                request=request,
            )


def sheet_rows(chunks: Iterable[bytes]) -> Iterator[dict[str, str]]:
    """The rows of a spreadsheet's XML by column name, without loading the sheet."""
    names: dict[bytes, str] | None = None
    buffer = b""
    for chunk in chunks:
        *rows, buffer = (buffer + chunk).split(b"</row>")
        for row in rows:
            cells = {
                column: html.unescape(_TAG.sub(b"", text).decode("utf-8", "replace"))
                for column, text in _CELL.findall(row)
            }
            if names is None:
                names = cells
            else:
                yield {names[column]: text for column, text in cells.items() if column in names}


def _modsecwp() -> Iterator[LabelledRequest]:
    """WordPress plug-in attacks. The log has a line per rule hit; a request is taken once."""
    seen = set()
    path = raw_root() / "sealed_modsecwp" / "v2.xlsx"
    with zipfile.ZipFile(path) as archive, archive.open("xl/worksheets/sheet1.xml") as sheet:
        for row in sheet_rows(iter(lambda: sheet.read(1 << 22), b"")):
            if row["transaction_id"] in seen:
                continue
            seen.add(row["transaction_id"])
            body = row.get("request_body", "")
            request = make_request(
                row["request_line_method"],
                row["request_line_url"],
                header_lines(f"User-Agent: {row['request_useragent']}"),
                "" if body == "-" else body,
            )
            kind = row["label"]
            source = "modsecwp_bruteforce" if kind == "bruteforce" else "modsecwp"
            yield _row(source, kind, "benign" if kind == "normal" else "attack", request)


def _sealed_sites() -> Iterator[LabelledRequest]:
    return sites(sealed=True, each=12)


SEALED: Mapping[str, Callable[[], Iterator[LabelledRequest]]] = {
    "blazehttp": _blazehttp,
    "modsecwp": _modsecwp,
    "popovic": _popovic,
    "wafworth": _wafworth,
    "popovic_rewritten": _popovic_rewritten,  # attacks only
    "openappsec": _sealed_sites,  # harmless requests of real sites only
}


OPENED = ("blazehttp", "modsecwp", "popovic", "wafworth", "popovic_rewritten")
_OPENED_CAP = 2500


def opened() -> list[LabelledRequest]:
    """The sources of the first test. They were opened by it, so later rounds learn from them. The
    rewritten attacks count as one source with the ones they come from."""
    found = []
    for name in OPENED:
        rows = [row for row in fresh(SEALED[name](), set()) if row.source == name]
        for label in ("attack", "benign"):
            own = [row for row in rows if row.label == label]
            found += _spread(own, _OPENED_CAP, f"{SEED}/{label}")
    return [
        row.model_copy(update={"source": "popovic"}) if row.source == "popovic_rewritten" else row
        for row in found
    ]


def key(request: WebRequest) -> tuple[str, str]:
    return request.url, request.body


def fresh(rows: Iterable[LabelledRequest], known: set[tuple[str, str]]) -> list[LabelledRequest]:
    """Every request once, without those the learning sources hold."""
    seen = set(known)
    kept = []
    for row in rows:
        if key(row.request) not in seen:
            seen.add(key(row.request))
            kept.append(row)
    return kept


def draw(rows: Sequence[LabelledRequest], *, seed: int = SEED) -> list[LabelledRequest]:
    """The sample of one source: attacks, and harmless requests of which half look odd, each spread
    evenly over the groups. If one half is too small the other fills up."""
    attacks = [row for row in rows if row.label == "attack"]
    harmless = [row for row in rows if row.label == "benign"]
    odd = [row for row in harmless if looks_odd(row.request.url, row.request.body)]
    plain = [row for row in harmless if not looks_odd(row.request.url, row.request.body)]
    n_odd = min(len(odd), max(PER_LABEL // 2, PER_LABEL - len(plain)))
    chosen = (
        _spread(attacks, PER_LABEL, f"{seed}/attack")
        + _spread(odd, n_odd, f"{seed}/odd")
        + _spread(plain, PER_LABEL - n_odd, f"{seed}/plain")
    )
    random.Random(seed).shuffle(chosen)  # noqa: S311
    return chosen


def _spread(rows: Sequence[LabelledRequest], count: int, seed: str) -> list[LabelledRequest]:
    """Even over kinds first, then over the groups of a kind."""
    rng = random.Random(seed)  # noqa: S311
    kinds: dict[str, dict[str, list[LabelledRequest]]] = {}
    for row in rows:
        kinds.setdefault(row.kind, {}).setdefault(row.group, []).append(row)
    queues = []
    for kind in sorted(kinds):
        groups = [kinds[kind][name] for name in sorted(kinds[kind])]
        for group in groups:
            rng.shuffle(group)
        rng.shuffle(groups)
        longest = max(map(len, groups))
        queues.append(
            [group[i] for i in range(longest) for group in groups if i < len(group)][::-1]
        )
    found: list[LabelledRequest] = []
    while len(found) < count and any(queues):
        for queue in queues:
            if queue and len(found) < count:
                found.append(queue.pop())
    return found
