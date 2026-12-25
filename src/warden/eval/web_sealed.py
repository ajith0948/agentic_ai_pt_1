"""The sealed sources of the web tests (ARCHITECTURE §17.13, reports/final/general).

``FIRST`` was opened by the first test (PLAN.md) and ``SECOND`` by the second (PLAN_2.md); both are
learned from since (``opened``). ``SEALED`` belongs to the third one (PLAN_3.md):
``web_general.final_test`` is its only caller and refuses to run when anything that decides an
answer has changed since the freeze.

The files are untrusted data: they are parsed, never run, and no message repeats their text.
"""

from __future__ import annotations

import csv
import html
import io
import json
import random
import re
import zipfile
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

import pandas as pd
import yaml

from warden.eval.new_data import looks_odd, raw_root
from warden.eval.web_sources import (
    SEED,
    SourceError,
    header_lines,
    make_request,
    open_archive,
    raw_request,
    sites,
)
from warden.models.bench_v2 import BinaryLabel
from warden.models.web_request import WebRequest
from warden.models.web_sources import LabelledRequest
from warden.paths import get_paths

PER_LABEL = 150
SMALL = 40  # brute force: one request cannot show it, so a few are enough to say so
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


FIRST: Mapping[str, Callable[[], Iterator[LabelledRequest]]] = {
    "blazehttp": _blazehttp,
    "modsecwp": _modsecwp,
    "popovic": _popovic,
    "wafworth": _wafworth,
    "popovic_rewritten": _popovic_rewritten,  # attacks only
}


def _text(value: object) -> str:
    return value if isinstance(value, str) else ""


def _headers(row: Mapping[Any, Any], columns: Mapping[str, str]) -> list[tuple[str, str]]:
    return [(name, text) for name, column in columns.items() if (text := _text(row[column]))]


def _ojs() -> Iterator[LabelledRequest]:
    """Requests to a journal system. "csrf" is a forged payment: it looks like ordinary use."""
    columns = {
        "Host": "host",
        "User-Agent": "user_agent",
        "Referer": "referer",
        "Origin": "origin",
        "Content-Type": "content_type",
    }
    for row in pd.read_csv(raw_root() / "sealed2_ojs" / "ojs.csv").to_dict("records"):
        body = _text(row["request_body"])
        request = make_request(
            row["method"], row["uri"], _headers(row, columns), "" if body == "-" else body
        )
        kind = str(row["label"])
        yield _row("ojs", kind, "benign" if kind == "normal" else "attack", request)


def _aiwaf() -> Iterator[LabelledRequest]:
    table = pd.read_parquet(raw_root() / "sealed2_aiwaf" / "train.parquet")
    for text, kind in zip(table["text"], table["label"], strict=True):
        request = raw_request(text)
        if request is not None:
            yield _row("aiwaf", kind, "attack" if kind == "malicious" else "benign", request)


_NORMAL = "000 - Normal"
_PASSWORDS = "16 - Dictionary-based Password Attack"
_KEPT = 2000  # different requests of each kind, drawn from 900,000


def _srbh_rows() -> Iterator[tuple[str, dict[Any, Any]]]:
    """Kind and columns. Harmless only if the first and the corrected labels say so; an attack only
    if the first ones do."""
    folder = raw_root() / "sealed2_srbh"
    first = pd.read_csv(folder / "data_capec_multilabel.csv", chunksize=50_000, low_memory=False)
    fixed = pd.read_csv(
        folder / "data_capec_multilabel_fix.csv",
        chunksize=50_000,
        usecols=[_NORMAL, "request_http_request"],
        low_memory=False,
    )
    for part, other in zip(first, fixed, strict=True):
        if not part["request_http_request"].equals(other["request_http_request"]):
            raise SourceError("srbh: the two label files do not hold the same requests")
        kinds = [name for name in part.columns if re.match(r"\d+ - ", name) and name != _NORMAL]
        for row, still in zip(part.to_dict("records"), other[_NORMAL], strict=True):
            named = [name for name in kinds if row[name] == 1]
            if row[_NORMAL] == 1 and not named:
                if still == 1:
                    yield "normal", row
            elif named:
                yield named[0] if named != [_PASSWORDS] else _PASSWORDS, row


def _srbh() -> Iterator[LabelledRequest]:
    rng = random.Random(SEED)  # noqa: S311
    kept: dict[str, list[dict[Any, Any]]] = {}
    seen: Counter[str] = Counter()
    known: set[int] = set()
    for kind, row in _srbh_rows():
        same = hash((row["request_http_request"], _text(row["request_body"])))
        if same in known:  # most of the log is a few pages, asked for again and again
            continue
        known.add(same)
        seen[kind] += 1
        own = kept.setdefault(kind, [])
        if len(own) < _KEPT:
            own.append(row)
        elif (place := rng.randrange(seen[kind])) < _KEPT:
            own[place] = row
    columns = {
        "User-Agent": "request_user_agent",
        "Referer": "request_referer",
        "Origin": "request_origin",
        "Cookie": "request_cookie",
        "Content-Type": "request_content_type",
    }
    for kind, rows in sorted(kept.items()):
        for row in rows:
            request = make_request(
                row["request_http_method"],
                row["request_http_request"],
                _headers(row, columns),
                _text(row["request_body"]),
            )
            source = "srbh_passwords" if kind == _PASSWORDS else "srbh"
            yield _row(source, kind, "benign" if kind == "normal" else "attack", request)


SECOND: Mapping[str, Callable[[], Iterator[LabelledRequest]]] = {
    "srbh": _srbh,
    "ojs": _ojs,
    "aiwaf": _aiwaf,
}


def _table(folder: str, name: str) -> list[dict[Any, Any]]:
    return pd.read_parquet(raw_root() / folder / name).to_dict("records")


def _puyang() -> Iterator[LabelledRequest]:
    for row in _table("sealed3_puyang", "heldout.parquet"):
        headers = header_lines(_text(row["headers"]).replace("\r\n", "\n"))
        request = make_request(row["method"], row["url"], headers, _text(row["body"]))
        yield _row(
            "puyang", row["label"], "benign" if row["label"] == "normal" else "attack", request
        )


_SECUREAI = ("normal", "sqli", "xss", "ssrf", "ssti", "lfi", "traversal")  # as its card says


def _secureai() -> Iterator[LabelledRequest]:
    """Only the address of each request is given."""
    for row in _table("sealed3_secureai", "test.parquet"):
        kind = _SECUREAI[row["label"]]
        request = make_request("GET", row["request"], (), "")
        yield _row("secureai", kind, "benign" if kind == "normal" else "attack", request)


def _vyykaaa() -> Iterator[LabelledRequest]:
    for row in _table("sealed3_vyykaaa", "test.parquet"):
        request = raw_request(_text(row["raw_request"]))
        label = _text(row["label"])
        if request is not None and label:
            kind = _text(row["attack_type"]) or label
            yield _row("vyykaaa", kind, "benign" if label == "normal" else "attack", request)


def _wafbench() -> Iterator[LabelledRequest]:
    path = raw_root() / "sealed3_wafbench" / "test.jsonl"
    for line in path.read_text(encoding="utf-8").splitlines():
        row = json.loads(line)
        query = "?" + urlencode(row["query"]) if row["query"] else ""
        request = make_request(
            row["method"], row["path"] + query, row["headers"].items(), row["body"]
        )
        label: BinaryLabel = "attack" if row["label"] == "malicious" else "benign"
        yield _row("wafbench", row["category"], label, request)


def _modsec30() -> Iterator[LabelledRequest]:
    """Part B of each audit record: the request line and the headers. Bodies were not kept."""
    with open_archive("sealed3_modsec30") as archive:
        for name in sorted(n for n in archive.namelist() if n.endswith(".log")):
            text = archive.read(name).decode("utf-8", "replace").replace("\r\n", "\n")
            for match in re.finditer(r"(?ms)^--\w+-B--\n(.*?)^--\w+-[A-Z]--", text):
                request = raw_request(match[1])
                if request is not None:
                    yield _row("modsec30", name.partition("/")[0], "attack", request)


def _new_sites() -> Iterator[LabelledRequest]:
    """Requests of real people on sites that neither training nor an earlier test used."""
    used = {row.group for test in ("final", "final_2") for row in _sample(test, "openappsec")}
    return (row for row in sites(sealed=True, each=2) if row.group not in used)


def _sample(test: str, source: str) -> list[LabelledRequest]:
    path = get_paths().bench_v2_root.resolve() / "web_general" / test / "samples"
    with (path / f"{source}.jsonl").open(encoding="utf-8") as handle:
        return [LabelledRequest.model_validate_json(line) for line in handle]


SEALED: Mapping[str, Callable[[], Iterator[LabelledRequest]]] = {
    "puyang": _puyang,
    "secureai": _secureai,
    "vyykaaa": _vyykaaa,
    "wafbench": _wafbench,
    "modsec30": _modsec30,  # attacks only
    "openappsec": _new_sites,  # harmless requests only
}
MAIN = ("puyang", "secureai", "vyykaaa")  # these make the main number


_OPENED_CAP = 2500


def opened() -> list[LabelledRequest]:
    """The sources of the first two tests: a test opens them, so later rounds learn from them. The
    rewritten attacks count as one source with the ones they come from."""
    found = []
    for name, read in {**FIRST, **SECOND}.items():
        rows = [row for row in fresh(read(), set()) if row.source == name]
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
