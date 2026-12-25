"""Public sources of labelled web requests, brought into one form (ARCHITECTURE §17.13).

``LEARNING`` sources may be read at any time. ``SEALED`` ones are read by the final test only, once
the model, prompts and rules are committed (reports/final/general/PLAN.md).

The files are untrusted data: they are parsed, never run, and no message repeats their text.
"""

from __future__ import annotations

import csv
import io
import json
import random
import re
import zipfile
from collections import defaultdict
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import quote_plus

import yaml

from warden.datasets import Fetch, fetch_pinned, http_fetch
from warden.eval.bench_v2.context import bench_context
from warden.eval.bench_v2.freeze import load_manifest
from warden.eval.bench_v2.sources import load_bench_config
from warden.eval.new_data import is_sealed, looks_odd, raw_root
from warden.ml.training_data import load_split
from warden.models.bench_v2 import ArchiveSource, BinaryLabel
from warden.models.web_request import WebRequest
from warden.models.web_sources import LabelledRequest, WebArchive, WebArchives
from warden.paths import get_paths
from warden.web.values import request_of

SEED = 7
_HOST = re.compile(r"^https?://[^/]+")
_RAW_REQUEST = re.compile(r"(?m)^(?=(?:GET|POST|PUT) http)")


class SourceError(ValueError):
    """A source is missing or not in the form expected. The message holds no request text."""


def archives() -> tuple[WebArchive, ...]:
    """The pinned downloads of ``config/web_sources.yaml``."""
    text = (get_paths().config / "web_sources.yaml").read_text(encoding="utf-8")
    return WebArchives.model_validate(yaml.safe_load(text)).archives


def _pinned() -> Iterator[tuple[Path, WebArchive | ArchiveSource]]:
    """Every file training needs and where it belongs: the web sources and SecAlertBench."""
    for archive in archives():
        yield raw_root() / archive.local, archive
    paths = get_paths()
    for bench in load_bench_config(paths.config / "bench_v2.yaml").archives:
        if bench.name == "secalertbench":
            yield paths.raw / bench.local, bench


def fetch_archives(fetch: Fetch = http_fetch) -> Iterator[tuple[str, str]]:
    """Download what is missing. Yields each name with "present" or "downloaded"."""
    for path, archive in _pinned():
        status = fetch_pinned(
            archive.url, path, sha256=archive.sha256, size_bytes=archive.size_bytes, fetch=fetch
        )
        yield archive.name, status


def check_ready() -> None:
    """Raises ``SourceError`` with the command to run when a learning source is not there yet."""
    missing = [archive.name for path, archive in _pinned() if not path.is_file()]
    if missing:
        raise SourceError(f"not downloaded: {', '.join(missing)}; run: warden web download")
    if not (get_paths().bench_v2_root / "real_alerts" / "bench" / "manifest.json").is_file():
        raise SourceError(
            "SecAlertBench is not prepared; run warden bench init, extract, ingest and freeze, "
            "each with --suite real_alerts"
        )


def clean(text: object) -> str:
    return str(text).encode("utf-8", "replace").decode("utf-8")


def make_request(
    method: object, url: object, headers: Iterable[tuple[object, object]], body: object
) -> WebRequest:
    path = _HOST.sub("", clean(url))
    return WebRequest(
        method=clean(method).upper(),
        url=path if path.startswith("/") else "/" + path,
        headers=tuple((clean(name), clean(value)) for name, value in headers),
        body=clean(body or ""),
    )


def header_lines(text: str) -> list[tuple[str, str]]:
    found = []
    for line in text.splitlines():
        name, colon, value = line.partition(":")
        if colon and name.strip():
            found.append((name.strip(), value.strip()))
    return found


def raw_request(text: str) -> WebRequest | None:
    """One request as sent over the wire."""
    head, _, body = text.replace("\r\n", "\n").partition("\n\n")
    first, _, headers = head.partition("\n")
    words = first.split(" ")
    if len(words) < 2:
        return None
    url = " ".join(words[1:-1]) if words[-1].startswith("HTTP/") and len(words) > 2 else words[1]
    return make_request(words[0], url, header_lines(headers), body.strip("\n"))


def open_archive(folder: str) -> zipfile.ZipFile:
    found = sorted((raw_root() / folder).glob("*.zip"))
    if len(found) != 1:
        raise SourceError(f"{folder}: one archive expected")
    return zipfile.ZipFile(found[0])


def _member(archive: zipfile.ZipFile, name: str) -> bytes:
    return archive.read(archive.namelist()[0].split("/")[0] + "/" + name)


def json_request(row: Mapping[str, Any]) -> WebRequest:
    return make_request(
        row["method"], row["url"], (row.get("headers") or {}).items(), row.get("data")
    )


def sites(*, sealed: bool, each: int) -> Iterator[LabelledRequest]:
    """open-appsec: requests recorded while people used real sites, half of them odd-looking."""
    rng = random.Random(SEED)  # noqa: S311
    with zipfile.ZipFile(raw_root() / "openappsec" / "legitimate.zip") as archive:
        for member in sorted(name for name in archive.namelist() if name.endswith(".json")):
            site = Path(member).stem
            if is_sealed(site) != sealed:
                continue
            rows = json.loads(archive.read(member).decode("utf-8", "replace"))
            rng.shuffle(rows)
            for odd in (True, False):
                alike = (
                    row
                    for row in rows
                    if looks_odd(str(row["url"]), str(row.get("data") or "")) == odd
                )
                for row, _ in zip(alike, range(each), strict=False):
                    yield LabelledRequest(
                        source="openappsec",
                        group=f"site/{site}",
                        kind="odd" if odd else "plain",
                        label="benign",
                        request=json_request(row),
                    )


def _openappsec() -> Iterator[LabelledRequest]:
    rng = random.Random(SEED)  # noqa: S311
    with zipfile.ZipFile(raw_root() / "openappsec" / "malicious.zip") as archive:
        for member in sorted(archive.namelist()):
            rows = json.loads(archive.read(member))
            kind = Path(member).stem
            for row in rng.sample(rows, min(400, len(rows))):
                yield LabelledRequest(
                    source="openappsec",
                    group=f"list/{kind}",
                    kind=kind,
                    label="attack",
                    request=json_request(row),
                )
    yield from sites(sealed=False, each=12)


def _github() -> Iterator[LabelledRequest]:
    """SecAlertBench, `dev` and `calibration` only."""
    with bench_context("real_alerts") as ctx:
        manifest = load_manifest(ctx.paths.data / "bench" / "manifest.json")
        for split in ("dev", "calibration"):
            data = load_split(ctx, manifest, split)
            for alert, label, group in zip(data.alerts, data.labels, data.groups, strict=True):
                request = request_of(data.events[alert.alert_id][0])
                if request is not None:
                    yield LabelledRequest(
                        source="github",
                        group=group,
                        kind=split,
                        label="attack" if label == "attack" else "benign",
                        request=request,
                    )


def _csic() -> Iterator[LabelledRequest]:
    """Ordinary traffic only: most "anomalous" requests are typing errors, not attacks."""
    with open_archive("csic2010") as archive:
        name = "OriginalDataSets/csic_2010/normalTrafficTraining.txt"
        text = _member(archive, name).decode("latin1")
    found = [r for part in _RAW_REQUEST.split(text) if (r := raw_request(part)) is not None]
    for request in random.Random(SEED).sample(found, 2500):  # noqa: S311
        yield LabelledRequest(
            source="csic", group=request.url.partition("?")[0], label="benign", request=request
        )


def _ecml() -> Iterator[LabelledRequest]:
    by_label: dict[BinaryLabel, list[LabelledRequest]] = {"attack": [], "benign": []}
    with open_archive("csic2010") as archive:
        for part in ("train", "test"):
            name = f"OriginalDataSets/ecml_pkdd/dataset_ecml_pkdd_train_test/xml_{part}.txt"
            text = _member(archive, name).decode("latin1").replace("\r", "")
            for match in re.finditer(
                r"(?s)Start - Id: \d+\nclass: ([^\n]+)\n(.*?)\nEnd - Id", text
            ):
                request, kind = raw_request(match[2]), match[1].strip()
                if request is None:
                    continue
                if request.body.strip() == "null":
                    request = request.model_copy(update={"body": ""})
                label: BinaryLabel = "benign" if kind == "Valid" else "attack"
                by_label[label].append(
                    LabelledRequest(
                        source="ecml", group=kind, kind=kind, label=label, request=request
                    )
                )
    rng = random.Random(SEED)  # noqa: S311
    for rows in by_label.values():
        yield from rng.sample(rows, 2500)


def _query(values: Mapping[str, Any]) -> str:
    return "&".join(f"{quote_plus(str(k))}={quote_plus(str(v))}" for k, v in values.items())


def _vulnapps() -> Iterator[LabelledRequest]:
    """Probes and ordinary requests sent to twelve deliberately weak applications."""
    seen = set()
    with open_archive("wapred") as archive:
        for member in archive.namelist():
            if "data/raw" not in member or not member.endswith(".jsonl"):
                continue
            for line in archive.read(member).splitlines():
                try:
                    row = json.loads(line)
                except ValueError:
                    continue  # the source holds a few broken lines
                sent = row["request"]
                body = sent.get("data") or sent.get("body") or ""
                if isinstance(body, dict):
                    body = _query(body)
                url = _HOST.sub("", sent["url"])
                params = sent.get("params")
                if "?" not in url and isinstance(params, dict) and params:
                    url += "?" + _query(params)
                request = make_request(
                    sent["method"], url, (sent.get("headers") or {}).items(), body
                )
                key = (request.method, request.url, request.body)
                if key in seen:
                    continue
                seen.add(key)
                yield LabelledRequest(
                    source="vulnapps",
                    group=row["endpoint_name"],
                    kind=f"{row['label']}/{row['probe_kind']}",
                    label="benign" if row["probe_kind"] == "benign" else "attack",
                    request=request,
                )


def in_parameter(rng: random.Random, text: str) -> WebRequest:
    """A bare payload placed where an application would take it."""
    name = rng.choice(["q", "id", "name", "search", "page", "file", "comment", "url"])
    pair = f"{name}={quote_plus(text, errors='replace')}"
    if rng.random() < 0.6:
        path = rng.choice(["index.php", "search", "api/items", "view"])
        return make_request("GET", f"/{path}?{pair}", (), "")
    path = rng.choice(["login", "form", "api/save"])
    headers = [("Content-Type", "application/x-www-form-urlencoded")]
    return make_request("POST", f"/{path}", headers, pair)


def _payloads() -> Iterator[LabelledRequest]:
    """HttpParamsDataset and the GoTestWAF test cases."""
    rng = random.Random(SEED)  # noqa: S311
    lists: dict[tuple[str, BinaryLabel], list[str]] = defaultdict(list)
    with open_archive("httpparams") as archive:
        text = _member(archive, "payload_full.csv").decode("utf-8", "replace")
    for row in csv.DictReader(io.StringIO(text)):
        label: BinaryLabel = "benign" if row["label"] == "norm" else "attack"
        lists[f"params/{row['attack_type']}", label].append(row["payload"])
    with open_archive("gotestwaf") as archive:
        for member in archive.namelist():
            # The large files repeat the small ones behind padding.
            if "/testcases/" not in member or re.search(r"\d{2,3}kb|/$", member):
                continue
            try:
                cases = yaml.safe_load(archive.read(member))["payload"]
            except yaml.YAMLError:
                continue  # two files use escapes that YAML does not have
            label = "benign" if "false-pos" in member else "attack"
            lists[f"gotestwaf/{Path(member).stem}", label] += [
                str(case) for case in cases if isinstance(case, str | int)
            ]
    for (kind, label), texts in sorted(lists.items()):
        for payload in rng.sample(texts, min(2000 if label == "benign" else 700, len(texts))):
            yield LabelledRequest(
                source="payloads",
                group=kind,
                kind=kind,
                label=label,
                request=in_parameter(rng, payload[:20_000]),
            )


LEARNING: Mapping[str, Callable[[], Iterator[LabelledRequest]]] = {
    "github": _github,
    "openappsec": _openappsec,
    "csic": _csic,
    "ecml": _ecml,
    "vulnapps": _vulnapps,
    "payloads": _payloads,
}


def sample(rows: Sequence[LabelledRequest], per_label: int, *, seed: int) -> list[LabelledRequest]:
    """``per_label`` attacks and harmless requests, spread evenly over the groups."""
    chosen: list[LabelledRequest] = []
    for label in ("attack", "benign"):
        rng = random.Random(f"{seed}/{label}")  # noqa: S311
        groups: dict[str, list[LabelledRequest]] = defaultdict(list)
        for row in rows:
            if row.label == label:
                groups[row.group].append(row)
        for own in groups.values():
            rng.shuffle(own)
        names = sorted(groups)
        rng.shuffle(names)
        found: list[LabelledRequest] = []
        while len(found) < per_label and any(groups.values()):
            for name in names:
                if groups[name] and len(found) < per_label:
                    found.append(groups[name].pop())
        chosen += found
    random.Random(seed).shuffle(chosen)  # noqa: S311
    return chosen
