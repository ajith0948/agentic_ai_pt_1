"""Learning material for the host layer (ARCHITECTURE §17.14, reports/final/hosts/PLAN.md).

``collect`` turns recordings that may be studied into rows: the events behind every alert our rules
raise, and for harmless computers also a sample of all their events. ``training`` reads the rows
back. Everything is written below ``data/shadow/hosts``. The recordings are untrusted: a name inside
an archive never becomes a path, and no label or file name reaches a model.
"""

from __future__ import annotations

import gzip
import json
import random
import re
import sqlite3
import zipfile
from collections import defaultdict
from collections.abc import Callable, Iterable, Iterator, Sequence
from concurrent.futures import ProcessPoolExecutor
from contextlib import closing
from dataclasses import dataclass, replace
from functools import cache
from itertools import batched
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape, quoteattr

from warden.agents.host_reader import UnreadableEvents
from warden.detection.sigma_runner import load_rules
from warden.eval import new_data
from warden.eval.bench_v2.build import rule_channels
from warden.hosts.event_model import TrainingEvent, distinct
from warden.hosts.expert_signs import ExpertSigns
from warden.hosts.installed import expert_signs
from warden.ingest.event_store import EventStore
from warden.ingest.loaders.evtx_loader import record_from_xml
from warden.ingest.normalize import normalise_records
from warden.ingest.provenance import load_provenance
from warden.ingest.records import RawRecord
from warden.models.alerts import Alert
from warden.models.bench_v2 import BinaryLabel
from warden.models.events import NormalizedEvent
from warden.models.host_learning import HostRow
from warden.paths import get_paths

ATTACKS = ("splunk", "otrf")  # built here from the downloaded files
# Whole recordings of a computer under attack, its routine work included: of these only the events
# that a public expert rule finds hostile are learned from.
_MIXED = ("otrf",)
SOURCES = (*ATTACKS, "botsv1", "atomic", "mitre", "office", "sigma", "win10", "win7", "win2022")
# Computers that the publisher's two attacks touched: not harmless.
_BOTS_ATTACKED = ("we8105desk", "we1149srv", "we9041srv")
_BENCH = {
    "evtx-baseline-win10-client": "win10",
    "evtx-baseline-win7-x86": "win7",
    "evtx-baseline-win2022-ad": "win2022",
    "sigma-regression-data": "sigma",
}
_EVENT = re.compile(r"<Event\b.*?</Event>", re.S)
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
_META = {
    "EventID", "Channel", "Hostname", "Computer", "@timestamp", "TimeCreated", "EventTime",
    "Message", "tags", "host", "port", "SourceName", "@version", "Keywords", "Version", "Level",
    "Task",
}  # fmt: skip
_MAX_MEMBER = 300_000_000
_TRIGGERS = 40  # events of an alert that are looked at
_PER_KIND = 400  # events per computer and kind of event
_BATCH = 5000
_ITEMS = 500
_WORKERS = 4


class HostLearningError(RuntimeError):
    """An input is missing or not as expected. Never quotes a log."""


def root() -> Path:
    return get_paths().shadow_dir / "hosts" / "rows"


def event_xml(channel: str, code: object, ts: str, host: str, data: dict[str, Any]) -> str:
    """Flat fields as the event XML Windows writes."""
    values = "".join(
        f"<Data Name={quoteattr(str(name))}>{escape(_CONTROL.sub(' ', str(value)))}</Data>"
        for name, value in data.items()
        if isinstance(value, (str, int, float))
    )
    return (
        f'<Event xmlns="{new_data._NS}"><System><EventID>{escape(str(code))}</EventID>'
        f"<TimeCreated SystemTime={quoteattr(ts)}></TimeCreated>"
        f"<Channel>{escape(channel)}</Channel><Computer>{escape(host)}</Computer></System>"
        f"<EventData>{values}</EventData></Event>"
    )


@cache
def channels() -> frozenset[str]:
    return rule_channels(load_rules(get_paths().config / "sigma"))


def _splunk(path: Path, name: str) -> Iterator[RawRecord]:
    for number, found in enumerate(_EVENT.finditer(path.read_text("utf-8", "replace"))):
        try:
            yield record_from_xml(number, found[0], name)
        except (ValueError, KeyError, SyntaxError):
            continue


def _otrf(path: Path, name: str) -> Iterator[RawRecord]:
    number = 0
    with zipfile.ZipFile(path) as archive:
        for member in archive.infolist():
            if member.file_size > _MAX_MEMBER:
                continue
            with archive.open(member) as handle:
                for line in handle:
                    number += 1
                    try:
                        row = json.loads(line)
                        if row.get("Channel") not in channels():
                            continue
                        data = {k: v for k, v in row.items() if k not in _META}
                        ts = str(row.get("@timestamp") or row["TimeCreated"])
                        host = str(row.get("Hostname") or "host")
                        text = event_xml(row["Channel"], row["EventID"], ts, host, data)
                        yield record_from_xml(number, text, name)
                    except (ValueError, KeyError, AttributeError, SyntaxError):
                        continue


def _botsv1(path: Path, name: str) -> Iterator[RawRecord]:
    """Harmless computers only. Of the network and library events, nearly all, one in ten."""
    with gzip.open(path, "rt", encoding="utf-8", errors="replace") as handle:
        for number, line in enumerate(handle):
            if number % 10 and ("<EventID>3<" in line or "<EventID>7<" in line):
                continue
            try:
                raw = str(json.loads(line)["result"]["_raw"])
                record = record_from_xml(number, raw, name)
            except (ValueError, KeyError, TypeError, SyntaxError):
                continue
            if record.host.split(".")[0].lower() not in _BOTS_ATTACKED:
                yield record


_READERS: dict[str, Callable[[Path, str], Iterator[RawRecord]]] = {
    "splunk": _splunk,
    "otrf": _otrf,
    "botsv1": _botsv1,
}


def _wanted(source: str, path: Path, name: str) -> Iterator[RawRecord]:
    return (r for r in _READERS[source](path, name) if r.channel in channels())


def _records(job: tuple[str, Path, str]) -> list[RawRecord]:
    try:
        return list(_wanted(*job))
    except (OSError, zipfile.BadZipFile):
        return []


def _store(source: str) -> EventStore:
    """The events of a downloaded source. Every file of an attack source is its own computer."""
    folder = root().parent / "stores" / source
    path = folder / "warden.sqlite"
    if (folder / "done").exists():
        return EventStore(path)
    raw = new_data.raw_root() / source
    files = sorted(p for p in raw.iterdir() if p.is_file()) if raw.is_dir() else []
    if not files:
        raise HostLearningError(f"{source} is not downloaded")
    folder.mkdir(parents=True, exist_ok=True)
    path.unlink(missing_ok=True)
    store = EventStore(path)
    provenance = load_provenance(get_paths().config / "field_provenance.yaml")
    jobs = [(source, file, f"{source}-{n:05d}") for n, file in enumerate(files)]

    def keep(name: str, records: Iterable[RawRecord]) -> None:
        for batch in batched(records, _BATCH):
            hashes = {name: "0" * 64}
            store.insert_events(normalise_records(batch, config=provenance, source_sha256=hashes))

    if len(jobs) == 1:  # one large file: never all of it in memory
        keep(jobs[0][2], _wanted(*jobs[0]))
    else:
        with ProcessPoolExecutor(_WORKERS) as pool:
            for (_, _, name), records in zip(jobs, pool.map(_records, jobs), strict=True):
                keep(name, (replace(r, host=f"{r.host}-{name}") for r in records))
    (folder / "done").touch()
    return store


@dataclass(frozen=True)
class _Item:
    """The events that belong together, and what is known about them."""

    ids: Sequence[str]
    source: str
    group: str
    label: BinaryLabel
    alert_id: str | None


def _rows(store: EventStore, signs: ExpertSigns, items: Iterable[_Item]) -> Iterator[HostRow]:
    """The distinct events of every item. The rules run on many events at once: that is faster."""
    for batch in batched(items, _ITEMS):
        wanted = list(dict.fromkeys(i for item in batch for i in item.ids))
        events = {event.event_id: event for event in store.normalized_events(wanted)}
        shown: list[tuple[_Item, str, tuple[tuple[str, str], ...]]] = []
        behind: list[NormalizedEvent] = []
        for item in batch:
            try:
                parts, own = distinct([events[i] for i in item.ids])
            except UnreadableEvents:
                continue
            shown += [(item, heading, fields) for heading, fields in parts.shown]
            behind += own
        for (item, heading, fields), rules in zip(shown, signs.matches(behind), strict=True):
            yield HostRow(
                source=item.source,
                group=item.group,
                alert_id=item.alert_id,
                label=item.label,
                heading=heading,
                fields=fields,
                rules=tuple(rule.rule_id for rule in rules),
            )


def _alert_rows(
    store: EventStore,
    signs: ExpertSigns,
    alerts: Sequence[tuple[Alert, str, BinaryLabel]],
) -> Iterator[HostRow]:
    yield from _rows(
        store,
        signs,
        (
            _Item(
                ids=alert.trigger_event_ids[:_TRIGGERS],
                source=source,
                group=alert.rule_title,
                label=label,
                alert_id=alert.alert_id,
            )
            for alert, source, label in alerts
        ),
    )


def _event_rows(
    store: EventStore, signs: ExpertSigns, source: str, like: str = "%"
) -> Iterator[HostRow]:
    """At most ``_PER_KIND`` events of every kind and computer, chosen by a seed, each once."""
    kinds: dict[tuple[str, str, str], list[str]] = defaultdict(list)
    seen: dict[tuple[str, str, str], int] = defaultdict(int)
    rng = random.Random(source)  # noqa: S311
    with store.connect() as db:
        found = db.execute(
            "SELECT event_id, channel, event_code, host FROM events WHERE source_file LIKE ?"
            " ORDER BY event_id",
            (like,),
        )
        for event_id, channel, code, host in found:
            key = (channel or "", code or "", host)
            seen[key] += 1
            if len(kinds[key]) < _PER_KIND:
                kinds[key].append(event_id)
            elif (place := rng.randrange(seen[key])) < _PER_KIND:
                kinds[key][place] = event_id
    items = (
        _Item([event_id], source, f"{channel} {code}", "benign", None)
        for (channel, code, _), ids in sorted(kinds.items())
        for event_id in ids
    )
    known: set[tuple[str, tuple[tuple[str, str], ...]]] = set()
    for row in _rows(store, signs, items):
        if (row.heading, row.fields) not in known:
            known.add((row.heading, row.fields))
            yield row


def _old_windows(part: str) -> tuple[EventStore, list[tuple[Alert, str, BinaryLabel]]]:
    """Opened alerts of the test on new recordings (§17.12)."""
    path = new_data.work_root() / "windows_new" / part / "warden.sqlite"
    if not path.is_file():
        raise HostLearningError("run `warden bench` for windows_new first")
    rows = [
        (row.alert, "office" if part == "office" else row.recording.split("/")[0], row.label)
        for row in new_data._read_alerts("windows_new")
        if row.part == part
    ]
    return EventStore(path), rows


def _old_bench() -> tuple[EventStore, list[tuple[Alert, str, BinaryLabel]]]:
    """The development and calibration alerts of the `windows` suite, never its test part."""
    base = get_paths().bench_v2_root / "windows"
    manifest = json.loads((base / "bench" / "manifest.json").read_text("utf-8"))
    wanted = {i["alert_id"]: i for i in manifest["items"] if i["split"] != "test"}
    path = base / "warden.sqlite"
    uri = f"file:{path.resolve().as_posix()}?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as db:
        payloads = [p for a, p in db.execute("SELECT alert_id, payload FROM alerts") if a in wanted]
    rows = []
    for payload in payloads:
        alert = Alert.model_validate_json(payload)
        item = wanted[alert.alert_id]
        rows.append((alert, _BENCH[item["group"].split("/")[0]], item["label"]))
    return EventStore(path), rows


def _collected(part: str, signs: ExpertSigns) -> Iterator[HostRow]:
    if part in _READERS:
        store = _store(part)
        label: BinaryLabel = "attack" if part in ATTACKS else "benign"
        alerts = [(alert, part, label) for alert in new_data._alerts(store)]
        yield from _alert_rows(store, signs, alerts)
        if label == "benign":
            yield from _event_rows(store, signs, part)
    elif part == "bench":
        store, alerts = _old_bench()
        yield from _alert_rows(store, signs, alerts)
        for name, source in _BENCH.items():
            if source != "sigma":
                yield from _event_rows(store, signs, source, like=f"{name}/%")
    else:
        store, alerts = _old_windows(part)
        yield from _alert_rows(store, signs, alerts)
        if part == "office":
            yield from _event_rows(store, signs, "office")


PARTS = ("splunk", "otrf", "botsv1", "attack", "office", "bench")


def collect(part: str) -> int:
    """Write the rows of one part and return how many there are."""
    if part not in PARTS:
        raise HostLearningError(f"unknown part: {part}")
    target = root() / f"{part}.jsonl"
    target.parent.mkdir(parents=True, exist_ok=True)
    partial = target.with_suffix(".partial")
    count = 0
    with partial.open("w", encoding="utf-8", newline="\n") as out:
        for row in _collected(part, expert_signs()):
            out.write(row.model_dump_json() + "\n")
            count += 1
    partial.replace(target)
    return count


def rows() -> list[HostRow]:
    found: list[HostRow] = []
    for part in PARTS:
        path = root() / f"{part}.jsonl"
        if not path.is_file():
            raise HostLearningError(f"{part} is not collected")
        with path.open(encoding="utf-8") as handle:
            found += [HostRow.model_validate_json(line) for line in handle]
    return found


def training(found: Sequence[HostRow], signs: ExpertSigns) -> list[TrainingEvent]:
    by_id = {rule.rule_id: rule for rule in signs.rules}
    return [
        TrainingEvent(
            shown=(row.heading, row.fields),
            rules=tuple(by_id[i] for i in row.rules if i in by_id),
            attack=row.label == "attack",
            source=row.source,
            group=row.group,
            alert=row.alert_id is not None,
        )
        for row in found
    ]


def learnable(events: Sequence[TrainingEvent]) -> list[TrainingEvent]:
    """What a model is fitted on: of the mixed recordings only the events a rule finds hostile."""
    return [event for event in events if event.source not in _MIXED or event.rules]
