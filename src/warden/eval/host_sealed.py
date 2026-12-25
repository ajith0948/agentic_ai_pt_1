"""The sealed Windows and server recordings (ARCHITECTURE §17.14, reports/final/hosts/PLAN.md).

``host_general.build_sealed`` is the only caller and refuses to run when anything that decides an
answer has changed since the freeze. The files are untrusted data: they are parsed, never run, and
no message repeats their text.

Every reader returns alerts of our own rules with the publisher's label. Each part has its own event
store below ``data/shadow/hosts/sealed``.
"""

from __future__ import annotations

import csv
import gzip
import json
import re
import sqlite3
import tarfile
from collections.abc import Callable, Iterator
from contextlib import closing
from itertools import batched, groupby
from pathlib import Path
from typing import IO, Literal

from warden.eval import new_data, shadow
from warden.eval.host_learning import channels, event_xml
from warden.ingest.event_store import EventStore
from warden.ingest.loaders.apache_loader import iter_apache_batches
from warden.ingest.loaders.evtx_loader import record_from_xml
from warden.ingest.loaders.ssh_loader import iter_ssh_batches
from warden.ingest.normalize import normalise_records
from warden.ingest.provenance import load_provenance
from warden.ingest.records import RawRecord
from warden.models.alerts import Alert
from warden.models.bench_v2 import BinaryLabel
from warden.models.new_data import NewAlert
from warden.paths import get_paths

HostSuite = Literal["windows", "servers"]
TESTBEDS = ("wardbeck", "wheeler", "wilson")
_EVENT = re.compile(r"<Event\b.*?</Event>", re.S)
_SYSMON_FILE = re.compile(r"(?:^|/)data/(benign|attack)/(h[12])/sysmon/([^/]+)\.xml$")
_SCENARIO = re.compile(r"(?<![a-z0-9])([ms][1-6])(?![0-9])")
_LINE_ENDS = re.compile(r"[\r\n\x0b\x0c\x1c-\x1e\x85\u2028\u2029]")
_CHUNK = 1 << 24
_BATCH = 5000
_SYSMON = "Microsoft-Windows-Sysmon/Operational"


class SealedError(RuntimeError):
    """A sealed source is missing or not as its publisher describes it. Never quotes a log."""


def folder() -> Path:
    return get_paths().shadow_dir / "hosts" / "sealed"


def _new_store(name: str) -> EventStore:
    target = folder() / name
    target.mkdir(parents=True, exist_ok=True)
    path = target / "warden.sqlite"
    path.unlink(missing_ok=True)
    return EventStore(path)


def _insert(store: EventStore, records: Iterator[RawRecord]) -> None:
    provenance = load_provenance(get_paths().config / "field_provenance.yaml")
    for batch in batched(records, _BATCH):
        hashes = {record.source_file: "0" * 64 for record in batch}
        store.insert_events(normalise_records(batch, config=provenance, source_sha256=hashes))


# --- ATLASv2 --------------------------------------------------------------------------------


def _xml_events(handle: IO[bytes]) -> Iterator[str]:
    """The events of one exported file, a piece at a time: some files are larger than memory."""
    start = handle.read(4)
    encoding = "utf-16-le" if start[:2] == b"\xff\xfe" else "utf-8"
    held, text = start, ""
    while True:
        block = handle.read(_CHUNK)
        held += block
        whole = len(held) - (len(held) % 2 if encoding == "utf-16-le" else 0)
        text += held[:whole].decode(encoding, "replace")
        held = held[whole:]
        end = 0
        for found in _EVENT.finditer(text):
            yield found[0]
            end = found.end()
        text = text[end:]
        if not block:
            return


def attacked_processes(directory: Path) -> dict[tuple[str, str], dict[int, str]]:
    """``(computer, scenario)`` to the process ids the publisher labels, with their label."""
    found: dict[tuple[str, str], dict[int, str]] = {}
    for path in sorted(directory.glob("*.labels")):
        host, _, scenario = path.stem.partition("-")
        with path.open(encoding="utf-8") as handle:
            rows = csv.DictReader(handle, skipinitialspace=True)
            found[host, scenario] = {
                int(float(row["process_id"])): row["label"].strip().lower() for row in rows
            }
    if not found:
        raise SealedError("no ATLASv2 labels")
    return found


def _process(record: RawRecord) -> int | None:
    for name in ("ProcessId", "SourceProcessId"):
        field = record.fields.get(f"EventData.{name}")
        if field is not None and field.value.isdigit():
            return int(field.value)
    return None


def label_by_events(marks: list[str]) -> BinaryLabel | None:
    """An alert is an attack if one trigger event is; None if one is only "contaminated"."""
    if "attack" in marks or "malicious" in marks:
        return "attack"
    return "benign" if all(mark in ("", "benign") for mark in marks) else None


def _atlasv2() -> list[NewAlert]:
    raw = new_data.raw_root() / "sealed4_atlasv2"
    labels = attacked_processes(raw / "labels")
    store = _new_store("atlasv2")
    marks: dict[str, str] = {}
    recording: dict[str, str] = {}
    files = 0

    def records(handle: IO[bytes], name: str, host: str, scenario: str) -> Iterator[RawRecord]:
        own = labels.get((host, scenario), {})
        for number, text in enumerate(_xml_events(handle)):
            try:
                record = record_from_xml(number, text, name)
            except (ValueError, KeyError, SyntaxError):
                continue
            if record.channel not in channels():
                continue
            process = _process(record)
            if process in own:
                marks[record.event_id] = own[process]
            yield record

    with tarfile.open(raw / "atlasv2.tar.gz", "r|gz") as archive:
        for member in archive:
            match = _SYSMON_FILE.search(member.name)
            handle = archive.extractfile(member) if match and member.isfile() else None
            if match is None or handle is None:
                continue
            files += 1
            part, host, stem = match.groups()
            scenario = _SCENARIO.search(stem.lower())
            if part == "attack" and (scenario is None or (host, scenario[1]) not in labels):
                raise SealedError("an ATLASv2 attack file without labels")
            name = f"atlasv2-{files:03d}"
            recording[name] = f"{host}/{scenario[1] if part == 'attack' and scenario else 'work'}"
            _insert(store, records(handle, name, host, recording[name].split("/")[1]))
    if not files:
        raise SealedError("no ATLASv2 Sysmon files")
    return _labelled(
        store,
        "atlasv2",
        lambda alert: label_by_events([marks.get(i, "") for i in alert.trigger_event_ids]),
        recording,
    )


def _labelled(
    store: EventStore,
    part: str,
    label: Callable[[Alert], BinaryLabel | None],
    recording: dict[str, str],
) -> list[NewAlert]:
    found = []
    for alert in new_data._alerts(store):
        [first, *_] = store.normalized_events(alert.trigger_event_ids[:1])
        own = label(alert)
        if own is not None:
            found.append(
                NewAlert(
                    part=part,
                    recording=recording[first.source_file],
                    group=f"{part}/{alert.rule_title}",
                    label=own,
                    alert=alert,
                )
            )
    return found


# --- COMISET, the student network -----------------------------------------------------------


def message_fields(message: str) -> dict[str, str]:
    """The ``Name: value`` lines of a Sysmon message, as Windows shows it."""
    found = {}
    for line in message.splitlines()[1:]:
        name, colon, value = line.partition(":")
        if colon and re.fullmatch(r"[A-Za-z0-9]{1,40}", name.strip()):
            found[name.strip()] = value.strip()
    return found


def _comiset_records(path: Path) -> Iterator[RawRecord]:
    with gzip.open(path, "rt", encoding="utf-8", errors="replace") as handle:
        for number, line in enumerate(handle):
            try:
                row = json.loads(line.strip().strip(",[]"))["_source"]
                data = message_fields(str(row["event_original_message"]))
                ts = str(row["@timestamp"])
                yield record_from_xml(
                    number,
                    event_xml(_SYSMON, row["event_id"], ts, str(row["host_name"]), data),
                    "comiset",
                )
            except (ValueError, KeyError, TypeError, SyntaxError):
                continue


def _comiset() -> list[NewAlert]:
    store = _new_store("comiset")
    _insert(store, _comiset_records(_comiset_path()))
    return _labelled(store, "comiset", lambda _: "benign", {"comiset": "students"})


def _comiset_path() -> Path:
    return new_data.raw_root() / "sealed4_comiset" / "real_first_part.jsonl.gz"


# --- the sealed half of the two attack collections ------------------------------------------


def _techniques() -> list[NewAlert]:
    target = folder() / "techniques"
    files = new_data._attack_files(new_data.raw_root(), target / "extracted", sealed=True)
    with shadow.data_dir(target):
        found = new_data._windows("techniques", files, "attack")
    return [
        row.model_copy(update={"group": f"{row.recording.split('/')[0]}/{row.group}"})
        for row in found
    ]


# --- servers --------------------------------------------------------------------------------


def _testbed(name: str) -> list[NewAlert]:
    testbeds = new_data.raw_root() / "sealed4_ait"
    target = folder() / name
    target.mkdir(parents=True, exist_ok=True)
    with shadow.data_dir(target):
        return new_data._testbed(testbeds, name)


def _secgym_files(target: Path) -> list[tuple[str, int, dict[int, str]]]:
    """The publisher's lines written back as log files, one per set, kind and year, with the
    campaign of every attack line by line number. Millions of lines: none stay in memory."""
    raw = new_data.raw_root() / "sealed4_secgym"
    done = []
    for part in ("benign_v4", "campaigns_v2"):
        with closing(sqlite3.connect(f"file:{(raw / part).as_posix()}.db?mode=ro", uri=True)) as db:
            for kind, stem in (("auth_log", "auth.log"), ("web_access", "access.log")):
                rows = db.execute(
                    "SELECT timestamp, raw_line, is_malicious, campaign_id FROM events"
                    " WHERE source = ? ORDER BY substr(timestamp, 1, 4), rowid",
                    (kind,),
                )
                for year, own in groupby(rows, key=lambda row: int(str(row[0])[:4])):
                    name = f"{part}-{year}-{stem}"
                    attacks: dict[int, str] = {}
                    with (target / name).open("w", encoding="utf-8", newline="\n") as out:
                        for number, (_, text, attack, campaign) in enumerate(own, 1):
                            if attack:
                                attacks[number] = str(campaign)
                            out.write(_LINE_ENDS.sub(" ", str(text)) + "\n")
                    done.append((name, year, attacks))
    if not done:
        raise SealedError("Security-Gym holds no lines")
    return done


def _secgym() -> list[NewAlert]:
    store = _new_store("secgym")
    target = folder() / "secgym"
    provenance = load_provenance(get_paths().config / "field_provenance.yaml")
    campaigns: dict[str, str] = {}
    for name, year, attacks in _secgym_files(target):
        path = target / name
        host = name.partition("_")[0]  # the two sets are different computers: never one alert
        batches = (
            iter_apache_batches(path, host=host)
            if name.endswith("access.log")
            else iter_ssh_batches(path, year=year, host=host)
        )
        for batch in batches:
            store.insert_events(
                normalise_records(batch.records, config=provenance, source_sha256={name: "0" * 64})
            )
            campaigns |= {
                record.event_id: attacks[number]
                for record, number in zip(batch.records, batch.line_numbers, strict=True)
                if number in attacks
            }
    found = []
    for alert in new_data._alerts(store):
        own = [campaigns[i] for i in alert.trigger_event_ids if i in campaigns]
        recording = own[0] if own else f"{alert.first_seen:%Y-%m}"
        found.append(
            NewAlert(
                part="secgym",
                recording=recording,
                group=f"secgym/{recording}/{alert.rule_title}",
                label="attack" if own else "benign",
                alert=alert,
            )
        )
    return found


PARTS: dict[str, tuple[HostSuite, Callable[[], list[NewAlert]]]] = {
    "atlasv2": ("windows", _atlasv2),
    "comiset": ("windows", _comiset),
    "techniques": ("windows", _techniques),
    "secgym": ("servers", _secgym),
    "wardbeck": ("servers", lambda: _testbed("wardbeck")),
    "wheeler": ("servers", lambda: _testbed("wheeler")),
    "wilson": ("servers", lambda: _testbed("wilson")),
}


def missing() -> list[str]:
    """The sealed files that are not on disk."""
    raw = new_data.raw_root()
    needed = [
        raw / "sealed4_atlasv2" / "atlasv2.tar.gz",
        raw / "sealed4_atlasv2" / "labels" / "h1-m1.labels",
        _comiset_path(),
        raw / "sealed4_secgym" / "benign_v4.db",
        raw / "sealed4_secgym" / "campaigns_v2.db",
        *(raw / "sealed4_ait" / name / "dataset.yaml" for name in TESTBEDS),
        *(raw / "sealed4_ait" / name / "labels" for name in TESTBEDS),
    ]
    return [path.relative_to(raw).as_posix() for path in needed if not path.exists()]
