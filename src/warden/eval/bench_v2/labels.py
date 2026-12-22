"""Ground-truth labels for WARDEN-Bench v2 (ARCHITECTURE §17.2, FR-BEN-01, FR-BEN-04).

A doubtful input raises; it never turns into "benign". Label and rule files are untrusted.

**AIT.** An event is an attack event when its ``(source_file, line_no)`` is listed in the label
file at the same relative path: ``labels/<host>/...`` describes ``gather/<host>/...``. The two
directories are siblings, which is how :func:`join_ait` finds each log and its last line.

**real_web: an approximation.** The dataset's rules were written against log2timeline output,
not raw lines. Here a rule matches when every pattern (lower-cased, outer ``%`` removed) is a
plain substring of the lower-cased match text. For an access-log line that text is
``http_request: <request line> from: <client> code: <status> referer: <referer>
user_agent: <agent>``; for any other line it is the raw line. A line that matches no rule is
unlabelled, which is not the same as benign: no row is written for it.
"""

from __future__ import annotations

import json
import logging
import os
import re
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Literal

import yaml

from warden.ingest.records import iter_lines
from warden.models.alerts import Alert
from warden.models.bench_v2 import EventLabel, EventLine, LabelRule

logger = logging.getLogger(__name__)

_LOG_DIR = "gather"
_QUOTED = r'"((?:[^"\\]|\\.)*)"'  # Apache writes a quote inside a value as \"
_ACCESS = re.compile(
    r"(?:(?:[^\s\":\[\]]+|\[[^\]\s]+\]):\d+ )?"  # vhost:port
    r"(\S+) \S+ \S+ \[[^\]]+\] " + _QUOTED + r" (\d{3}) \S+ " + _QUOTED + " " + _QUOTED
)


def _reject_duplicates(rows: Iterable[EventLine | EventLabel]) -> None:
    ids: set[str] = set()
    lines: set[tuple[str, int]] = set()
    for row in rows:
        key = (row.source_file, row.line_no)
        if row.event_id in ids or key in lines:
            raise ValueError(f"duplicate event: {row.event_id!r} at {key}")
        ids.add(row.event_id)
        lines.add(key)


def load_ait_labels(label_file: Path) -> dict[int, list[str]]:
    """``line_no -> attack-step names`` from one AIT label file."""
    found: dict[int, set[str]] = {}
    with label_file.open(encoding="utf-8") as handle:
        for number, text in enumerate(handle, start=1):
            row = json.loads(text)
            if not isinstance(row, dict) or not {"line", "labels"} <= row.keys() <= {
                "line",
                "labels",
                "rules",
            }:
                raise ValueError(f"{label_file.name}:{number}: not a label row")
            line, labels = row["line"], row["labels"]
            if type(line) is not int or line < 1:
                raise ValueError(f"{label_file.name}:{number}: bad line number")
            if not (
                isinstance(labels, list)
                and labels
                and all(isinstance(label, str) and label for label in labels)
            ):
                raise ValueError(f"{label_file.name}:{number}: bad labels")
            found.setdefault(line, set()).update(labels)
    if not found:
        raise ValueError(f"{label_file.name}: no labels")
    return {line: sorted(labels) for line, labels in sorted(found.items())}


def join_ait(
    event_lines: Iterable[EventLine],
    labels_root: Path,
    *,
    no_event: dict[str, int] | None = None,
) -> list[EventLabel]:
    """Label the events named by the files under ``labels_root``.

    A labelled line that produced no event (the loader skipped it) is counted per
    ``source_file`` into ``no_event`` and logged.
    """
    events = list(event_lines)
    _reject_duplicates(events)
    last_event: dict[str, int] = {}
    for event in events:
        last_event[event.source_file] = max(event.line_no, last_event.get(event.source_file, 0))

    files = sorted(path for path in labels_root.rglob("*") if path.is_file())
    if not files:
        raise ValueError(f"no label files under {labels_root}")
    wanted: dict[tuple[str, int], list[str]] = {}
    for path in files:
        source_file = f"{_LOG_DIR}/{path.relative_to(labels_root).as_posix()}"
        if source_file not in last_event:
            raise ValueError(f"label file names a log with no event lines: {source_file}")
        labels = load_ait_labels(path)
        length = sum(1 for _ in iter_lines(labels_root.parent / source_file))
        if max(labels) > length:
            raise ValueError(f"label line beyond the end of {source_file} ({length} lines)")
        if last_event[source_file] > length:
            raise ValueError(f"event line beyond the end of {source_file} ({length} lines)")
        wanted.update({(source_file, line): steps for line, steps in labels.items()})

    joined = [
        EventLabel(
            event_id=event.event_id,
            source_file=event.source_file,
            line_no=event.line_no,
            labels=wanted.pop(key),
        )
        for event in events
        if (key := (event.source_file, event.line_no)) in wanted
    ]
    for source_file, _ in wanted:  # what is left had no event
        if no_event is not None:
            no_event[source_file] = no_event.get(source_file, 0) + 1
    if wanted:
        logger.warning("%d labelled lines produced no event", len(wanted))
    return joined


def load_label_rules(path: Path) -> list[LabelRule]:
    """The rules of one real_web ground-truth file."""
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as error:
        raise ValueError(f"{path.name}: not a safe YAML file") from error
    if not isinstance(data, list) or not data:
        raise ValueError(f"{path.name}: expected a non-empty list of rules")
    return [LabelRule.model_validate(item) for item in data]


def match_text(raw: bytes) -> str:
    """The text the real_web rules are applied to (see the module docstring)."""
    line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
    access = _ACCESS.match(line)
    if access is None:
        return line
    client, request, status, referer, agent = access.groups()
    return (
        f"http_request: {request} from: {client} code: {status} "
        f"referer: {referer} user_agent: {agent}"
    )


def apply_label_rules(
    lines: Iterable[tuple[EventLine, bytes]], rules: Sequence[LabelRule]
) -> list[EventLabel]:
    """One row for each line that some rule matches; no row for the others."""
    if not rules:
        raise ValueError("no label rules")
    compiled = [
        (rule.ground_truth_label, [pattern.strip("%").lower() for pattern in rule.filter])
        for rule in rules
    ]
    events: list[EventLine] = []
    rows: list[EventLabel] = []
    for event, raw in lines:
        events.append(event)
        text = match_text(raw).lower()
        labels = {label for label, patterns in compiled if all(p in text for p in patterns)}
        if labels:
            rows.append(
                EventLabel(
                    event_id=event.event_id,
                    source_file=event.source_file,
                    line_no=event.line_no,
                    labels=sorted(labels),
                )
            )
    _reject_duplicates(events)
    return rows


def label_alert(
    alert: Alert, attack_events: Mapping[str, list[str]]
) -> tuple[Literal["attack", "benign", "ambiguous"], list[str]]:
    """FR-BEN-04. "benign" means no labelled event; real_web must read that as unlabelled."""
    if not alert.trigger_event_ids:
        raise ValueError(f"alert {alert.alert_id} has no trigger events")
    seen = [*alert.trigger_event_ids, *alert.context_event_ids]
    if any(event_id in attack_events and not attack_events[event_id] for event_id in seen):
        raise ValueError(f"alert {alert.alert_id}: a labelled event has no step names")
    triggers = [attack_events[e] for e in alert.trigger_event_ids if e in attack_events]
    if triggers:
        return "attack", sorted({step for steps in triggers for step in steps})
    if any(event_id in attack_events for event_id in alert.context_event_ids):
        return "ambiguous", []
    return "benign", []


def write_event_labels(path: Path, labels: Sequence[EventLabel]) -> None:
    """Write ``event_labels.jsonl`` whole or not at all. No labels at all is an error."""
    if not labels:
        raise ValueError("no event labels to write")
    _reject_duplicates(labels)
    path.parent.mkdir(parents=True, exist_ok=True)
    partial = path.with_name(path.name + ".partial")
    with partial.open("w", encoding="utf-8", newline="\n") as handle:
        handle.writelines(row.model_dump_json() + "\n" for row in labels)
    os.replace(partial, path)


def read_event_labels(path: Path) -> dict[str, list[str]]:
    """``event_id -> labels``. A missing, empty or doubtful file raises."""
    with path.open(encoding="utf-8") as handle:
        rows = [EventLabel.model_validate_json(line) for line in handle]
    if not rows:
        raise ValueError(f"{path.name}: no event labels")
    _reject_duplicates(rows)
    return {row.event_id: row.labels for row in rows}
