"""Run curated Sigma rules over the event store (TASKS T1.7, FR-DET-01, ADR-009).

A rule is compiled by pySigma's SQLite backend. Windows rules also go through the Sysmon and Windows
log-source pipelines, which add the Channel and EventID conditions. Other rules use the plain
backend. Before a rule runs, every field it names is added to the ``logs`` projection if missing, so
a rule on a field no event has produced yet matches nothing instead of failing.

A rule that cannot be compiled or run is reported with an ``error`` and no hits. It is never
silently counted as "no match".

A rule can match millions of events, so ``run_rules`` can hand its hits to a ``sink`` one at a time
instead of listing them.
"""

from __future__ import annotations

import copy
import sqlite3
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import cast

from sigma.backends.sqlite import sqliteBackend  # type: ignore[attr-defined]  # not re-exported
from sigma.collection import SigmaCollection
from sigma.pipelines.sysmon import sysmon_pipeline  # type: ignore[attr-defined]  # not re-exported
from sigma.pipelines.windows import windows_logsource_pipeline  # type: ignore[attr-defined]
from sigma.processing.pipeline import ProcessingPipeline
from sigma.rule import SigmaDetection, SigmaDetectionItem, SigmaRule

from warden.ingest.event_store import EventStore
from warden.models.detection import Hit, RuleResult

WHERE_PREFIX = "SELECT * FROM logs WHERE "


class RuleError(RuntimeError):
    """A rule could not be compiled to a single SQL condition."""


@dataclass(frozen=True)
class CompiledRule:
    rule_id: str
    where: str
    fields: frozenset[str]


def load_rules(root: Path) -> list[SigmaRule]:
    """Every rule under ``root``, in path order. Correlation rules are refused, not skipped."""
    rules: list[SigmaRule] = []
    for path in sorted(root.rglob("*.yml")):
        collection = SigmaCollection.from_yaml(path.read_text(encoding="utf-8"))
        for rule in collection.rules:
            if not isinstance(rule, SigmaRule):
                raise RuleError(
                    f"{path.name} holds a correlation rule, which the SQLite backend cannot run"
                )
            rules.append(rule)
    return rules


def _pipeline(rule: SigmaRule) -> ProcessingPipeline | None:
    if rule.logsource.product == "windows":
        return cast(ProcessingPipeline, sysmon_pipeline() + windows_logsource_pipeline())
    return None


def _fields(rule: SigmaRule) -> frozenset[str]:
    names: set[str] = set()

    def walk(item: object) -> None:
        if isinstance(item, SigmaDetection):
            for child in item.detection_items:
                walk(child)
        elif isinstance(item, SigmaDetectionItem) and item.field:
            names.add(item.field)

    for detection in rule.detection.detections.values():
        walk(detection)
    return frozenset(names)


def compile_rule(rule: SigmaRule) -> CompiledRule:
    pipeline = _pipeline(rule)
    backend = sqliteBackend(processing_pipeline=pipeline)  # type: ignore[no-untyped-call]
    queries = backend.convert_rule(copy.deepcopy(rule))  # type: ignore[no-untyped-call]
    if len(queries) != 1 or not queries[0].startswith(WHERE_PREFIX):
        raise RuleError(f"unexpected SQL shape for rule {rule.id}")
    applied = copy.deepcopy(rule)
    if pipeline is not None:
        pipeline.apply(applied)
    return CompiledRule(
        rule_id=str(rule.id),
        where=queries[0][len(WHERE_PREFIX) :],
        fields=_fields(applied),
    )


def _send(
    store: EventStore,
    result: RuleResult,
    where: str,
    sink: Callable[[Iterable[Hit]], int],
    keep_ids: bool,
) -> RuleResult:
    """Stream one rule's matches into ``sink``. ``result`` carries the rule's metadata."""
    event_ids: list[str] = []
    query = (
        "SELECT event_id, host, source, ts FROM events"
        f" WHERE event_id IN (SELECT event_id FROM logs WHERE {where})"
    )

    def hits(rows: sqlite3.Cursor) -> Iterator[Hit]:
        for event_id, host, source, ts in rows:
            if keep_ids:
                event_ids.append(event_id)
            yield Hit(
                rule_id=result.rule_id,
                title=result.title,
                level=result.level,
                tags=list(result.tags),
                family=result.family,
                event_id=event_id,
                host=host,
                source=source,
                ts=datetime.fromisoformat(ts),
            )

    with store.connect() as db:
        count = sink(hits(db.execute(query + (" ORDER BY event_id" if keep_ids else ""))))
    return result.model_copy(update={"hits": count, "event_ids": event_ids})


def run_rules(
    store: EventStore,
    rules: Iterable[SigmaRule],
    *,
    families: Mapping[str, str],
    sink: Callable[[Iterable[Hit]], int] | None = None,
    keep_ids: bool = True,
) -> list[RuleResult]:
    """One result per rule.

    With a ``sink``, each rule's hits go to it as they are read, and it returns how many it took.
    It must take none of them if reading fails part-way. ``keep_ids=False`` then leaves
    ``event_ids`` empty.
    """
    results: list[RuleResult] = []
    for rule in rules:
        rule_id = str(rule.id)
        base = {
            "rule_id": rule_id,
            "title": rule.title,
            "level": str(rule.level) if rule.level is not None else None,
            "family": families.get(rule_id),
            "tags": [str(tag) for tag in rule.tags],
        }
        try:
            compiled = compile_rule(rule)
            store.ensure_columns(sorted(compiled.fields))
            if sink is not None:
                results.append(
                    _send(store, RuleResult(**base, hits=0), compiled.where, sink, keep_ids)
                )
                continue
            with store.connect() as db:
                rows = db.execute(
                    f"SELECT event_id FROM logs WHERE {compiled.where} ORDER BY event_id"
                ).fetchall()
        except (RuleError, ValueError, sqlite3.Error) as exc:
            results.append(RuleResult(**base, hits=0, error=str(exc)))
            continue
        event_ids = [str(row[0]) for row in rows]
        results.append(RuleResult(**base, hits=len(event_ids), event_ids=event_ids))
    return results
