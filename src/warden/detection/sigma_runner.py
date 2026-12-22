"""Run curated Sigma rules over the event store (TASKS T1.7, FR-DET-01, ADR-009).

A rule is compiled by pySigma's SQLite backend. Windows rules also go through the Sysmon and Windows
log-source pipelines, which add the Channel and EventID conditions. Other rules use the plain
backend. Before a rule runs, every field it names is added to the ``logs`` projection if missing, so
a rule on a field no event has produced yet matches nothing instead of failing.

A rule that cannot be compiled or run is reported with an ``error`` and no hits. It is never
silently counted as "no match".
"""

from __future__ import annotations

import copy
import sqlite3
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import cast

from sigma.backends.sqlite import sqliteBackend  # type: ignore[attr-defined]  # not re-exported
from sigma.collection import SigmaCollection
from sigma.pipelines.sysmon import sysmon_pipeline  # type: ignore[attr-defined]  # not re-exported
from sigma.pipelines.windows import windows_logsource_pipeline  # type: ignore[attr-defined]
from sigma.processing.pipeline import ProcessingPipeline
from sigma.rule import SigmaDetection, SigmaDetectionItem, SigmaRule

from warden.ingest.event_store import EventStore
from warden.models.detection import RuleResult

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


def run_rules(
    store: EventStore,
    rules: Iterable[SigmaRule],
    *,
    families: Mapping[str, str],
) -> list[RuleResult]:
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
