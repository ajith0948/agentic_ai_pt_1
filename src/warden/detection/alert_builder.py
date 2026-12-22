"""From hits to alerts: dedup, context windows and the detection pass (ARCH §15, TASKS T1.8).

Hits from Sigma rules and threshold detectors are grouped by ``(rule_id, host, 10-minute bucket)``.
Each group becomes one alert, so a burst of repeats is triaged once and the duplicates are counted.
An alert id is a hash of that key, so a re-run gives the same ids and updates the stored alert in
place. A verdict already recorded on an alert survives the update.

Context for an alert is every event on the same host within ±10 minutes of its trigger span. For a
Windows alert, context is narrowed to the trigger's process tree (the ``ProcessGuid`` chain), so a
busy host does not flood the alert with unrelated processes.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from datetime import UTC, datetime, timedelta

from sigma.rule import SigmaRule

from warden.canonical import sha256_hex
from warden.detection.custom_detectors import DETECTORS, run_threshold_detectors
from warden.detection.sigma_runner import run_rules
from warden.ingest.event_store import EventStore, ProjectedEvent
from warden.models.alerts import Alert
from warden.models.detection import DetectionRun, Hit, RuleResult, ThresholdDetector

ALERT_CONTEXT = timedelta(minutes=10)
DEDUP_SECONDS = 600
_LEVELS = frozenset({"informational", "low", "medium", "high", "critical"})


class AlertError(ValueError):
    """A hit cannot become an alert, for example because its rule has no alert family."""


def _bucket(ts: datetime) -> datetime:
    epoch = int(ts.timestamp())
    return datetime.fromtimestamp(epoch - epoch % DEDUP_SECONDS, tz=UTC)


def _alert_id(rule_id: str, host: str, bucket: datetime) -> str:
    return sha256_hex(f"{rule_id}|{host}|{bucket.isoformat()}".encode())[:32]


def _check_hit(hit: Hit) -> None:
    if hit.family is None:
        raise AlertError(f"rule {hit.rule_id} has no alert family; refusing to write its alert")
    if hit.level not in _LEVELS:
        raise AlertError(f"rule {hit.rule_id} has no valid level; refusing to write its alert")


def _process_tree(rows: Sequence[ProjectedEvent], trigger_ids: set[str]) -> set[str]:
    """Process GUIDs in the trigger's process tree, as far as the window shows it.

    The walk climbs from each trigger process to the highest ancestor inside the window, then takes
    every descendant of that ancestor. A cycle in the recorded parents stops the climb.
    """
    parent_of: dict[str, str] = {}
    children_of: dict[str, set[str]] = defaultdict(set)
    trigger_guids: set[str] = set()
    for row in rows:
        guid = row.values.get("ProcessGuid")
        if guid is None:
            continue
        parent = row.values.get("ParentProcessGuid")
        if parent is not None:
            parent_of[guid] = parent
            children_of[parent].add(guid)
        if row.event.event_id in trigger_ids:
            trigger_guids.add(guid)
    roots: set[str] = set()
    for guid in trigger_guids:
        seen = {guid}
        current = guid
        while current in parent_of and parent_of[current] not in seen:
            current = parent_of[current]
            seen.add(current)
        roots.add(current)
    tree: set[str] = set()
    stack = list(roots)
    while stack:
        guid = stack.pop()
        if guid not in tree:
            tree.add(guid)
            stack.extend(children_of.get(guid, ()))
    return tree


def _context_ids(
    store: EventStore,
    host: str,
    first_seen: datetime,
    last_seen: datetime,
    trigger_ids: set[str],
    windows_alert: bool,
) -> list[str]:
    rows = store.projected_events(
        columns=["ProcessGuid", "ParentProcessGuid"],
        host=host,
        start=first_seen - ALERT_CONTEXT,
        end=last_seen + ALERT_CONTEXT,
    )
    tree = _process_tree(rows, trigger_ids) if windows_alert else None
    context: list[str] = []
    for row in rows:
        if row.event.event_id in trigger_ids:
            continue
        if tree is not None and row.values.get("ProcessGuid") not in tree:
            continue
        context.append(row.event.event_id)
    return context


def build_alerts(store: EventStore, hits: Iterable[Hit]) -> list[Alert]:
    """Group hits into alerts, one per ``(rule, host, 10-minute bucket)``, oldest first."""
    groups: dict[tuple[str, str, datetime], list[Hit]] = defaultdict(list)
    for hit in hits:
        _check_hit(hit)
        groups[(hit.rule_id, hit.host, _bucket(hit.ts))].append(hit)
    alerts: list[Alert] = []
    for (rule_id, host, bucket), members in groups.items():
        members.sort(key=lambda hit: (hit.ts, hit.event_id))
        first = members[0]
        trigger_ids = [hit.event_id for hit in members]
        context = _context_ids(
            store,
            host,
            members[0].ts,
            members[-1].ts,
            set(trigger_ids),
            windows_alert=any(hit.source == "evtx" for hit in members),
        )
        alerts.append(
            Alert(
                alert_id=_alert_id(rule_id, host, bucket),
                rule_id=rule_id,
                rule_title=first.title,
                rule_level=first.level,
                rule_tags=list(first.tags),
                family=first.family,
                host=host,
                first_seen=members[0].ts,
                last_seen=members[-1].ts,
                trigger_event_ids=trigger_ids,
                context_event_ids=context,
            )
        )
    alerts.sort(key=lambda alert: (alert.first_seen, alert.rule_id, alert.host))
    return alerts


def _sigma_hits(store: EventStore, results: Sequence[RuleResult]) -> list[Hit]:
    hits: list[Hit] = []
    for result in results:
        if not result.event_ids:
            continue
        for event in store.get_events(result.event_ids):
            hits.append(
                Hit(
                    rule_id=result.rule_id,
                    title=result.title,
                    level=result.level,
                    tags=list(result.tags),
                    family=result.family,
                    event_id=event.event_id,
                    host=event.host,
                    source=event.source,
                    ts=event.ts,
                )
            )
    return hits


def run_detection(
    store: EventStore,
    rules: Sequence[SigmaRule],
    *,
    families: Mapping[str, str],
    detectors: Sequence[ThresholdDetector] = DETECTORS,
) -> DetectionRun:
    """Run every Sigma rule and threshold detector, then build alerts. Nothing is written here."""
    sigma_results = run_rules(store, rules, families=families)
    threshold_results, threshold_hits = run_threshold_detectors(store, detectors)
    hits = [*_sigma_hits(store, sigma_results), *threshold_hits]
    return DetectionRun(
        results=[*sigma_results, *threshold_results],
        hits=len(hits),
        alerts=build_alerts(store, hits),
    )
