"""Threshold detectors for rules a single-event Sigma rule cannot express (ARCH §15, TASKS T1.8).

A threshold detector counts events per key (a source address) inside a sliding window. An event is
a hit when some window of ``window_seconds`` holds at least ``threshold`` events for its key. Window
edges are inclusive. The shipped detectors are SSH brute force and web 4xx scans.

Their rule ids start with ``WARDEN-CUSTOM-``, and each family is one of ``FAMILY_NAMES``. The
family sits on the detector rather than in ``alert_families.yaml``, because that file is generated
from the Sigma curation list.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Sequence
from datetime import datetime, timedelta

from warden.ingest.event_store import EventStore, ProjectedEvent
from warden.models.detection import Hit, RuleResult, ThresholdDetector

_FOUR_HUNDREDS = tuple(str(status) for status in range(400, 500))

DETECTORS: tuple[ThresholdDetector, ...] = (
    ThresholdDetector(
        rule_id="WARDEN-CUSTOM-SSH-BRUTE-FORCE",
        title="SSH brute force: 10 failed or invalid-user logins from one source in 5 minutes",
        level="medium",
        tags=["attack.credential-access", "attack.t1110"],
        family="auth_brute_force",
        source="ssh",
        where={"auth_result": ["failure", "invalid_user"]},
        key="src_ip",
        threshold=10,
        window_seconds=300,
    ),
    ThresholdDetector(
        rule_id="WARDEN-CUSTOM-WEB-4XX-SCAN",
        title="Web scan: 50 or more 4xx responses to one client in 1 minute",
        level="medium",
        tags=["attack.reconnaissance", "attack.t1595"],
        family="web_attack",
        source="apache",
        where={"sc-status": list(_FOUR_HUNDREDS)},
        key="c-ip",
        threshold=50,
        window_seconds=60,
    ),
)


def bursting_events(
    events: Sequence[tuple[str, datetime]], *, window: timedelta, threshold: int
) -> list[str]:
    """Event ids that sit in some window holding at least ``threshold`` events, in time order.

    The scan is linear: a position is marked once, however many windows cover it.
    """
    ordered = sorted(events, key=lambda item: (item[1], item[0]))
    flagged: list[int] = []
    marked_until = -1
    low = 0
    for high, (_, ts) in enumerate(ordered):
        while ts - ordered[low][1] > window:
            low += 1
        if high - low + 1 >= threshold:
            flagged.extend(range(max(low, marked_until + 1), high + 1))
            marked_until = high
    return [ordered[index][0] for index in flagged]


def _hit(detector: ThresholdDetector, row: ProjectedEvent) -> Hit:
    return Hit(
        rule_id=detector.rule_id,
        title=detector.title,
        level=detector.level,
        tags=list(detector.tags),
        family=detector.family,
        event_id=row.event.event_id,
        host=row.event.host,
        source=row.event.source,
        ts=row.event.ts,
    )


def _run_one(store: EventStore, detector: ThresholdDetector) -> tuple[RuleResult, list[Hit]]:
    rows = store.projected_events(
        source=detector.source, columns=[detector.key], where=detector.where
    )
    base = {
        "rule_id": detector.rule_id,
        "title": detector.title,
        "level": detector.level,
        "family": detector.family,
        "tags": list(detector.tags),
    }
    groups: dict[str, list[ProjectedEvent]] = defaultdict(list)
    missing = 0
    for row in rows:
        value = row.values[detector.key]
        if value is None:
            missing += 1
        else:
            groups[value].append(row)
    if missing:
        # A grouping field that is absent cannot be counted. Report it rather than miscounting.
        error = f"{missing} matching events have no {detector.key} field"
        return RuleResult(**base, hits=0, error=error), []

    window = timedelta(seconds=detector.window_seconds)
    flagged: list[ProjectedEvent] = []
    for members in groups.values():
        pairs = [(row.event.event_id, row.event.ts) for row in members]
        burst = set(bursting_events(pairs, window=window, threshold=detector.threshold))
        flagged.extend(row for row in members if row.event.event_id in burst)
    flagged.sort(key=lambda row: (row.event.ts, row.event.event_id))
    hits = [_hit(detector, row) for row in flagged]
    result = RuleResult(**base, hits=len(hits), event_ids=[hit.event_id for hit in hits])
    return result, hits


def run_threshold_detectors(
    store: EventStore, detectors: Sequence[ThresholdDetector] = DETECTORS
) -> tuple[list[RuleResult], list[Hit]]:
    """Run each threshold detector. A detector that cannot count is reported as an error result."""
    results: list[RuleResult] = []
    hits: list[Hit] = []
    for detector in detectors:
        result, found = _run_one(store, detector)
        results.append(result)
        hits.extend(found)
    return results, hits
