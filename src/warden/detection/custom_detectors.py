"""Threshold detectors for rules a single-event Sigma rule cannot express (ARCH §15, TASKS T1.8).

A threshold detector counts events per key (a source address) inside a sliding window. An event is
a hit when some window of ``window_seconds`` holds at least ``threshold`` events for its key. Window
edges are inclusive. A sequence detector (``followed_by``) needs those events and then a matching
follow-up, such as a successful login after failures.

Every threshold has a public origin in the comment above its detector. "Wazuh <id>" is a rule of
that id in the default Wazuh ruleset (v4.3.11; web application rules v4.7.0).

Their rule ids start with ``WARDEN-CUSTOM-``, and each family is one of ``FAMILY_NAMES``. The
family sits on the detector rather than in ``alert_families.yaml``, because that file is generated
from the Sigma curation list.
"""

from __future__ import annotations

import logging
from bisect import bisect_left, bisect_right
from collections import defaultdict
from collections.abc import Sequence
from datetime import datetime, timedelta

from warden.ingest.event_store import EventStore, ProjectedEvent
from warden.models.detection import Hit, RuleResult, ThresholdDetector

_LOG = logging.getLogger(__name__)
_FOUR_HUNDREDS = tuple(str(status) for status in range(400, 500))
_FIVE_HUNDREDS = tuple(str(status) for status in range(500, 600))
_SSH_FAILURES = ["failure", "invalid_user"]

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
    # Wazuh 31162: 14 "500 Internal Error" responses from one source in 120 s. Widened to all 5xx.
    ThresholdDetector(
        rule_id="WARDEN-CUSTOM-WEB-5XX-BURST",
        title="Server errors: 14 or more 5xx responses to one client in 2 minutes",
        level="medium",
        tags=["attack.reconnaissance", "attack.t1595"],
        family="web_attack",
        source="apache",
        where={"sc-status": list(_FIVE_HUNDREDS)},
        key="c-ip",
        skip_missing_key=True,
        threshold=14,
        window_seconds=120,
    ),
    # Wazuh 31510: 8 CMS login POSTs from one source in 30 s. "/login" is common practice.
    ThresholdDetector(
        rule_id="WARDEN-CUSTOM-WEB-LOGIN-POST-BURST",
        title="Login burst: 8 or more POSTs to a login path by one client in 30 seconds",
        level="medium",
        tags=["attack.credential-access", "attack.t1110"],
        family="web_attack",
        source="apache",
        where={"cs-method": ["POST"]},
        contains={"cs-uri-stem": ["/wp-login.php", "/administrator", "/login"]},
        key="c-ip",
        skip_missing_key=True,
        threshold=8,
        window_seconds=30,
    ),
    # Wazuh 5551: 8 PAM login failures from one source in 180 s, applied to the mail service.
    ThresholdDetector(
        rule_id="WARDEN-CUSTOM-MAIL-LOGIN-FAILURES",
        title="Mail login failures: 8 or more from one source in 3 minutes",
        level="medium",
        tags=["attack.credential-access", "attack.t1110"],
        family="auth_brute_force",
        source="ssh",
        where={"session_kind": ["dovecot"], "session_action": ["auth_failure"]},
        key="src_ip",
        skip_missing_key=True,
        threshold=8,
        window_seconds=180,
    ),
    # Wazuh 40112: authentication failures then a success from one source within 240 s. The count
    # of 5 failures is common practice, no single source.
    ThresholdDetector(
        rule_id="WARDEN-CUSTOM-SSH-SUCCESS-AFTER-FAILURES",
        title="SSH login succeeded after 5 or more failures from one source in 4 minutes",
        level="high",
        tags=["attack.credential-access", "attack.t1110", "attack.t1078"],
        family="auth_brute_force",
        source="ssh",
        where={"auth_result": _SSH_FAILURES},
        followed_by={"auth_result": ["success"]},
        key="src_ip",
        skip_missing_key=True,
        threshold=5,
        window_seconds=240,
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


def _followed(
    members: Sequence[ProjectedEvent],
    follow_ups: Sequence[ProjectedEvent],
    *,
    window: timedelta,
    threshold: int,
) -> list[ProjectedEvent]:
    """The events of every sequence: each follow-up with ``threshold`` members in the window before
    it, and those members."""
    ordered = sorted(members, key=lambda row: (row.event.ts, row.event.event_id))
    times = [row.event.ts for row in ordered]
    found: dict[str, ProjectedEvent] = {}
    for last in follow_ups:
        low = bisect_left(times, last.event.ts - window)
        high = bisect_right(times, last.event.ts)
        if high - low >= threshold:
            found.update((row.event.event_id, row) for row in [*ordered[low:high], last])
    return list(found.values())


def _matching(
    store: EventStore, detector: ThresholdDetector, where: dict[str, list[str]]
) -> list[ProjectedEvent]:
    columns = [detector.key, *detector.contains]
    return store.projected_events(source=detector.source, columns=columns, where=where)


def _by_key(
    rows: Sequence[ProjectedEvent], key: str
) -> tuple[dict[str, list[ProjectedEvent]], int]:
    groups: dict[str, list[ProjectedEvent]] = defaultdict(list)
    missing = 0
    for row in rows:
        value = row.values[key]
        if value is None:
            missing += 1
        else:
            groups[value].append(row)
    return groups, missing


def _contains(row: ProjectedEvent, wanted: dict[str, list[str]]) -> bool:
    return all(
        any(part.lower() in (row.values[column] or "").lower() for part in parts)
        for column, parts in wanted.items()
    )


def _run_one(store: EventStore, detector: ThresholdDetector) -> tuple[RuleResult, list[Hit]]:
    rows = [
        row
        for row in _matching(store, detector, detector.where)
        if _contains(row, detector.contains)
    ]
    base = {
        "rule_id": detector.rule_id,
        "title": detector.title,
        "level": detector.level,
        "family": detector.family,
        "tags": list(detector.tags),
    }
    groups, missing = _by_key(rows, detector.key)
    follow_ups: dict[str, list[ProjectedEvent]] = {}
    if detector.followed_by:
        follow_ups, more = _by_key(_matching(store, detector, detector.followed_by), detector.key)
        missing += more
    if missing and not detector.skip_missing_key:
        # A grouping field that is absent cannot be counted. Report it rather than miscounting.
        error = f"{missing} matching events have no {detector.key} field"
        return RuleResult(**base, hits=0, error=error), []
    if missing:
        _LOG.warning(
            "%s: %d matching events have no %s field and were not counted",
            detector.rule_id,
            missing,
            detector.key,
        )

    window = timedelta(seconds=detector.window_seconds)
    flagged: list[ProjectedEvent] = []
    for key, members in groups.items():
        if detector.followed_by:
            flagged.extend(
                _followed(
                    members, follow_ups.get(key, []), window=window, threshold=detector.threshold
                )
            )
            continue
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
