"""Build, flatten and measure an alert's typed facts (ARCHITECTURE §17.3, FR-FCT-04, FR-RWD-08).

The parsers in this package do all the reading of untrusted values. Here they are combined with
counts over alert metadata, so only vocabulary values, ``alert_id`` and ``family`` come out.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import timedelta
from enum import StrEnum
from typing import get_args, get_origin

from pydantic import BaseModel

from warden.detection.risk_score import TACTICS, neighbours_of
from warden.facts.auth import auth_facts, bucket, event_order
from warden.facts.http import http_exchange_facts
from warden.facts.process import process_facts
from warden.facts.web import web_facts
from warden.models.alerts import Alert
from warden.models.events import NormalizedEvent
from warden.models.facts import (
    AlertFacts,
    AuthFacts,
    ContextFacts,
    FactGroup,
    FactItem,
    HttpExchangeFacts,
    PayloadClass,
    ProcessFacts,
    WebFacts,
)
from warden.models.security import TaintReport

_NEIGHBOUR_WINDOW = timedelta(hours=24)
_MAX_PROCESSES = 5  # the limit on AlertFacts.process

# The order of the flattened facts.
_GROUPS: tuple[tuple[FactGroup, type[BaseModel]], ...] = (
    ("process", ProcessFacts),
    ("auth", AuthFacts),
    ("web", WebFacts),
    ("http", HttpExchangeFacts),
    ("context", ContextFacts),
)


def _can_be_other(annotation: object) -> bool:
    if get_origin(annotation) is list:
        (annotation,) = get_args(annotation)
    return (
        isinstance(annotation, type)
        and issubclass(annotation, StrEnum)
        and any(member.value == "other" for member in annotation)
    )


# Read from the models: the fields that have an "other" bucket.
_OTHER_FIELDS = frozenset(
    (group, name)
    for group, model in _GROUPS
    for name, field in model.model_fields.items()
    if _can_be_other(field.annotation)
)


def _http(triggers: Sequence[NormalizedEvent]) -> HttpExchangeFacts | None:
    """The first exchange that carries a payload, else the first exchange."""
    first: HttpExchangeFacts | None = None
    for event in triggers:
        found = http_exchange_facts(event)
        if found is None:
            continue
        if found.payload_classes != [PayloadClass.none]:
            return found
        first = first or found
    return first


def _tactics(alerts: Sequence[Alert]) -> set[str]:
    """The ATT&CK tactic names in the rule tags; other tags never count."""
    names = {
        tag.lower().removeprefix("attack.").replace("_", "-")
        for alert in alerts
        for tag in alert.rule_tags
        if tag.lower().startswith("attack.")
    }
    return names & TACTICS


def _context(alert: Alert, neighbours: Sequence[Alert], taint: TaintReport | None) -> ContextFacts:
    others = neighbours_of(alert, neighbours, window=_NEIGHBOUR_WINDOW)
    entity = [alert, *others]
    return ContextFacts(
        trigger_events=bucket(len(set(alert.trigger_event_ids))),
        context_events=bucket(len(set(alert.context_event_ids))),
        distinct_rules_on_entity=bucket(len({item.rule_id for item in entity})),
        distinct_tactics_on_entity=bucket(len(_tactics(entity))),
        repeat_alerts_24h=bucket(sum(item.rule_id == alert.rule_id for item in others)),
        injection_findings=bucket(0 if taint is None else len(taint.findings)),
    )


def _processes(triggers: Sequence[NormalizedEvent]) -> list[ProcessFacts]:
    """At most five, those with the most flags first, returned in time order.

    Taking the first five in time would let harmless processes push a hostile one out.
    """
    found = [facts for event in triggers if (facts := process_facts(event)) is not None]
    ranked = sorted(range(len(found)), key=lambda i: (-len(found[i].flags), i))
    return [found[i] for i in sorted(ranked[:_MAX_PROCESSES])]


def build_alert_facts(
    alert: Alert,
    events: Sequence[NormalizedEvent],
    neighbours: Sequence[Alert],
    taint: TaintReport | None,
) -> AlertFacts:
    """The facts of one alert.

    ``events`` may hold more than the alert's own; only its trigger and context events are read.
    ``neighbours`` is filtered to other alerts on the same host within 24 hours. A trigger event
    that is not in ``events`` raises ``ValueError``: facts without it could look harmless.
    """
    by_id = {event.event_id: event for event in events}
    trigger_ids = set(alert.trigger_event_ids)
    if not trigger_ids <= by_id.keys():
        raise ValueError("a trigger event of the alert is missing from the events")
    triggers = sorted((by_id[i] for i in trigger_ids), key=event_order)
    context_ids = set(alert.context_event_ids) - trigger_ids
    own = [*triggers, *(by_id[i] for i in context_ids if i in by_id)]
    own.sort(key=event_order)

    return AlertFacts(
        alert_id=alert.alert_id,
        family=alert.family,
        process=_processes(triggers),
        auth=auth_facts(own),
        web=web_facts(own),
        http=_http(triggers),
        context=_context(alert, neighbours, taint),
    )


def flatten(facts: AlertFacts) -> list[FactItem]:
    """One item per fact and per list member, numbered "X1".."Xn".

    The order is process, auth, web, http, context, and within a group the order of the model's
    fields, so the same facts always get the same ids.
    """
    parts: dict[FactGroup, Sequence[BaseModel | None]] = {
        "process": facts.process,
        "auth": [facts.auth],
        "web": [facts.web],
        "http": [facts.http],
        "context": [facts.context],
    }
    items: list[FactItem] = []
    for group, _ in _GROUPS:
        for part in parts[group]:
            if part is None:
                continue
            for name, value in part.model_dump(mode="json").items():
                for member in value if isinstance(value, list) else [value]:
                    text = str(member).lower() if isinstance(member, bool) else member
                    items.append(
                        FactItem(fact_id=f"X{len(items) + 1}", group=group, name=name, value=text)
                    )
    return items


def other_share(facts: Sequence[AlertFacts]) -> float:
    """The share of facts in an ``other`` bucket (FR-RWD-08); 0.0 when there is nothing to count.

    Only facts whose field has an ``other`` value are counted. Counts, bools and the like could
    never fall in it and would hide a vocabulary that does not cover the environment.
    """
    values = [
        item.value
        for alert in facts
        for item in flatten(alert)
        if (item.group, item.name) in _OTHER_FIELDS
    ]
    return values.count("other") / len(values) if values else 0.0
