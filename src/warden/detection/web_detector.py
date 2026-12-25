"""Alerts from the web layer itself (ARCHITECTURE §17.13).

The Sigma rules know a small part of the web attacks, and the web team only judges alerts. So every
web request of the logs is looked at here: a hard sign, or an ML score above ``SURE_ATTACK``, is a
hit, and hits become alerts as those of any rule do. The language model is not asked. An alert says
"look at this"; it is not a verdict.
"""

from __future__ import annotations

from collections.abc import Container, Iterable, Iterator
from itertools import batched

import numpy as np

from warden.agents.web_team import SURE_ATTACK, WebLayer
from warden.models.detection import Hit
from warden.models.events import NormalizedEvent
from warden.models.web_request import WebRequest
from warden.web.hard_signs import hard_sign
from warden.web.value_model import SCORED_VALUES, telling_values
from warden.web.values import request_of

RULE_PREFIX = "WARDEN-CUSTOM-WEB-LAYER-"
_BATCH = 500
_MAX_KNOWN = 200_000  # answers kept for requests that come again
_BY_SCORE = "learned_pattern"


def _kinds(layer: WebLayer, requests: list[WebRequest]) -> list[str | None]:
    """For each request the kind of attack it holds, a fixed word, or None."""
    found = [hard_sign(layer.signs, layer.signals, request) for request in requests]
    open_ = [number for number, kind in enumerate(found) if kind is None]
    rows, owners = [], []
    for number in open_:
        own = telling_values(layer.signals, requests[number], SCORED_VALUES)
        rows += own
        owners += [number] * len(own)
    if rows:
        scores = layer.model.values(rows)
        for number in np.unique(np.array(owners)[scores > SURE_ATTACK]):
            found[int(number)] = _BY_SCORE
    return found


def web_hits(
    layer: WebLayer, events: Iterable[NormalizedEvent], *, alerted: Container[str]
) -> Iterator[Hit]:
    """A hit for each event whose request looks like an attack. ``alerted`` holds the ids of events
    that a rule has raised already; they are left out."""
    known: dict[WebRequest, str | None] = {}
    for batch in batched(events, _BATCH):
        pairs = [
            (event, request)
            for event in batch
            if event.event_id not in alerted and (request := request_of(event)) is not None
        ]
        if len(known) > _MAX_KNOWN:
            known.clear()
        new = list(dict.fromkeys(request for _, request in pairs if request not in known))
        known.update(zip(new, _kinds(layer, new), strict=True))
        for event, request in pairs:
            kind = known[request]
            if kind is not None:
                yield _hit(event, kind)


def _hit(event: NormalizedEvent, kind: str) -> Hit:
    words = kind.replace("_", " ")
    return Hit(
        rule_id=RULE_PREFIX + kind.replace("_", "-").upper(),
        title=f"Web request that looks like an attack: {words}",
        level="medium" if kind == _BY_SCORE else "high",
        tags=["attack.initial-access", "attack.t1190"],
        family="web_attack",
        event_id=event.event_id,
        host=event.host,
        source=event.source,
        ts=event.ts,
    )
