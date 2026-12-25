"""The web layer raises its own alerts, so that an attack no rule knows is still seen."""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta

import numpy as np
import pytest

from warden.agents.web_team import WebLayer, worst_request
from warden.detection.web_detector import RULE_PREFIX, web_hits
from warden.models.events import FieldValue, NormalizedEvent, Tier
from warden.models.web_request import RequestValue
from warden.web.installed import hard_signs, signal_set
from warden.web.value_model import ValueModel

START = datetime(2026, 12, 25, 10, 0, tzinfo=UTC)


class _Model(ValueModel):
    """Finds the word "strange" suspicious and counts how many values it is given."""

    def __init__(self) -> None:
        object.__setattr__(self, "seen", [])

    def values(self, rows: Sequence[tuple[RequestValue, dict[str, float]]]) -> np.ndarray:
        self.seen.extend(value.text for value, _ in rows)  # type: ignore[attr-defined]
        return np.array([5.0 if "strange" in value.text else -5.0 for value, _ in rows])


@pytest.fixture
def layer() -> WebLayer:
    return WebLayer(signals=signal_set(), model=_Model(), signs=hard_signs(), memory=None)  # type: ignore[arg-type]


def _event(number: int, url: str, method: str = "GET") -> NormalizedEvent:
    stem, _, query = url.partition("?")
    raw = f"{number} {method} {url}".encode()
    values = {"cs-method": method, "cs-uri-stem": stem, "cs-uri-query": query}
    return NormalizedEvent(
        event_id=f"log:{number}",
        source="apache",
        source_file="access.log",
        source_sha256="0" * 64,
        raw=raw,
        raw_sha256=hashlib.sha256(raw).hexdigest(),
        ts=START + timedelta(seconds=number),
        host="web1",
        fields={
            name: FieldValue(handle="$F0", path=name, value=value, tier=Tier.T2, span=None)
            for name, value in values.items()
            if value
        },
    )


def test_a_hard_sign_or_a_sure_score_is_a_hit_and_nothing_else(layer: WebLayer) -> None:
    events = [
        _event(1, "/shop?q=red+shoes"),
        _event(2, "/download?file=../../../../etc/passwd"),
        _event(3, "/shop?q=strange"),
        _event(4, "/", method="TRACK"),
    ]
    hits = list(web_hits(layer, events, alerted=set()))
    assert [(hit.event_id, hit.rule_id, hit.level) for hit in hits] == [
        ("log:2", f"{RULE_PREFIX}FILE-ACCESS", "high"),
        ("log:3", f"{RULE_PREFIX}LEARNED-PATTERN", "medium"),
        ("log:4", f"{RULE_PREFIX}UNUSUAL-METHOD", "high"),
    ]
    assert not any("strange" in hit.title or "passwd" in hit.title for hit in hits)
    assert {hit.family for hit in hits} == {"web_attack"}


def test_events_a_rule_has_raised_are_left_out(layer: WebLayer) -> None:
    events = [_event(1, "/shop?q=strange"), _event(2, "/shop?q=strange")]
    assert [h.event_id for h in web_hits(layer, events, alerted={"log:1"})] == ["log:2"]


def test_a_request_that_comes_again_is_scored_once(layer: WebLayer) -> None:
    events = [_event(number, "/shop?q=strange") for number in range(1200)]
    assert len(list(web_hits(layer, events, alerted=set()))) == 1200
    assert layer.model.seen.count("strange") == 1  # type: ignore[attr-defined]


def test_an_alert_of_many_requests_is_judged_by_its_hard_sign(layer: WebLayer) -> None:
    events = [_event(1, "/shop?q=strange"), _event(2, "/a?f=../../../../etc/passwd")]
    found = worst_request(layer, events)
    assert found is not None
    assert "passwd" in found.url
