"""The web team (ARCHITECTURE §17.13): is this web request an attack?

1. Code splits the request into its values and decodes them, Base64 included (``web.values``).
2. If people of this site have already answered the same pattern, their answer stands
   (``web.site_memory``).
3. A pattern that real visitors almost never send makes it an attack (``web.hard_signs``).
4. ML scores every value; the worst one counts (``web.value_model``). Above ``SURE_ATTACK`` it is an
   attack and below ``SURE_HARMLESS`` harmless, and no language model is asked.
5. Everything between goes to a quarantined reader, which sees the path and the most telling
   values, decoded, and answers in fixed words. Its verdict is the answer.

Every value is spotlighted, parameter names included: an attacker chooses those too. A model that
gives no accepted answer raises ``NeedsHuman``; the answer is never "benign" by default. The result
is a best guess for a person. It closes nothing and starts no action.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from warden.llm.prompts import load_prompt, render
from warden.llm.router import LLMRouter
from warden.models.bench_v2 import BinaryLabel
from warden.models.events import NormalizedEvent, Tier
from warden.models.web_reading import WebAnswers, WebDecision
from warden.models.web_request import RequestValue, WebRequest, WebScore
from warden.paths import get_paths
from warden.security.spotlight import Spotlighter
from warden.web.hard_signs import HardSigns, hard_sign
from warden.web.signals import SignalSet
from warden.web.site_memory import SiteMemory, pattern_of
from warden.web.value_model import ValueModel, telling_values
from warden.web.values import decoded, request_of, shorten

READER = "web_reader"
# Set on sources that ML had not learned from (reports/final/general/learning_3.md).
SURE_ATTACK = 2.0
SURE_HARMLESS = -1.5
ML_ATTACK = 0.5  # where ML alone, without a reader, would say "attack"
SHOWN_VALUES = 9
_PATH_CHARS = 500
_VALUE_CHARS = 420
_NAME_CHARS = 60


def shown_values(signals: SignalSet, request: WebRequest) -> list[RequestValue]:
    """What a reader is shown: the path, then the most telling values, decoded and shortened."""
    ranked = [value for value, _ in telling_values(signals, request, SHOWN_VALUES)]
    path = next(value for value in ranked if value.place == "path")
    kept = [path]
    for value in ranked:
        if len(kept) > SHOWN_VALUES:
            break
        if value.place != "path":
            kept.append(value)
    return [
        value.model_copy(
            update={
                "name": decoded(value.name)[:_NAME_CHARS],
                "text": shorten(
                    decoded(value.text), _PATH_CHARS if value.place == "path" else _VALUE_CHARS
                ),
            }
        )
        for value in kept
    ]


def _data(request: WebRequest, shown: Sequence[RequestValue], spotlighter: Spotlighter) -> str:
    lines = []
    for value in shown:
        if value.place == "path":
            text = f"{request.method[:20]} {value.text}"
        else:
            text = f"{value.name}: {value.text}" if value.name else value.text
        lines.append((value.place, text))
    return spotlighter.lines(tier=Tier.T2, values=lines)


def read_request(
    router: LLMRouter, signals: SignalSet, request: WebRequest, *, case_id: str
) -> WebAnswers:
    """The reader's words for one request. Raises ``NeedsHuman`` when it gives none."""
    shown = shown_values(signals, request)
    spotlighter = Spotlighter.for_run(
        [text for value in shown for text in (value.name, value.text)] + [request.method],
        seed=case_id,
    )
    template = load_prompt(get_paths().prompts / f"{READER}.md")
    prompt = render(template, {"data": _data(request, shown, spotlighter)}).rstrip("\n")

    def guard(raw: str) -> list[str]:
        return ["boundary_leak"] if spotlighter.boundary in raw else []

    reply, _meta = router.structured(
        READER,
        [{"role": "user", "content": prompt}],
        WebAnswers,
        case_id=case_id,
        template_sha256=template.sha256,
        validate=guard,
    )
    assert isinstance(reply, WebAnswers)  # guaranteed by the schema passed above
    return reply


def ml_opinion(score: float) -> BinaryLabel:
    return "attack" if score > ML_ATTACK else "benign"


def decide(
    router: LLMRouter,
    signals: SignalSet,
    model: ValueModel,
    request: WebRequest,
    *,
    case_id: str,
    signs: HardSigns | None = None,
    memory: SiteMemory | None = None,
) -> WebDecision:
    """The team's answer for one request. Raises ``NeedsHuman`` when the reader gives none."""
    score: WebScore = model.score(signals, request)
    known = None if memory is None else memory.known(pattern_of(signals, request))
    if known is not None:
        return WebDecision(verdict=known, ml=score, known_here=True, reading=None)
    sign = None if signs is None else hard_sign(signs, signals, request)
    if sign is not None:
        return WebDecision(verdict="attack", ml=score, hard_sign=sign, reading=None)
    if score.score > SURE_ATTACK:
        return WebDecision(verdict="attack", ml=score, reading=None)
    if score.score < SURE_HARMLESS:
        return WebDecision(verdict="benign", ml=score, reading=None)
    reading = read_request(router, signals, request, case_id=case_id)
    return WebDecision(verdict=reading.verdict, ml=score, reading=reading)


@dataclass(frozen=True)
class WebLayer:
    """What the web team needs besides the language model."""

    signals: SignalSet
    model: ValueModel
    signs: HardSigns
    memory: SiteMemory


def worst_request(layer: WebLayer, events: Sequence[NormalizedEvent]) -> WebRequest | None:
    """The request of an alert to judge, or None when no event holds one: one with a hard sign, or
    else the one that ML finds most suspicious."""
    requests = list(dict.fromkeys(r for event in events if (r := request_of(event)) is not None))
    if len(requests) < 2:
        return requests[0] if requests else None
    for request in requests:
        if hard_sign(layer.signs, layer.signals, request) is not None:
            return request
    return max(requests, key=lambda request: layer.model.score(layer.signals, request).score)


def explain(decision: WebDecision) -> str:
    """Why, in fixed words: nothing from the request is in it."""
    signals = ", ".join(decision.ml.signals) or "none"
    parts = [
        f"ML score {decision.ml.score:+.1f} on the worst value ({decision.ml.place})",
        f"known attack patterns there: {signals}",
    ]
    if decision.known_here:
        parts.append(f"people here answered this pattern before: {decision.verdict}")
    elif decision.hard_sign is not None:
        parts.append(f"a pattern real visitors almost never send: {decision.hard_sign}")
    elif decision.reading is None:
        parts.append(f"ML is sure: {decision.verdict}")
    else:
        reading = decision.reading
        parts.append(f"reader: {reading.verdict}, {reading.payload}, {reading.kind}")
    return "; ".join(parts)
