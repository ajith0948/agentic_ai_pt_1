"""The web team (ARCHITECTURE §17.13): is this web request an attack?

1. Code splits the request into its values and decodes them (``web.values``).
2. ML scores every value; the worst one counts (``web.value_model``). If people of this site have
   already answered the same pattern, their answer stands and no model is asked
   (``web.site_memory``).
3. A quarantined reader sees the path and the most telling values, decoded, and answers in fixed
   words.
4. If ML and the reader agree, that is the answer. If not, a second quarantined reader is told that
   two checks disagree and has the last word.

ML knows attack patterns and the readers know what text means, so each catches what the other
misses. Every value is spotlighted, parameter names included: an attacker chooses those too. A model
that gives no accepted answer raises ``NeedsHuman``; the answer is never "benign" by default. The
result is a best guess for a person. It closes nothing and starts no action.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from warden.llm.prompts import load_prompt, render
from warden.llm.router import LLMRouter
from warden.models.bench_v2 import BinaryLabel
from warden.models.events import NormalizedEvent, Tier
from warden.models.web_reading import WebAnswers, WebDecision, WebSecondLook
from warden.models.web_request import RequestValue, WebRequest, WebScore
from warden.paths import get_paths
from warden.security.spotlight import Spotlighter
from warden.web.signals import SignalSet
from warden.web.site_memory import SiteMemory, pattern_of
from warden.web.value_model import ValueModel, telling_values
from warden.web.values import decoded, request_of, shorten

READER = "web_reader"
SECOND_READER = "web_second_reader"
WEB_ROLES = (READER, SECOND_READER)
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


def _ask[T: (WebAnswers, WebSecondLook)](
    router: LLMRouter,
    role: str,
    schema: type[T],
    inputs: dict[str, str],
    boundary: str,
    case_id: str,
) -> T:
    template = load_prompt(get_paths().prompts / f"{role}.md")

    def guard(raw: str) -> list[str]:
        return ["boundary_leak"] if boundary in raw else []

    reply, _meta = router.structured(
        role,
        [{"role": "user", "content": render(template, inputs).rstrip("\n")}],
        schema,
        case_id=case_id,
        template_sha256=template.sha256,
        validate=guard,
    )
    assert isinstance(reply, schema)  # guaranteed by the schema passed above
    return reply


def _word(label: BinaryLabel) -> str:
    return "attack" if label == "attack" else "harmless"


def decide(
    router: LLMRouter,
    signals: SignalSet,
    model: ValueModel,
    request: WebRequest,
    *,
    case_id: str,
    memory: SiteMemory | None = None,
) -> WebDecision:
    """The team's answer for one request. Raises ``NeedsHuman`` when a reader gives none."""
    score: WebScore = model.score(signals, request)
    ml: BinaryLabel = "attack" if score.score > 0 else "benign"
    known = None if memory is None else memory.known(pattern_of(signals, request))
    if known is not None:
        return WebDecision(verdict=known, ml=score, known_here=True, reading=None, second_look=None)
    shown = shown_values(signals, request)
    spotlighter = Spotlighter.for_run(
        [text for value in shown for text in (value.name, value.text)] + [request.method],
        seed=case_id,
    )
    data = _data(request, shown, spotlighter)
    reading = _ask(router, READER, WebAnswers, {"data": data}, spotlighter.boundary, case_id)
    if reading.verdict == ml:
        return WebDecision(verdict=ml, ml=score, reading=reading, second_look=None)
    second = _ask(
        router,
        SECOND_READER,
        WebSecondLook,
        {
            "data": data,
            "pattern_check": _word(ml),
            "reader": _word(reading.verdict),
            "payload": reading.payload,
        },
        spotlighter.boundary,
        case_id,
    ).verdict
    return WebDecision(verdict=second, ml=score, reading=reading, second_look=second)


@dataclass(frozen=True)
class WebLayer:
    """What the web team needs besides the language model."""

    signals: SignalSet
    model: ValueModel
    memory: SiteMemory


def worst_request(layer: WebLayer, events: Sequence[NormalizedEvent]) -> WebRequest | None:
    """The request of an alert that ML finds most suspicious, or None when no event holds one."""
    requests = list(dict.fromkeys(r for event in events if (r := request_of(event)) is not None))
    if len(requests) < 2:
        return requests[0] if requests else None
    return max(requests, key=lambda request: layer.model.score(layer.signals, request).score)


def explain(decision: WebDecision) -> str:
    """Why, in fixed words: nothing from the request is in it."""
    signals = ", ".join(decision.ml.signals) or "none"
    parts = [
        f"ML score {decision.ml.score:+.1f} on the worst value ({decision.ml.place})",
        f"known attack patterns there: {signals}",
    ]
    if decision.reading is None:
        return "; ".join([*parts, f"people here answered this pattern before: {decision.verdict}"])
    reading = decision.reading
    parts.append(f"reader: {reading.verdict}, {reading.payload}, {reading.kind}")
    if decision.second_look is None:
        parts.append("both agree")
    else:
        parts.append(f"they disagreed, second reader: {decision.second_look}")
    return "; ".join(parts)
