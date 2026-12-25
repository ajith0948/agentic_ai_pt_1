"""The host team (ARCHITECTURE §17.14): is this Windows or server alert an attack?

1. Sign-ins are counted by code (``hosts.signins``): guessing is an attack, an old password or an
   ordinary sign-in is harmless. No model is asked.
2. A public expert rule rated "high" that no harmless learning computer matched makes it an attack
   (``hosts.expert_signs``).
3. ML scores every event; above ``SURE_ATTACK`` the worst one makes it an attack
   (``hosts.event_model``). ML alone never calls an alert harmless.
4. Everything else goes to a quarantined reader. It sees the events and our rule's title and answers
   in fixed words. Its verdict is the answer.

Every value is spotlighted. A model that gives no accepted answer raises ``NeedsHuman``, and events
without a readable field raise ``UnreadableEvents``; the answer is never "benign" by default. The
result is a best guess for a person. It closes nothing and starts no action.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass

from warden.agents.host_reader import EventParts, event_parts
from warden.hosts.event_model import EventModel
from warden.hosts.expert_signs import ExpertSigns
from warden.hosts.signins import sign_in_finding
from warden.ingest.event_store import EventStore
from warden.llm.prompts import load_prompt, render
from warden.llm.router import LLMRouter
from warden.models.bench_v2 import BinaryLabel
from warden.models.events import NormalizedEvent, Tier
from warden.models.host_reading import HostDecision, HostScore, HostWords, SignInFinding
from warden.paths import get_paths
from warden.security.spotlight import Spotlighter

READER = "host_team_reader"
# Set on sources that ML had not learned from (reports/final/hosts/learning.md).
SURE_ATTACK = 2.0
SIGN_INS: dict[SignInFinding, BinaryLabel] = {
    "password_guessing": "attack",
    "sign_in_after_guessing": "attack",
    "repeated_old_password": "benign",
    "few_failures": "benign",
    "ordinary_sign_in": "benign",
}
# Never learned from people's answers and never overruled by them.
GUESSING: frozenset[SignInFinding | None] = frozenset(
    {"password_guessing", "sign_in_after_guessing"}
)
_MAX_CLAIM = 160
_SHOWN_SIGNS = 3


def _label(field: str) -> str:
    """``ParentCommandLine`` as ``parent_command_line``: a label may hold letters only."""
    words = re.sub(r"(?<=[a-z])(?=[A-Z])", "_", field).lower()
    return re.sub(r"[^a-z]+", "_", words)[:60].strip("_") or "field"


def ask_reader(router: LLMRouter, parts: EventParts, *, claim: str, case_id: str) -> HostWords:
    """The reader's words for the events of one alert. ``claim`` is our own rule's title. Raises
    ``NeedsHuman`` when the reader gives no accepted answer."""
    values = [value for _, own in parts.shown for _, value in own]
    spotlighter = Spotlighter.for_run(values, seed=case_id)
    blocks = []
    for heading, own in parts.shown:
        blocks.append(f"Event from {heading}:")
        blocks.append(
            spotlighter.lines(tier=Tier.T2, values=[(_label(name), value) for name, value in own])
        )
    template = load_prompt(get_paths().prompts / f"{READER}.md")
    shown_claim = claim if len(claim) <= _MAX_CLAIM and claim.isprintable() else "not given"
    prompt = render(template, {"claim": shown_claim, "data": "\n".join(blocks)}).rstrip("\n")

    def guard(raw: str) -> list[str]:
        return ["boundary_leak"] if spotlighter.boundary in raw else []

    reply, _meta = router.structured(
        READER,
        [{"role": "user", "content": prompt}],
        HostWords,
        case_id=case_id,
        template_sha256=template.sha256,
        validate=guard,
    )
    assert isinstance(reply, HostWords)  # guaranteed by the schema passed above
    return reply


def is_windows(events: Sequence[NormalizedEvent]) -> bool:
    return any(event.source == "evtx" for event in events)


@dataclass(frozen=True)
class HostLayer:
    """What the host team needs besides the language model."""

    signs: ExpertSigns
    model: EventModel


def decide(
    router: LLMRouter,
    layer: HostLayer,
    events: Sequence[NormalizedEvent],
    *,
    claim: str,
    case_id: str,
    store: EventStore | None = None,
) -> HostDecision:
    """The team's answer for the trigger events of one alert. Raises ``NeedsHuman`` or
    ``UnreadableEvents`` when there is none."""
    finding = sign_in_finding(events, store)
    if finding is not None:
        return HostDecision(verdict=SIGN_INS[finding], sign_ins=finding)
    score = layer.model.score(layer.signs, events) if is_windows(events) else None
    if score is not None and (score.signs or score.score > SURE_ATTACK):
        return HostDecision(verdict="attack", ml=score)
    reading = ask_reader(router, event_parts(events), claim=claim, case_id=case_id)
    return HostDecision(verdict=reading.verdict, ml=score, reading=reading)


def ml_opinion(score: HostScore) -> BinaryLabel:
    return "attack" if score.score > 0 else "benign"


def explain(decision: HostDecision) -> str:
    """Why, in fixed words and titles of public rules: nothing from the log is in it."""
    if decision.sign_ins is not None:
        return f"sign-ins counted: {decision.sign_ins.replace('_', ' ')}"
    parts = []
    if decision.ml is not None:
        parts.append(f"ML score {decision.ml.score:+.1f}")
        if decision.ml.signs:
            parts.append(f"expert rule: {'; '.join(decision.ml.signs[:_SHOWN_SIGNS])}")
    if decision.reading is None:
        if decision.ml is not None and not decision.ml.signs:
            parts.append("ML is sure: attack")
    else:
        reading = decision.reading
        parts.append(f"reader: {reading.verdict}, {reading.actor}, {reading.act}")
    return "; ".join(parts)
