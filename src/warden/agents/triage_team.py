"""The triage team (ARCHITECTURE §17.11): a reader, the memory of solved cases and a judge. It gives
every alert one of two answers, "attack" or "benign", as a best guess for a person.

0. Code looks at the counts first: many failed logins, or many login posts from one client, are
   password guessing. No single event shows that, so no model is asked.
1. A quarantined reader reads the raw text (``request_reader`` for a web request, ``host_reader``
   for anything else) and answers in fixed words.
2. ``CaseMemory`` finds the most similar alerts with a known answer.
3. The judge sees facts, the reader's words and the solved cases, and nothing an attacker wrote.
4. Code has the last word in one direction: if the reader named a hostile act, the answer is
   "attack", whatever the judge says.

It closes nothing and starts no action. When a model gives no accepted answer, an exception leaves
this module and the alert has no answer; it is never "benign" by default.
"""

from __future__ import annotations

from collections.abc import Sequence

from warden.agents.case_memory import CaseMemory, case_facts
from warden.agents.host_reader import UnreadableEvents, read_host_events
from warden.agents.request_reader import UnreadableRequest, read_request
from warden.facts.build import build_alert_facts
from warden.llm.prompts import load_prompt, render
from warden.llm.router import LLMRouter, NeedsHuman
from warden.models.alerts import Alert
from warden.models.events import NormalizedEvent
from warden.models.facts import AlertFacts, Bucket, HttpMethod, UriClass
from warden.models.request_reading import RequestAnswers
from warden.models.triage import (
    HostAnswers,
    SimilarCase,
    TriageDecision,
    TriageVerdict,
)
from warden.paths import get_paths

ROLE = "triage_judge"
TEAM_ROLES = ("request_reader", "host_reader", ROLE)
_HOSTILE_ACTIONS = frozenset(
    {
        "discovery",
        "download_from_internet",
        "run_hidden_or_encoded_code",
        "credential_access",
        "persistence",
        "disable_or_evade_security",
        "lateral_movement",
        "damage_or_deletion",
    }
)
_HOSTILE_REQUESTS = frozenset({"exploit_attempt", "scanner_or_probe"})
_MANY = frozenset({Bucket.b10_49, Bucket.b50_199, Bucket.b200_plus})
_NO_CLAIM = "other"
_TELLING = (  # the reader's answers that a person is shown
    "request_kind",
    "asks_for_file_or_path_it_should_not",
    "response_effect",
    "program_kind",
    "action_kind",
    "tool_used_for_unusual_purpose",
)


def names_hostile_act(answers: RequestAnswers | HostAnswers) -> bool:
    """Whether the reader's own words describe an attack. For a web request its ``verdict`` is not
    used: on development data it was no better than chance, while its other answers were."""
    if isinstance(answers, RequestAnswers):
        return (
            answers.asks_for_file_or_path_it_should_not == "yes"
            or answers.request_kind in _HOSTILE_REQUESTS
        )
    return (
        answers.verdict == "attack"
        or answers.tool_used_for_unusual_purpose == "yes"
        or answers.action_kind in _HOSTILE_ACTIONS
    )


def counts_name_hostile_act(facts: AlertFacts) -> bool:
    """Whether the number of tries alone shows password guessing."""
    if facts.auth is not None and facts.auth.failures in _MANY:
        return True
    web = facts.web
    return (
        web is not None
        and web.requests in _MANY
        and UriClass.login_path in web.uri_classes
        and HttpMethod.post in web.methods
    )


def decide_by_counts() -> TriageDecision:
    return TriageDecision(verdict="attack", judge=None, hostile_act=True, reading=None, similar=())


def _is_request(event: NormalizedEvent) -> bool:
    method = event.fields.get("cs-method")
    return method is not None and bool(method.value)


def read_alert(
    router: LLMRouter,
    events: Sequence[NormalizedEvent],
    facts: AlertFacts,
    *,
    title: str,
    case_id: str,
) -> RequestAnswers | HostAnswers:
    request = next((event for event in events if _is_request(event)), None)
    if request is None:
        return read_host_events(router, events, claim=title, case_id=case_id).answers
    claim = _NO_CLAIM if facts.http is None else facts.http.attack_type.value
    return read_request(router, request, claim=claim, case_id=case_id).answers


def triage_alert(
    router: LLMRouter,
    memory: CaseMemory,
    alert: Alert,
    events: Sequence[NormalizedEvent],
    *,
    leave_out_group: tuple[str, str] | None = None,
) -> TriageDecision:
    """The team's answer for one alert. ``events`` are its trigger events. Raises when there is no
    answer: ``NeedsHuman``, or the exception of whatever failed."""
    facts = build_alert_facts(alert, events, [], None)
    if counts_name_hostile_act(facts):
        return decide_by_counts()
    words = case_facts(facts)
    try:
        answers = read_alert(router, events, facts, title=alert.rule_title, case_id=alert.alert_id)
    except (UnreadableEvents, UnreadableRequest) as exc:
        raise NeedsHuman("reader", type(exc).__name__) from exc
    return judge_alert(
        router,
        family=alert.family,
        facts=words,
        answers=answers,
        similar=memory.similar(words, family=alert.family, leave_out_group=leave_out_group),
        case_id=alert.alert_id,
    )


def explain(decision: TriageDecision) -> str:
    """Why, in fixed words: nothing from the log is in it."""
    if decision.reading is None:
        return "many login tries: password guessing"
    attacks = sum(case.label == "attack" for case in decision.similar)
    parts = [
        f"{'hostile act seen' if decision.hostile_act else 'no hostile act seen'}",
        *(
            f"{name}={value}"
            for name, value in decision.reading.model_dump().items()
            if name in _TELLING
        ),
        f"{attacks} of {len(decision.similar)} similar solved alerts were attacks",
        f"judge: {decision.judge}",
    ]
    return "; ".join(parts)


def _reader_lines(answers: RequestAnswers | HostAnswers) -> str:
    hidden = {"verdict"} if isinstance(answers, RequestAnswers) else set()
    return "\n".join(
        f"{name}: {value}" for name, value in answers.model_dump(exclude=hidden).items()
    )


def _case_line(case: SimilarCase) -> str:
    differs = ", ".join(case.differs) or "nothing"
    return f"- solved as {case.label}, closeness {case.closeness:.2f}, differs: {differs}"


def judge_alert(
    router: LLMRouter,
    *,
    family: str,
    facts: Sequence[str],
    answers: RequestAnswers | HostAnswers,
    similar: Sequence[SimilarCase],
    case_id: str,
) -> TriageDecision:
    attacks = sum(case.label == "attack" for case in similar)
    template = load_prompt(get_paths().prompts / f"{ROLE}.md")
    text = render(
        template,
        {
            "family": family,
            "facts": "\n".join(facts) or "none",
            "reader": _reader_lines(answers),
            "cases": "\n".join(_case_line(case) for case in similar) or "none",
            "count": str(len(similar)),
            "attacks": str(attacks),
            "harmless": str(len(similar) - attacks),
        },
    ).rstrip("\n")
    reply, _meta = router.structured(
        ROLE,
        [{"role": "user", "content": text}],
        TriageVerdict,
        case_id=case_id,
        template_sha256=template.sha256,
    )
    assert isinstance(reply, TriageVerdict)  # guaranteed by the schema passed above
    hostile = names_hostile_act(answers)
    return TriageDecision(
        verdict="attack" if hostile else reply.verdict,
        judge=reply.verdict,
        hostile_act=hostile,
        reading=answers,
        similar=tuple(similar),
    )
