"""The closing burden (ARCHITECTURE §17.6, FR-AG2-04): when a ``benign`` judgement may stand."""

from __future__ import annotations

from typing import Any

import pytest

from warden.agents.closing_rule import apply_closing_rule
from warden.governance.policy_engine import load_policy
from warden.models.agents_v2 import (
    ChecklistAnswer,
    ClaimMenu,
    Judgement,
    MenuOption,
    OptionKind,
    Polarity,
)
from warden.models.config_models import Checklist, ChecklistItem, PolicyConfig
from warden.paths import get_paths

ALERT_ID = "ALERT-1"

ANCHOR = "M1"
UNTRUSTED_ANCHOR = "M2"
TRUSTED = "M3"
UNTRUSTED = "M4"
TRUSTED_ATTACK = "M5"


def _option(option_id: str, kind: OptionKind, polarity: Polarity, *, trusted: bool) -> MenuOption:
    return MenuOption(
        option_id=option_id,
        kind=kind,
        polarity=polarity,
        fact_ids=[],
        evidence_ids=[f"EV-00{option_id[1:]}"],
        technique_id=None,
        kb_chunk_id=None,
        trusted=trusted,
    )


MENU = ClaimMenu(
    alert_id=ALERT_ID,
    options=[
        _option(ANCHOR, OptionKind.benign_anchor, Polarity.supports_benign, trusted=True),
        _option(
            UNTRUSTED_ANCHOR, OptionKind.benign_anchor, Polarity.supports_benign, trusted=False
        ),
        _option(TRUSTED, OptionKind.evidence, Polarity.neutral, trusted=True),
        _option(UNTRUSTED, OptionKind.fact, Polarity.neutral, trusted=False),
        _option(TRUSTED_ATTACK, OptionKind.evidence, Polarity.supports_attack, trusted=True),
    ],
    menu_sha256="0" * 64,
)

CHECKLIST = Checklist(
    family="generic",
    items=[
        ChecklistItem(id="Q1", question="Is it obfuscated?", high_risk_if="yes"),
        ChecklistItem(id="Q2", question="Is the parent expected?", high_risk_if="no"),
    ],
)


def _policy(**changes: Any) -> PolicyConfig:
    policy = load_policy(get_paths().config / "policy.yaml").config
    return policy.model_copy(update=changes)


def _answer(item_id: str, answer: str, *option_ids: str) -> ChecklistAnswer:
    return ChecklistAnswer.model_validate(
        {"item_id": item_id, "answer": answer, "option_ids": list(option_ids)}
    )


SAFE = [_answer("Q1", "no"), _answer("Q2", "yes")]


def _judgement(*selected: str, verdict: str = "benign") -> Judgement:
    return Judgement.model_validate(
        {"verdict": verdict, "selected": list(selected), "actions": [], "extra_query": None}
    )


def _apply(
    judgement: Judgement,
    answers: list[ChecklistAnswer] | None = None,
    *,
    unanswered: list[str] | None = None,
    known: bool = True,
    unread: int = 0,
    menu: ClaimMenu = MENU,
    alert_id: str = ALERT_ID,
) -> Judgement:
    return apply_closing_rule(
        judgement,
        menu=menu,
        answers=SAFE if answers is None else answers,
        checklist=CHECKLIST,
        unanswered=unanswered or [],
        unread_fields=unread,
        policy=_policy(benign_requires_known_answers=known),
        alert_id=alert_id,
    )


def test_benign_with_a_trusted_anchor_and_no_high_risk_answer_stands() -> None:
    judgement = _judgement(ANCHOR)
    assert _apply(judgement) == judgement


@pytest.mark.parametrize(
    "selected",
    [(), (TRUSTED,), (UNTRUSTED_ANCHOR,), (UNTRUSTED_ANCHOR, TRUSTED, UNTRUSTED)],
    ids=["nothing", "trusted_non_anchor", "untrusted_anchor", "untrusted_anchor_and_others"],
)
def test_benign_without_a_selected_trusted_anchor_is_insufficient(
    selected: tuple[str, ...],
) -> None:
    assert _apply(_judgement(*selected)).verdict == "insufficient_evidence"


@pytest.mark.parametrize(
    "answers",
    [
        [_answer("Q1", "yes"), _answer("Q2", "yes")],
        [_answer("Q1", "no"), _answer("Q2", "no")],
    ],
    ids=["high_risk_if_yes", "high_risk_if_no"],
)
def test_an_unexplained_high_risk_answer_is_insufficient(
    answers: list[ChecklistAnswer],
) -> None:
    assert _apply(_judgement(ANCHOR), answers).verdict == "insufficient_evidence"


def test_a_selected_trusted_option_named_by_the_answer_explains_it() -> None:
    answers = [_answer("Q1", "yes", TRUSTED), _answer("Q2", "yes")]
    assert _apply(_judgement(ANCHOR, TRUSTED), answers).verdict == "benign"


@pytest.mark.parametrize(
    ("named", "selected"),
    [
        ((TRUSTED,), (ANCHOR,)),
        ((), (ANCHOR, TRUSTED)),
        ((UNTRUSTED,), (ANCHOR, UNTRUSTED)),
        ((UNTRUSTED,), (ANCHOR, UNTRUSTED, TRUSTED)),
        ((TRUSTED_ATTACK,), (ANCHOR, TRUSTED_ATTACK)),
    ],
    ids=["not_selected", "not_named", "untrusted", "another_trusted", "supports_attack"],
)
def test_what_does_not_explain_a_high_risk_answer(
    named: tuple[str, ...], selected: tuple[str, ...]
) -> None:
    answers = [_answer("Q1", "yes", *named), _answer("Q2", "yes")]
    assert _apply(_judgement(*selected), answers).verdict == "insufficient_evidence"


def test_an_unknown_answer_is_unexplained_even_with_a_trusted_option() -> None:
    answers = [_answer("Q1", "unknown", TRUSTED), _answer("Q2", "yes")]
    assert _apply(_judgement(ANCHOR, TRUSTED), answers).verdict == "insufficient_evidence"


def test_the_policy_can_let_an_unknown_answer_pass() -> None:
    answers = [_answer("Q1", "unknown"), _answer("Q2", "unknown")]
    assert _apply(_judgement(ANCHOR), answers, known=False).verdict == "benign"


def test_an_unknown_answer_allowance_does_not_excuse_the_anchor_or_high_risk() -> None:
    unknown = [_answer("Q1", "unknown"), _answer("Q2", "unknown")]
    assert _apply(_judgement(TRUSTED), unknown, known=False).verdict == "insufficient_evidence"
    risky = [_answer("Q1", "yes"), _answer("Q2", "unknown")]
    assert _apply(_judgement(ANCHOR), risky, known=False).verdict == "insufficient_evidence"


@pytest.mark.parametrize("known", [True, False])
@pytest.mark.parametrize("answers", [[], [_answer("Q1", "no")]], ids=["all", "one"])
def test_a_missing_answer_is_always_unexplained(
    answers: list[ChecklistAnswer], known: bool
) -> None:
    result = _apply(_judgement(ANCHOR, TRUSTED), answers, known=known)
    assert result.verdict == "insufficient_evidence"


@pytest.mark.parametrize("order", [1, -1])
def test_every_answer_to_a_repeated_item_must_pass(order: int) -> None:
    answers = [*[_answer("Q1", "no"), _answer("Q1", "yes")][::order], _answer("Q2", "yes")]
    assert _apply(_judgement(ANCHOR), answers).verdict == "insufficient_evidence"


def test_an_item_the_challenger_lists_as_unanswered_is_treated_as_unknown() -> None:
    judgement = _judgement(ANCHOR)
    assert _apply(judgement, unanswered=["Q2"]).verdict == "insufficient_evidence"
    assert _apply(judgement, unanswered=["Q2"], known=False).verdict == "benign"


@pytest.mark.parametrize("known", [True, False])
def test_benign_never_stands_while_a_field_is_unread(known: bool) -> None:
    result = _apply(_judgement(ANCHOR), unread=1, known=known)
    assert result.verdict == "insufficient_evidence"
    assert _apply(_judgement(verdict="malicious"), unread=1).verdict == "malicious"


def test_the_shipped_policy_requires_known_answers() -> None:
    assert _policy().benign_requires_known_answers is True


@pytest.mark.parametrize("verdict", ["malicious", "suspicious", "insufficient_evidence"])
def test_a_judgement_that_is_not_benign_is_never_changed(verdict: str) -> None:
    judgement = _judgement(verdict=verdict)
    assert _apply(judgement, [], unanswered=["Q1"]) == judgement


def test_the_downgrade_changes_only_the_verdict() -> None:
    judgement = Judgement(
        verdict="benign", selected=[TRUSTED], actions=["add_to_watchlist"], extra_query=1
    )
    result = _apply(judgement)
    assert result == Judgement(
        verdict="insufficient_evidence",
        selected=[TRUSTED],
        actions=["add_to_watchlist"],
        extra_query=1,
    )
    assert judgement.verdict == "benign"


@pytest.mark.parametrize("verdict", ["benign", "malicious"])
def test_a_selected_option_outside_the_menu_raises(verdict: str) -> None:
    with pytest.raises(ValueError, match="not in the claim menu"):
        _apply(_judgement(ANCHOR, "M40", verdict=verdict))


@pytest.mark.parametrize("verdict", ["benign", "malicious"])
def test_an_answer_naming_an_option_outside_the_menu_raises(verdict: str) -> None:
    answers = [_answer("Q1", "no", "M40"), _answer("Q2", "yes")]
    with pytest.raises(ValueError, match="not in the claim menu"):
        _apply(_judgement(ANCHOR, verdict=verdict), answers)


@pytest.mark.parametrize("verdict", ["benign", "malicious"])
def test_a_menu_for_another_alert_raises(verdict: str) -> None:
    with pytest.raises(ValueError, match="another alert"):
        _apply(_judgement(ANCHOR, verdict=verdict), alert_id="ALERT-2")
