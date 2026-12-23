"""The closing burden (ARCHITECTURE §17.6, FR-AG2-04): when a ``benign`` judgement may stand.
Code only; it can turn ``benign`` into ``insufficient_evidence`` and nothing else.

``benign`` stands only if all hold:

- A selected option is a ``benign_anchor`` with ``trusted`` set.
- Every checklist item is settled. It has an answer, and an answer equal to ``high_risk_if`` is
  explained: the answer names a selected option that is trusted and does not itself support
  attack. With ``benign_requires_known_answers``, neither an ``unknown`` answer nor an item the
  challenger lists as unanswered is settled.
- The Field Analyst was given every untrusted field of the case. Whoever writes the log chooses how
  much of it there is, so text that nobody read must not help to close an alert.
"""

from __future__ import annotations

from collections.abc import Collection, Iterable, Sequence

from warden.models.agents_v2 import (
    ChecklistAnswer,
    ClaimMenu,
    Judgement,
    MenuOption,
    OptionKind,
    Polarity,
)
from warden.models.config_models import Checklist, ChecklistItem, PolicyConfig


def options_by_id(
    menu: ClaimMenu, *, alert_id: str, option_ids: Iterable[str]
) -> dict[str, MenuOption]:
    """The menu's options by id. A menu for another alert, or an id it does not hold, raises
    ``ValueError``: the case stops rather than deciding on the wrong options."""
    if menu.alert_id != alert_id:
        raise ValueError("the claim menu is for another alert")
    options = {option.option_id: option for option in menu.options}
    if not options.keys() >= set(option_ids):
        raise ValueError("an option id is not in the claim menu")
    return options


def _is_settled(
    item: ChecklistItem,
    answers: Sequence[ChecklistAnswer],
    explains: set[str],
    unanswered: Collection[str],
    require_known: bool,
) -> bool:
    given = [answer for answer in answers if answer.item_id == item.id]
    if not given or (require_known and item.id in unanswered):
        return False
    for answer in given:
        if answer.answer == "unknown":
            if require_known:
                return False
        elif answer.answer == item.high_risk_if and explains.isdisjoint(answer.option_ids):
            return False
    return True


def apply_closing_rule(
    j: Judgement,
    *,
    menu: ClaimMenu,
    answers: Sequence[ChecklistAnswer],
    checklist: Checklist,
    unanswered: Collection[str],
    unread_fields: int,
    policy: PolicyConfig,
    alert_id: str,
) -> Judgement:
    """``j``, or ``j`` as ``insufficient_evidence`` when it is ``benign`` without meeting the
    burden. ``answers`` are the proposer's, ``unanswered`` the challenger's,
    ``unread_fields`` the count from ``fields_to_read``."""
    named = (option_id for answer in answers for option_id in answer.option_ids)
    options = options_by_id(menu, alert_id=alert_id, option_ids=[*j.selected, *named])
    if j.verdict != "benign":
        return j
    selected = [options[option_id] for option_id in j.selected]
    anchored = any(o.kind is OptionKind.benign_anchor and o.trusted for o in selected)
    explains = {
        o.option_id for o in selected if o.trusted and o.polarity is not Polarity.supports_attack
    }
    settled = all(
        _is_settled(item, answers, explains, unanswered, policy.benign_requires_known_answers)
        for item in checklist.items
    )
    if anchored and settled and unread_fields == 0:
        return j
    return j.model_copy(update={"verdict": "insufficient_evidence"})
