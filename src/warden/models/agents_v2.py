"""Multi-agent v2 models (ARCHITECTURE §17.6): the claim menu, the fact polarity table and the
replies of the proposer, challenger and judge.

The privileged models choose option numbers from the menu. Everything in an option is set by code.

A reply has no free text: every string is an enum or an id with a pattern and a maximum length,
every list has a maximum, and every field is required, so constrained decoding closes the object.
Whether an id exists for the case is checked by ``warden.security.output_guard``.
"""

from __future__ import annotations

from enum import StrEnum, auto
from typing import Annotated, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, model_validator

from warden.models.config_models import CHECKLIST_ID_PATTERN, MAX_CHECKLIST_ITEMS
from warden.models.facts import FactGroup, FactItem

MAX_MENU_OPTIONS = 40
MAX_OPTION_EVIDENCE = 10  # the limit on Claim.evidence_refs, which an option's ids become


class _Model(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class OptionKind(StrEnum):
    fact = auto()
    evidence = auto()
    technique = auto()
    benign_anchor = auto()
    ml_score = auto()
    rule_risk = auto()


class Polarity(StrEnum):
    supports_attack = auto()
    supports_benign = auto()
    neutral = auto()


class MenuOption(_Model):
    option_id: str = Field(pattern=r"^M([1-9]|[1-3][0-9]|40)$")
    kind: OptionKind
    polarity: Polarity
    fact_ids: list[str]
    evidence_ids: list[str] = Field(max_length=MAX_OPTION_EVIDENCE)
    technique_id: str | None  # from rule tags, behavior_technique_map, or a retrieved chunk
    kb_chunk_id: str | None  # only ids present in kb_context
    trusted: bool  # rests on T0 evidence, asset context, allowlist or TI


class ClaimMenu(_Model):
    alert_id: str
    options: list[MenuOption] = Field(max_length=MAX_MENU_OPTIONS)
    menu_sha256: str


_Values = Annotated[dict[str, Polarity], Field(min_length=1)]
_Names = Annotated[dict[str, _Values], Field(min_length=1)]


class FactPolarityTable(_Model):
    """``config/fact_polarity.yaml``: fact group, name and value to polarity."""

    version: Literal[1]
    polarity: dict[FactGroup, _Names]

    @model_validator(mode="after")
    def _only_known_facts(self) -> FactPolarityTable:
        for group, names in self.polarity.items():
            for name, values in names.items():
                for value in values:
                    # FactItem refuses a name or a value outside the closed vocabulary.
                    FactItem(fact_id="X1", group=group, name=name, value=value)
        return self


VerdictV2 = Literal["malicious", "suspicious", "benign", "insufficient_evidence"]

MAX_ANSWER_OPTIONS = 3
MAX_SELECTED = 8
MAX_UNANSWERED = 6
MAX_ACTIONS = 3
MAX_EXTRA_QUERY_MENU = 2  # the limit on InvestigationPlan.extra_query_menu


def _first_of_each(values: list[str]) -> list[str]:
    """A repeated id is one choice. Without this it could be counted as two supporting claims."""
    return list(dict.fromkeys(values))


_OptionId = Annotated[str, Field(pattern=r"^M([1-9]|[1-3][0-9]|40)$", max_length=3)]
_ItemId = Annotated[str, Field(pattern=CHECKLIST_ID_PATTERN, max_length=3)]
_ActionName = Annotated[str, Field(pattern=r"^[a-z][a-z_]{0,39}$", max_length=40)]
_Selection = Annotated[
    list[_OptionId], Field(max_length=MAX_SELECTED), AfterValidator(_first_of_each)
]


class _Reply(BaseModel):
    """A model's reply. Errors never quote the input, which is model output."""

    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)


class ChecklistAnswer(_Reply):
    item_id: _ItemId  # must be an id from the family checklist
    answer: Literal["yes", "no", "unknown"]
    option_ids: Annotated[
        list[_OptionId], Field(max_length=MAX_ANSWER_OPTIONS), AfterValidator(_first_of_each)
    ]  # must exist in the menu


class Proposal(_Reply):
    answers: list[ChecklistAnswer] = Field(max_length=MAX_CHECKLIST_ITEMS)
    selected: _Selection
    verdict: VerdictV2
    confidence: Literal["low", "medium", "high"]  # recorded, never used by the gate (ADR-011)


class Challenge(_Reply):
    agrees: bool
    counter_selected: _Selection
    # checklist ids the case does not settle
    unanswered: Annotated[
        list[_ItemId], Field(max_length=MAX_UNANSWERED), AfterValidator(_first_of_each)
    ]
    verdict: VerdictV2


class Judgement(_Reply):
    verdict: VerdictV2
    selected: _Selection
    actions: Annotated[
        list[_ActionName], Field(max_length=MAX_ACTIONS), AfterValidator(_first_of_each)
    ]  # action-catalogue names
    # index into plan.extra_query_menu, or None
    extra_query: int | None = Field(ge=0, le=MAX_EXTRA_QUERY_MENU - 1)
