"""The triage team (ARCHITECTURE §17.11): the host-log reader's answers, solved cases and the
judge's reply.

Every value is one word of a fixed list or a fact from the closed vocabulary, so nothing an attacker
wrote can travel on as text. An attacker can still steer which word is chosen: a decision made here
is a best guess for a person and closes nothing.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from warden.models.bench_v2 import BinaryLabel, Suite
from warden.models.facts import FactItem
from warden.models.request_reading import RequestAnswers, YesNo

_WORD_LIMIT = 200


class _Model(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class HostAnswers(BaseModel):
    """The host-log reader's reply. The order is the order in which the model answers."""

    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)

    program_kind: Literal[
        "windows_component",
        "known_vendor_software",
        "installer_or_updater",
        "admin_tool",
        "scripting_tool",
        "attack_tool",
        "unknown_program",
    ]
    action_kind: Literal[
        "ordinary_operation",
        "software_install_or_update",
        "administration",
        "discovery",
        "download_from_internet",
        "run_hidden_or_encoded_code",
        "credential_access",
        "persistence",
        "disable_or_evade_security",
        "lateral_movement",
        "damage_or_deletion",
        "unclear",
    ]
    location: Literal[
        "system_folder",
        "program_folder",
        "user_writable_folder",
        "network_or_remote",
        "not_shown",
    ]
    tool_used_for_unusual_purpose: YesNo
    downloads_or_runs_remote_content: YesNo
    hides_or_disguises_itself: YesNo
    ordinary_explanation: Literal["likely", "possible", "unlikely"]
    verdict: Literal["attack", "benign"]


class HostReading(_Model):
    """The answers, and how much of the events the reader was not shown."""

    answers: HostAnswers
    unread_events: int = Field(ge=0)
    unread_chars: int = Field(ge=0)


def fact_word(group: str, name: str, value: str) -> str:
    return f"{group}.{name}={value}"


class SolvedCase(_Model):
    """One alert whose right answer is known, as closed-vocabulary facts."""

    alert_id: str
    suite: Suite
    group: str  # used to leave out related cases; never shown to a model
    label: BinaryLabel
    family: str = Field(pattern=r"^[a-z_]{1,64}$")
    facts: tuple[str, ...]  # "group.name=value", sorted

    @field_validator("facts")
    @classmethod
    def _closed_vocabulary(cls, words: tuple[str, ...]) -> tuple[str, ...]:
        for word in words:
            group, _, rest = word[:_WORD_LIMIT].partition(".")
            name, _, value = rest.partition("=")
            # FactItem refuses anything outside the vocabulary.
            FactItem.model_validate({"fact_id": "X1", "group": group, "name": name, "value": value})
        return tuple(sorted(set(words)))


class SimilarCase(_Model):
    label: BinaryLabel
    closeness: float = Field(ge=0, le=1, allow_inf_nan=False)
    differs: tuple[str, ...]  # facts of the solved case that this alert does not have


class TriageVerdict(BaseModel):
    """The judge's reply."""

    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)

    verdict: Literal["attack", "benign"]


class TriageDecision(_Model):
    """What the team says about one alert. It is a best guess and never closes the alert."""

    verdict: BinaryLabel
    judge: BinaryLabel | None  # None: the counts settled it and no model was asked
    hostile_act: bool  # named by the reader or shown by the counts; it alone means "attack"
    reading: RequestAnswers | HostAnswers | None
    similar: tuple[SimilarCase, ...]

    @property
    def firm(self) -> bool:
        """Whether this "attack" stands when ``ml`` says "benign". On a web request the reader and
        the judge must both say so: there each alone raises too many false alarms (§17.11)."""
        if self.verdict != "attack":
            return False
        if isinstance(self.reading, RequestAnswers):
            return self.hostile_act and self.judge == "attack"
        return True
