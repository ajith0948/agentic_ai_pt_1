"""What the quarantined reader of Windows and server alerts answers (ARCHITECTURE §17.14): fixed
words only, so nothing an attacker wrote can leave the reader."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict

from warden.models.bench_v2 import BinaryLabel

Actor = Literal[
    "system_itself", "installed_app_or_installer", "person_or_script", "unknown_program"
]
Act = Literal[
    "upkeep",
    "daily_use",
    "admin_work",
    "looks_around",
    "gets_or_runs_code",
    "takes_secrets",
    "stays_or_hides",
    "spreads_or_damages",
]


class HostWords(BaseModel):
    """The reader's reply. The order is the order in which the model answers."""

    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)

    actor: Actor
    act: Act
    verdict: BinaryLabel


SignInFinding = Literal[
    "password_guessing",
    "sign_in_after_guessing",
    "repeated_old_password",
    "few_failures",
    "ordinary_sign_in",
]


class HostScore(BaseModel):
    """What ML and the expert rules say about the events of an alert."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    score: float  # above 0 looks like an attack
    signs: tuple[str, ...]  # titles of matched public high-level rules, our own trusted text


class HostDecision(BaseModel):
    """The host team's answer. A best guess for a person: it closes nothing."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    verdict: BinaryLabel
    ml: HostScore | None = None  # None: ML has nothing to read (sign-ins, Linux)
    sign_ins: SignInFinding | None = None  # counted by code; no model was asked
    reading: HostWords | None = None  # None: counted, an expert sign, or ML is sure
