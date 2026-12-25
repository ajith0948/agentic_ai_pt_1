"""What the two quarantined web readers answer (ARCHITECTURE §17.13).

The first reader answers in fixed words only. The second one writes a sentence before its verdict,
because that makes a small model more accurate. That sentence quotes an attacker, so the code that
asks drops it at once and only the verdict leaves the module.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from warden.models.bench_v2 import BinaryLabel
from warden.models.web_request import WebScore

Payload = Literal[
    "normal_text_or_number",
    "normal_app_data",
    "broken_syntax_test",
    "code_or_commands",
    "path_to_hidden_file",
]
AttackKind = Literal[
    "none",
    "sql_or_query_injection",
    "script_injection",
    "file_or_path_access",
    "command_execution",
    "code_or_object_injection",
    "fetches_remote_address",
    "probe_for_weak_page",
]


class _Reply(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)


class WebAnswers(_Reply):
    """The first reader's reply. The order is the order in which the model answers."""

    payload: Payload
    kind: AttackKind
    verdict: BinaryLabel


class WebSecondLook(_Reply):
    """The second reader's reply. ``value`` and ``what_it_would_do`` are untrusted text."""

    value: str = Field(max_length=600)
    what_it_would_do: str = Field(max_length=900)
    verdict: BinaryLabel


class WebDecision(BaseModel):
    """The web team's answer. A best guess for a person: it closes nothing."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    verdict: BinaryLabel
    ml: WebScore
    known_here: bool = False  # people of this site answered the pattern; no model was asked
    reading: WebAnswers | None
    second_look: BinaryLabel | None  # None: ML and the first reader agreed
