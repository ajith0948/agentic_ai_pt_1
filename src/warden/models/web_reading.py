"""What the quarantined web reader answers (ARCHITECTURE §17.13): fixed words only, so nothing an
attacker wrote can leave the reader."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict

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


class WebAnswers(BaseModel):
    """The reader's reply. The order is the order in which the model answers."""

    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)

    payload: Payload
    kind: AttackKind
    verdict: BinaryLabel


class WebDecision(BaseModel):
    """The web team's answer. A best guess for a person: it closes nothing."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    verdict: BinaryLabel
    ml: WebScore
    known_here: bool = False  # people of this site answered the pattern; no model was asked
    hard_sign: str | None = None  # the kind of a pattern that real visitors almost never send
    reading: WebAnswers | None  # None: known here, a hard sign, or ML is sure
