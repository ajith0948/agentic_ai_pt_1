"""Output of the quarantined request reader (ARCHITECTURE §17.6).

Every answer is one word of a fixed list, so nothing the reader saw can travel on as text. An
attacker can still steer which word is chosen: a reading may stop an alert from being closed, and is
never enough to close one.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

YesNo = Literal["yes", "no", "unclear"]


class RequestAnswers(BaseModel):
    """The reader's reply. The order is the order in which the model answers."""

    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)

    request_kind: Literal[
        "ordinary_application_call",
        "static_or_page_load",
        "api_or_data_exchange",
        "scanner_or_probe",
        "exploit_attempt",
        "unclear",
    ]
    suspicious_text_role: Literal[
        "none_present",
        "normal_data_of_the_application",
        "crafted_to_break_or_inject",
        "unclear",
    ]
    asks_for_file_or_path_it_should_not: YesNo
    runs_code_or_command: YesNo
    query_structure_is_altered: YesNo
    fits_the_detector_claim: YesNo
    response_effect: Literal[
        "refused_or_not_found", "normal_answer", "leaked_or_executed", "empty_or_unknown"
    ]
    verdict: Literal["attack", "benign"]


class RequestReading(BaseModel):
    """The answers, and how much of the request the reader was not shown."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    answers: RequestAnswers
    unread_request_chars: int = Field(ge=0)
