"""Argument types for the tool servers (ARCHITECTURE §10, TASKS T5.1).

Every argument is checked twice: by FastMCP when a call arrives over stdio, and by ``validated`` in
the in-process functions. The limits are the same in both places. The Tool Broker (T5.2) will check
them a third time before a call leaves the process.
"""

from __future__ import annotations

from typing import Annotated, Any

from pydantic import Field, TypeAdapter

CASE_ID_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9._\-]{0,127}$"
ENTITY_HANDLE_PATTERN = r"^\$[HUPI]\d{1,6}$"  # host, user, process, IP. Field handles are not used.
EVENT_CODE_PATTERN = r"^\d{1,5}$"
RULE_ID_PATTERN = (
    r"^(WARDEN-CUSTOM-[A-Za-z0-9\-]{1,80}"
    r"|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})$"
)

CaseId = Annotated[str, Field(pattern=CASE_ID_PATTERN, description="Alert id of the case.")]
EntityHandle = Annotated[
    str, Field(pattern=ENTITY_HANDLE_PATTERN, description="A $H, $U, $P or $I handle.")
]
EventCode = Annotated[str, Field(pattern=EVENT_CODE_PATTERN)]
EventCodeList = Annotated[list[EventCode], Field(max_length=20)]
WindowMinutes = Annotated[
    int, Field(ge=1, le=1440, description="Minutes either side of the case's first and last seen.")
]
LookbackDays = Annotated[int, Field(ge=1, le=365)]
RuleId = Annotated[str, Field(pattern=RULE_ID_PATTERN)]
QueryText = Annotated[str, Field(min_length=1, max_length=500)]
TopK = Annotated[int, Field(ge=1, le=10)]
ApprovalToken = Annotated[
    str,
    Field(
        min_length=1,
        max_length=4096,
        description="Canonical JSON of a signed Approval (ARCHITECTURE §11.2).",
    ),
]


def validated[T](annotated: Any, value: T) -> T:
    """Check ``value`` against an argument type. Raises ``pydantic.ValidationError`` on failure."""
    result: T = TypeAdapter(annotated).validate_python(value)
    return result
