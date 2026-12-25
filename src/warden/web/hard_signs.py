"""Hard signs: attack patterns that real visitors almost never send (ARCHITECTURE §17.13).

Most patterns also match ordinary text, so they are only features for the ML model. A few are
different: over many requests that people made on real web sites they practically never fire. A hit
of such a pattern stands, whatever a model thinks. Which ones these are is counted, not judged:
``web_general.count_hard_signs`` writes ``config/web_hard_signs.json`` from harmless traffic only.
"""

from __future__ import annotations

from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from warden.models.web_request import Place, WebRequest
from warden.web.signals import FAMILIES, SignalSet
from warden.web.values import request_values

# Every method a web page, an API or a file share uses. Anything else is typed by a tester.
_METHODS = frozenset(
    {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "QUERY", "PROPFIND", "PROPPATCH",
     "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK", "REPORT", "SEARCH", "PURGE"}
)  # fmt: skip
UNUSUAL_METHOD = "unusual_method"


class HardSign(BaseModel):
    """One pattern at one place, with how often harmless requests triggered it."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    rule_id: str = Field(pattern=r"^\d{6}$")
    place: Place
    real_hits: int = Field(ge=0)
    other_harmless_share: float = Field(ge=0, le=1)


class HardSigns(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    real_requests: int = Field(gt=0)
    real_sites: int = Field(gt=0)
    unusual_methods_seen: int = Field(ge=0)  # among those requests
    signs: tuple[HardSign, ...]


def hard_sign(signs: HardSigns, signals: SignalSet, request: WebRequest) -> str | None:
    """The kind of attack the first hard sign stands for, a fixed word, or None without one."""
    if unusual_method(request):
        return UNUSUAL_METHOD
    known = {(sign.rule_id, sign.place) for sign in signs.signs}
    for value in request_values(request):
        for rule in signals.matches(value.place, value.text):
            if (rule.rule_id, value.place) in known:
                return FAMILIES[rule.family]
    return None


def unusual_method(request: WebRequest) -> bool:
    return request.method not in _METHODS


def load_hard_signs(path: Path) -> HardSigns:
    return HardSigns.model_validate_json(path.read_bytes())
