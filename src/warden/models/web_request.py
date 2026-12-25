"""One web request and its single values (ARCHITECTURE §17.13).

Every string here was written by whoever sent the request and is untrusted (tier T2). It may go to
the local ML model and, spotlighted, to the quarantined web reader. It never reaches a judge.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from warden.models.bench_v2 import BinaryLabel

Place = Literal["path", "name", "argument", "cookie", "header"]


class _Model(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)


class WebRequest(_Model):
    method: str
    url: str  # path and query, as sent
    headers: tuple[tuple[str, str], ...] = ()
    body: str = ""


class RequestValue(_Model):
    """``text`` as sent. ``name`` is the parameter, cookie, header or JSON key that held it."""

    place: Place
    name: str = ""
    text: str


class SignalRule(_Model):
    """One pattern of the OWASP Core Rule Set, used as a feature and never as a verdict."""

    rule_id: str = Field(pattern=r"^\d{6}$")
    family: str = Field(pattern=r"^\d{3}$")
    level: int = Field(ge=1, le=4)  # the rule set's own paranoia level
    places: tuple[Place, ...]
    transforms: tuple[str, ...]
    pattern: str
    ignore_case: bool


class SignalRules(_Model):
    source: str
    license: str
    left_out: tuple[str, ...]  # rule ids that are too slow on hostile text or match any text
    rules: tuple[SignalRule, ...]


class SiteAnswer(_Model):
    """One person's answer about one recurring pattern of a site. The pattern is a hash."""

    pattern: str = Field(pattern=r"^[0-9a-f]{64}$")
    label: BinaryLabel
    run_id: str = ""  # the shadow run it was given in


class WebScore(_Model):
    """What ML says about a request: the score of its worst value. Above 0 means attack."""

    score: float
    signals: tuple[str, ...] = ()  # families that fired on that value, for a person to read
    place: Place | None = None
