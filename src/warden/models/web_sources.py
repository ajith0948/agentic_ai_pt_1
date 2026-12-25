"""Labelled web requests from public sources, and how the web layer did on them (§17.13)."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict

from warden.models.bench_v2 import BinaryLabel
from warden.models.web_request import WebRequest

LearningSource = Literal["github", "openappsec", "csic", "ecml", "vulnapps", "payloads"]


class _Model(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)


class LabelledRequest(_Model):
    """``group`` is a site, an application or a kind of attack; ``kind`` is for the report."""

    source: str
    group: str
    kind: str = ""
    label: BinaryLabel
    request: WebRequest


class WebResult(_Model):
    source: str
    number: int  # position in the source's sample
    group: str
    kind: str
    label: BinaryLabel
    ml: BinaryLabel
    ml_score: float
    reader: BinaryLabel | None
    second_look: BinaryLabel | None
    combined: BinaryLabel | None  # None: no answer, counted as wrong
    why: str
