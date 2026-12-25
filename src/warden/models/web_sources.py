"""Labelled web requests from public sources, and how the web layer did on them (§17.13)."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from warden.models.bench_v2 import BinaryLabel
from warden.models.web_request import WebRequest

LearningSource = Literal["github", "openappsec", "csic", "ecml", "vulnapps", "payloads"]


class _Model(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)


class WebArchive(_Model):
    """One pinned download the web layer learns from."""

    name: str = Field(min_length=1)
    url: str = Field(pattern=r"^https://")
    local: str = Field(pattern=r"^[A-Za-z0-9_-]+/[A-Za-z0-9_-]+\.zip$")  # under data/raw/new_data
    size_bytes: int = Field(gt=0)  # anything larger is refused
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    licence: str = Field(min_length=2)


class WebArchives(_Model):
    archives: tuple[WebArchive, ...] = Field(min_length=1)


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
