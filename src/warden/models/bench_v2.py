"""WARDEN-Bench v2 contracts (ARCHITECTURE §17.2). Invalid values fail closed."""

from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

Suite = Literal["ait_rm", "ait_santos", "windows", "real_web", "real_alerts"]
SplitV2 = Literal["dev", "calibration", "test", "test_ood", "test_real"]
BinaryLabel = Literal["attack", "benign"]
SourceRole = Literal["attack", "benign", "mixed"]  # mixed = labelled per event
# "side": label, ground-truth and metadata files. Extracted, never ingested as events.
Loader = Literal["apache", "ssh", "evtx", "json", "secalert", "side"]


def _relative_posix(value: str) -> str:
    """A path that cannot leave the directory it is joined to."""
    parts = value.split("/")
    if "\\" in value or ":" in value or any(part in ("", ".", "..") for part in parts):
        raise ValueError(f"not a plain relative path: {value!r}")
    return value


class _Model(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class MemberRule(_Model):
    glob: str  # path pattern inside the archive
    loader: Loader
    year: int | None = None  # auth logs carry no year
    split: SplitV2 | None = None  # fixed split for this member's alerts (windows suite)

    _glob = field_validator("glob")(_relative_posix)


class ArchiveSource(_Model):
    name: str  # e.g. "ait-ldsv2-russellmitchell"
    suite: Suite
    url: str  # https only
    local: str  # path under <default data>/raw/
    size_bytes: int = Field(gt=0)
    sha256: str
    licence: str
    role: SourceRole
    members: list[MemberRule] = Field(min_length=1)

    _local = field_validator("local")(_relative_posix)

    @field_validator("url")
    @classmethod
    def _https_only(cls, value: str) -> str:
        if not value.startswith("https://"):
            raise ValueError("url must use https")
        return value

    @field_validator("sha256")
    @classmethod
    def _hex_digest(cls, value: str) -> str:
        if not re.fullmatch(r"[0-9a-f]{64}", value):
            raise ValueError("sha256 must be 64 lower-case hex characters")
        return value


class BenchV2Config(_Model):
    seed: int
    archives: list[ArchiveSource]


class EventLabel(_Model):  # one row of <suite root>/bench/event_labels.jsonl
    event_id: str
    source_file: str
    line_no: int  # 1-based line in the source file
    labels: list[str]  # attack-step names; rows exist only for attack events


class BenchV2Item(_Model):
    alert_id: str
    suite: Suite
    family: str
    # "unlabelled" only in real_web: no dataset rule matched
    label: BinaryLabel | Literal["unlabelled"]
    attack_steps: list[str]  # empty for benign
    group: str  # the unit that is never split
    split: SplitV2
    sha256: str  # eval.bench_builder.alert_sha256(alert)


class BenchV2Manifest(_Model):
    version: Literal[2]
    suite: Suite
    generator_seed: int
    created_at: str
    source_sha256: dict[str, str]  # archive name -> sha256
    excluded_ambiguous: int
    items: list[BenchV2Item]
