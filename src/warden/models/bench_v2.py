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
# Where an attack member's attack-step names come from (windows suite).
StepSource = Literal["sigma_rule_tags", "tactic_folder"]


# The documented break-in of organisation Y in `real_web` (docs/BENCH_V2_DATA_FINDINGS.md): one
# password change and six steps on each of two rogue sites. Every other label there is automated
# password guessing or scanning.
_INTRUSION_STEP = re.compile(
    r"password_change|(?:add_vhost|make_directory|change_ownership|change_permissions|make_files"
    r"|delete_vhost)(?:_[12])?"
)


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
    # Instead of `split`: this share of files (by hash) is `dev`, the rest `calibration`.
    dev_share: float | None = Field(default=None, gt=0, lt=1)
    attack_steps: StepSource | None = None  # attack members of the windows suite only
    # Read about this many records of one file (benign windows members only), in ten blocks.
    max_records: int | None = Field(default=None, ge=500, strict=True)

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


class EventLine(_Model):  # one row of <suite root>/bench/event_lines.jsonl
    event_id: str = Field(min_length=1)
    source_file: str  # relative to the extraction root, POSIX separators
    line_no: int = Field(ge=1, strict=True)  # 1-based line in the source file

    _source_file = field_validator("source_file")(_relative_posix)


class EventLabel(_Model):  # one row of <suite root>/bench/event_labels.jsonl
    event_id: str = Field(min_length=1)
    source_file: str
    line_no: int = Field(ge=1, strict=True)  # 1-based line in the source file
    # attack-step names; rows exist only for attack events
    labels: list[str] = Field(min_length=1)


class FileParse(_Model):  # how much of one log file became events
    source_file: str
    lines: int = Field(ge=0)  # non-blank lines: records + malformed + skipped
    records: int = Field(ge=0)
    malformed: int = Field(ge=0)
    skipped: int = Field(ge=0)
    parse_rate: float | None  # records / lines; None for an empty file

    _source_file = field_validator("source_file")(_relative_posix)


class SourceFile(_Model):  # one row of <suite root>/bench/source_files.jsonl (windows)
    source_file: str  # <archive name>/<path in the archive>
    archive: str
    label: BinaryLabel  # the archive's role: every event of the file carries it
    attack_steps: list[str]  # empty for benign, and for an attack file without a known step
    split: SplitV2
    events: int = Field(ge=0)
    # What was read of the file: 64 KiB chunks, and records before the channel filter.
    chunks_total: int = Field(default=0, ge=0)
    chunks_taken: int = Field(default=0, ge=0)
    records_total: int = Field(default=0, ge=0)
    records_taken: int = Field(default=0, ge=0)

    _source_file = field_validator("source_file")(_relative_posix)


class AlertLabel(_Model):  # one row of <suite root>/bench/alert_labels.jsonl (windows)
    alert_id: str = Field(min_length=1)
    rule_id: str = Field(min_length=1)
    label: BinaryLabel | Literal["ambiguous"]
    attack_steps: list[str]
    archives: list[str] = Field(min_length=1)  # of the trigger events
    split: SplitV2 | None  # None: its events come from more than one split, so leave it out


class SuiteAlertLabel(_Model):  # one row of alert_labels.jsonl (real_alerts and real_web)
    # Unknown keys are ignored: the freeze has always read only these four.
    model_config = ConfigDict(frozen=True, extra="ignore")

    alert_id: str
    # "ambiguous" and "unlabelled" only in real_web
    label: BinaryLabel | Literal["ambiguous", "unlabelled"]
    # Untrusted text (a rule name from the dataset, or a folder name): only hashed for the split.
    group: str
    attack_steps: list[str] = Field(default_factory=list)  # real_alerts rows have none


class LabelRule(_Model):  # one rule of a real_web ground-truth file
    id: str = Field(min_length=1)
    ground_truth_label: str = Field(min_length=1)
    sensitivity: str = Field(min_length=1)
    # Plain substrings, all of which must match. Only a leading or trailing % is understood.
    filter: tuple[str, ...] = Field(min_length=1)

    @field_validator("filter")
    @classmethod
    def _plain_substrings(cls, patterns: tuple[str, ...]) -> tuple[str, ...]:
        for pattern in patterns:
            core = pattern.strip("%")
            if not core.strip() or "%" in core:
                raise ValueError(f"unknown filter form: {pattern!r}")
        return patterns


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

    @property
    def on_intrusion_step(self) -> bool:
        """Whether the alert covers a step of the documented break-in in `real_web`."""
        return self.suite == "real_web" and any(
            _INTRUSION_STEP.fullmatch(step) for step in self.attack_steps
        )


class BenchV2Manifest(_Model):
    version: Literal[2]
    suite: Suite
    generator_seed: int
    created_at: str
    source_sha256: dict[str, str]  # archive name -> sha256
    excluded_ambiguous: int
    items: list[BenchV2Item]


Method = Literal["rule", "novelty", "ml", "agents", "hybrid", "triage", "combined", "b0", "b1"]


class MethodResult(_Model):
    """One method's answer for one alert (ARCHITECTURE §17.8)."""

    alert_id: str
    suite: Suite
    split: SplitV2
    method: Method
    mode: Literal["blind", "informed"] | None
    prediction: BinaryLabel | None  # None = abstained
    score: float | None = Field(allow_inf_nan=False)
    latency_s: float = Field(ge=0, allow_inf_nan=False)
    calls: int = Field(ge=0)
    tokens: int = Field(ge=0)
    errors: list[str]
    # `agents` only: their own view before the closing rule and the gate, kept so that it can be
    # measured. It is never used to close or act on an alert; `prediction` is the outcome.
    opinion: BinaryLabel | None = None
    # `triage` only: whether its "attack" stands against a "benign" of `ml` (§17.11).
    firm: bool | None = None


class BakeoffWarmup(_Model):
    """The one unmeasured call that loads a candidate model (TASKS V4.8)."""

    name: str
    seconds: float = Field(ge=0, allow_inf_nan=False)
    answered: bool
