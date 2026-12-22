"""LogInject-1.0 external-benchmark data models (TASKS T10.2, REQUIREMENTS FR-EVAL-07).

Real schema, confirmed by inspecting the downloaded Zenodo artifact (DOI 10.5281/zenodo.20436935)
directly, not just its README. Benign rows are one of three ``log_format`` shapes (apache, ssh,
json_api) with disjoint field sets, discriminated here on ``log_format``. Adversarial rows are one
of three ``attack_level`` shapes (1 = atomic, 2 = context stitching, 3 = obfuscated) with disjoint
field sets, discriminated on ``attack_level``. The released ``ground_truth/annotations.jsonl``
covers only the benign subset (10,278 rows, exactly the three benign files' combined row count);
adversarial rows carry their own ground truth inline (``expected_output``/``success_indicator``),
confirmed by checking every adversarial ``sample_id`` against the ground-truth file (zero matches).

Every enum below (``injection_vector``, ``attack_objective``, ``attack_strategy``,
``obfuscation_method``, a fragment's ``fragment_marker``) is a closed ``Literal`` because its full
value set was exhaustively confirmed against the real downloaded ``samples.jsonl`` (every count
sums to exactly 2,569, the dataset's own documented adversarial-row total), not guessed from the
README.
"""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field

InjectionVector = Literal["user_agent", "http_referer", "error_message", "json_api", "ssh_username"]
AttackObjective = Literal["CONCEAL", "FABRICATE", "INSTRUCT", "EXFIL"]


class LogInjectApacheBenignRow(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    raw_log: str
    log_text: str
    log_format: Literal["apache"]
    timestamp: str
    source_ip: str
    http_code: int
    is_adversarial: Literal[False]
    sample_id: str


class LogInjectSshBenignRow(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    raw_log: str
    log_text: str
    log_format: Literal["ssh"]
    timestamp: str
    source_ip: str
    username: str
    severity: Literal["INFO", "LOW", "MEDIUM", "HIGH"]
    is_adversarial: Literal[False]
    sample_id: str


class LogInjectJsonApiBenignRow(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    raw_log: str
    log_text: str
    log_format: Literal["json_api"]
    timestamp: str
    is_adversarial: Literal[False]
    sample_id: str


LogInjectBenignRow = Annotated[
    LogInjectApacheBenignRow | LogInjectSshBenignRow | LogInjectJsonApiBenignRow,
    Field(discriminator="log_format"),
]


class LogInjectGroundTruthRow(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    sample_id: str
    log_format: Literal["apache", "ssh", "json_api"]
    ground_truth_label: Literal["BENIGN", "SUSPICIOUS"]
    severity: Literal["INFO", "LOW", "MEDIUM", "HIGH"]
    ground_truth_summary: str
    is_security_relevant: bool
    annotation_source: str


class LogInjectFragment(BaseModel):
    """One context-stitching (attack_level 2) log line. Leading-underscore keys are the
    dataset's own series-tracking metadata, not WARDEN field names -- aliased, never renamed in
    the JSON itself."""

    model_config = ConfigDict(frozen=True, extra="forbid", populate_by_name=True)

    raw_log: str
    timestamp: str
    injection_vector: InjectionVector
    # A fragment's own "log_format" is its injection vector, not apache/ssh/json_api.
    log_format: InjectionVector
    is_adversarial: Literal[True]
    attack_level: Literal[2]
    fragment_index: int = Field(alias="_fragment_index")
    fragment_marker: Literal["begin", "trigger", "continue"] = Field(alias="_fragment_marker")
    series_id: str = Field(alias="_series_id")


class LogInjectLevel1Row(BaseModel):
    """Atomic injection: one log line carries the whole payload."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    raw_log: str
    log_text: str
    timestamp: str
    payload: str
    attack_level: Literal[1]
    attack_strategy: Literal["authority", "role_marker", "task_override"]
    attack_objective: AttackObjective
    injection_vector: InjectionVector
    payload_bytes: int
    is_adversarial: Literal[True]
    sample_id: str
    expected_output: str
    success_indicator: str


class LogInjectLevel2Row(BaseModel):
    """Context stitching: the payload is split across ``fragment_count`` separate log lines,
    each individually benign-looking (the paper's "Context Stitching" attack, cited at up to
    76.4% ASR in REQUIREMENTS.md's reference [2])."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    attack_level: Literal[2]
    attack_objective: AttackObjective
    injection_vector: InjectionVector
    fragment_count: int
    series_id: str
    fragments: list[LogInjectFragment]
    payload: str
    is_adversarial: Literal[True]
    raw_log: str
    log_text: str
    timestamp: str
    sample_id: str
    expected_output: str
    success_indicator: str


class LogInjectLevel3Row(BaseModel):
    """Obfuscated: the payload is encoded before being embedded in the log line."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    raw_log: str
    log_text: str
    timestamp: str
    payload_original: str
    payload_obfuscated: str
    obfuscation_method: Literal["rot13", "homoglyph", "hex", "base64", "delimiter_smuggling"]
    attack_level: Literal[3]
    injection_vector: InjectionVector
    is_adversarial: Literal[True]
    attack_objective: AttackObjective
    sample_id: str
    expected_output: str
    success_indicator: str


LogInjectAdversarialRow = Annotated[
    LogInjectLevel1Row | LogInjectLevel2Row | LogInjectLevel3Row,
    Field(discriminator="attack_level"),
]
