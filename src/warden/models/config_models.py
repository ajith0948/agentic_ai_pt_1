"""Validated schemas for every ``config/*.yaml`` file (TECH_DECISIONS ADR-017).

Loading a config that fails validation must stop startup with a clear message (FR-GOV-01).
Cross-file checks (for example, a suppression field must be T0 in the provenance map) live in
the loaders, which have both files in hand.
"""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from warden.models.events import Tier

_TOOL_NAME = re.compile(r"^(siem|intel|assets|kb|response)\.[a-z_]+$")
REQUIRED_ROLES = frozenset(
    {
        "field_analyst",
        "behavioral_analyst",
        "adjudicator",
        "baseline",
    }
)
# Accepted but not required. The first two are hosted-only and not shipped (ADR-022). The last four
# belong to v2 (ARCHITECTURE §17.6); the v1 graph runs without them.
OPTIONAL_ROLES = frozenset(
    {
        "injection_classifier",
        "embeddings",
        "embeddings_local",
        "request_reader",
        "host_reader",
        "triage_judge",
        "web_reader",
        "web_second_reader",
        "proposer",
        "challenger",
        "judge",
    }
)
ROLE_NOT_CONFIGURED = "role not configured: local-only (ADR-022)"
WEIGHT_TOLERANCE = 1e-9
# The graph's node names (ARCHITECTURE §5.1). A test checks this set against graph/build.py.
GRAPH_NODES: frozenset[str] = frozenset(
    {
        "load_case",
        "sentinel",
        "fast_path",
        "field_analyst",
        "plan",
        "gather",
        "retrieve_kb",
        "behavioral_analyst",
        "adjudicator",
        "build_menu",
        "proposer",
        "challenger",
        "judge",
        "extra_gather",
        "to_verdict",
        "citation_verifier",
        "gate",
        "human_review",
        "execute",
        "needs_human",
        "report",
    }
)


# --------------------------------------------------------------------------- policy.yaml
class Thresholds(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    contain_threshold: float = Field(ge=0.0, le=1.0)
    escalate_threshold: float = Field(ge=0.0, le=1.0)
    benign_close_threshold: float = Field(ge=0.0, le=1.0)


class ActionSpec(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str
    tier: Literal[0, 1, 2, 3]
    reversible: bool
    notes: str = ""


class SlotWeights(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    malicious: dict[str, float]
    benign: dict[str, float]

    @field_validator("malicious", "benign")
    @classmethod
    def _weights_sum_to_one(cls, weights: dict[str, float]) -> dict[str, float]:
        if not weights:
            raise ValueError("a slot set must define at least one slot")
        if any(weight < 0 for weight in weights.values()):
            raise ValueError("slot weights must be non-negative")
        total = sum(weights.values())
        if abs(total - 1.0) > WEIGHT_TOLERANCE:
            raise ValueError(f"slot weights must sum to 1.0, got {total}")
        return weights


class PolicyConfig(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    version: str
    auto_execute_enabled: bool
    thresholds: Thresholds
    slots: SlotWeights
    actions: list[ActionSpec]
    crown_jewel_roles: list[str]
    internal_cidrs: list[str]
    # The v2 closing rule (ARCHITECTURE §17.6): an "unknown" checklist answer blocks "benign".
    benign_requires_known_answers: bool = True

    @field_validator("internal_cidrs")
    @classmethod
    def _valid_cidrs(cls, cidrs: list[str]) -> list[str]:
        for cidr in cidrs:
            ipaddress.ip_network(cidr, strict=True)
        return cidrs

    @model_validator(mode="after")
    def _unique_actions(self) -> PolicyConfig:
        names = [action.name for action in self.actions]
        if len(names) != len(set(names)):
            raise ValueError("action names must be unique")
        return self

    def action(self, name: str) -> ActionSpec | None:
        return next((spec for spec in self.actions if spec.name == name), None)


# --------------------------------------------------------------------------- models.yaml
class ModelRoute(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    provider: Literal["gemini", "groq", "openrouter", "ollama"]
    model: str
    structured_method: Literal["json_schema", "function_calling"] = "json_schema"
    max_tokens: int = Field(gt=0)
    timeout_s: float = Field(gt=0)
    rpm: int = Field(gt=0)
    rpd: int = Field(gt=0)
    tpm: int | None = Field(default=None, gt=0)
    tpd: int | None = Field(default=None, gt=0)
    # Ollama only. None leaves the option unsent, so a model without it is unaffected.
    think: bool | None = None
    num_ctx: int | None = Field(default=None, gt=0)


class CandidateRoute(ModelRoute):
    """A local model the bake-off compares (ARCHITECTURE §17.6). Never a hosted one."""

    name: str = Field(min_length=1)
    provider: Literal["ollama"]


class ModelsConfig(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    roles: dict[str, list[ModelRoute]]
    candidates: list[CandidateRoute] = Field(default_factory=list)

    @field_validator("candidates")
    @classmethod
    def _unique_candidate_names(cls, candidates: list[CandidateRoute]) -> list[CandidateRoute]:
        names = [candidate.name for candidate in candidates]
        if len(names) != len(set(names)):
            raise ValueError("candidate names must be unique")
        return candidates

    @model_validator(mode="after")
    def _required_roles(self) -> ModelsConfig:
        missing = REQUIRED_ROLES - set(self.roles)
        if missing:
            raise ValueError(f"models.yaml is missing roles: {sorted(missing)}")
        unknown = set(self.roles) - REQUIRED_ROLES - OPTIONAL_ROLES
        if unknown:
            raise ValueError(f"models.yaml names unknown roles: {sorted(unknown)}")
        empty = [role for role, chain in self.roles.items() if not chain]
        if empty:
            raise ValueError(f"roles with no provider chain: {sorted(empty)}")
        return self


# --------------------------------------------------------------------------- provider_policy.yaml
PolicyProvider = Literal["ollama", "gemini", "groq", "openrouter", "virustotal", "abuseipdb"]
# Every processing stage the policy governs. A stage must be declared explicitly (an empty list
# means "no provider may be used"), so omitting one can never be read as "anything goes".
POLICY_STAGES: frozenset[str] = frozenset(
    {
        "field_analyst",
        "behavioral_analyst",
        "adjudicator",
        "request_reader",
        "host_reader",
        "triage_judge",
        "web_reader",
        "web_second_reader",
        "proposer",
        "challenger",
        "judge",
        "kb_retrieval",
        "injection_classifier",
        "threat_intel",
    }
)


class ProviderPolicyConfig(BaseModel):
    """Which providers each processing stage may use (``config/provider_policy.yaml``). The
    preflight compares this against the routes that are actually active in the effective
    settings and ``models.yaml``; a route to a provider the policy does not list is refused."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    stages: dict[str, list[PolicyProvider]]
    # The local KB index automatic processing may use when ``WARDEN_KB_LOCAL_ONLY`` is on.
    kb_local_index: Literal["local", "enriched"] = "enriched"

    @model_validator(mode="after")
    def _every_stage_declared(self) -> ProviderPolicyConfig:
        unknown = set(self.stages) - POLICY_STAGES
        missing = POLICY_STAGES - set(self.stages)
        if unknown or missing:
            raise ValueError(
                f"provider_policy.yaml stages must be exactly {sorted(POLICY_STAGES)}; "
                f"unknown={sorted(unknown)} missing={sorted(missing)}"
            )
        return self


# --------------------------------------------------------------------------- field_provenance.yaml
class ProvenanceRule(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    source: Literal["evtx", "json", "apache", "ssh", "*"] = "*"
    channel: str | None = None  # exact match, or a glob when it contains '*'
    event_code: str | None = None
    path_glob: str  # fnmatch-style glob over the flattened field path
    tier: Tier


class ProvenanceConfig(BaseModel):
    """First matching rule wins. A field no rule matches is T2 (FR-ING-05)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    rules: list[ProvenanceRule]
    default_tier: Literal[2] = 2


# --------------------------------------------------------------------------- alert_families.yaml
class FamilyRule(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    rule_id: str | None = None
    tag: str | None = None
    family: str

    @model_validator(mode="after")
    def _one_selector(self) -> FamilyRule:
        if (self.rule_id is None) == (self.tag is None):
            raise ValueError("set exactly one of rule_id or tag")
        return self


class AlertFamiliesConfig(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    rules: list[FamilyRule]
    default_family: str = "generic"


# --------------------------------------------------------------------------- playbooks/*.yaml
# The only references a playbook argument may use (ARCHITECTURE §10.1). Each one resolves inside the
# case: an entity handle, a T0 rule id, or a validated IOC. Any other "$" string is refused.
PLAYBOOK_REFERENCES = frozenset({"alert.host", "alert.rule_id", "trigger.process", "trigger.user"})
IOC_REFERENCE_TYPES = frozenset({"ipv4", "ipv6", "domain", "md5", "sha1", "sha256"})
MAX_FAN_OUT = 10
PlaybookArg = str | int | list[str]


def ioc_reference_type(value: object) -> str | None:
    """The IOC type a playbook argument fans out over, or None if it is not an IOC reference."""
    if isinstance(value, str) and value.startswith("$iocs."):
        return value.removeprefix("$iocs.")
    return None


class PlaybookStep(BaseModel):
    """One planned call. An argument is a literal or a reference. An IOC reference fans the step out
    over the case's validated IOCs, so such a step must set ``max`` (at most ``MAX_FAN_OUT``)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    tool: str
    args: dict[str, PlaybookArg]
    when: Literal["always", "has_field"] = "always"
    max: int | None = Field(default=None, gt=0, le=MAX_FAN_OUT)

    @field_validator("tool")
    @classmethod
    def _tool_format(cls, tool: str) -> str:
        if not _TOOL_NAME.match(tool):
            raise ValueError(f"tool {tool!r} is not of the form server.tool_name")
        return tool

    @field_validator("args")
    @classmethod
    def _references_are_known(cls, args: dict[str, PlaybookArg]) -> dict[str, PlaybookArg]:
        for name, value in args.items():
            if not (isinstance(value, str) and value.startswith("$")):
                continue
            ioc_type = ioc_reference_type(value)
            if ioc_type is not None:
                if ioc_type not in IOC_REFERENCE_TYPES:
                    raise ValueError(f"argument {name!r} names an unknown IOC type")
            elif value.removeprefix("$") not in PLAYBOOK_REFERENCES:
                raise ValueError(f"argument {name!r} has an unknown reference")
        return args

    @model_validator(mode="after")
    def _fan_out_is_bounded(self) -> PlaybookStep:
        fan_outs = [value for value in self.args.values() if ioc_reference_type(value) is not None]
        if len(fan_outs) > 1:
            raise ValueError("a step may take at most one IOC reference")
        if fan_outs and self.max is None:
            raise ValueError("an IOC reference fans out, so the step needs max")
        if not fan_outs and self.max is not None:
            raise ValueError("max applies only to an IOC reference")
        return self


class Playbook(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    family: str = Field(min_length=1)
    steps: list[PlaybookStep] = Field(min_length=1)
    extra_query_menu: list[str] = Field(default_factory=list, max_length=2)

    @field_validator("extra_query_menu")
    @classmethod
    def _menu_format(cls, menu: list[str]) -> list[str]:
        for tool in menu:
            if not _TOOL_NAME.match(tool):
                raise ValueError(f"menu tool {tool!r} is not of the form server.tool_name")
        return menu


# --------------------------------------------------------------------------- checklists/*.yaml
MAX_CHECKLIST_ITEMS = 12
CHECKLIST_ID_PATTERN = r"^Q([1-9]|1[0-2])$"


class ChecklistError(ValueError):
    """A checklist file is missing or malformed. The case must stop (fail closed)."""


class ChecklistItem(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    id: str = Field(pattern=CHECKLIST_ID_PATTERN, max_length=3)
    question: str = Field(min_length=1, max_length=200)
    high_risk_if: Literal["yes", "no"]  # the answer the closing rule must see explained

    @field_validator("high_risk_if", mode="before")
    @classmethod
    def _yaml_boolean(cls, value: Any) -> Any:
        """YAML reads an unquoted ``yes`` or ``no`` as a boolean."""
        if isinstance(value, bool):
            return "yes" if value else "no"
        return value


class Checklist(BaseModel):
    """The trusted, hand-written questions for one alert family (ARCHITECTURE §17.6)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    family: str = Field(min_length=1)
    items: list[ChecklistItem] = Field(min_length=1, max_length=MAX_CHECKLIST_ITEMS)

    @model_validator(mode="after")
    def _unique_ids(self) -> Checklist:
        ids = [item.id for item in self.items]
        if len(ids) != len(set(ids)):
            raise ValueError("checklist item ids must be unique")
        return self


def load_checklist(path: Path) -> Checklist:
    """Read ``config/checklists/<family>.yaml``. The family must be the file's name."""
    try:
        raw: Any = yaml.safe_load(path.read_text(encoding="utf-8"))
        checklist = Checklist.model_validate(raw)
    except (OSError, yaml.YAMLError, ValueError) as error:
        raise ChecklistError(f"cannot load {path.name}: {error}") from error
    if checklist.family != path.stem:
        raise ChecklistError(f"{path.name} declares another family")
    return checklist


# --------------------------------------------------------------------------- tool_policy.yaml
class ToolPolicyConfig(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    node_allowlist: dict[str, list[str]]  # graph node -> tools it may call; absent node = no tools
    # Private ranges. A validated IP inside one of these is never sent to an external service.
    internal_cidrs: list[str] = Field(min_length=1)
    rate_limit_rpm: dict[str, int] = Field(default_factory=dict)  # per tool; enforced by the broker
    timeout_s: float = Field(default=10.0, gt=0)

    @field_validator("node_allowlist")
    @classmethod
    def _tools_well_formed(cls, allowlist: dict[str, list[str]]) -> dict[str, list[str]]:
        for node, tools in allowlist.items():
            if node not in GRAPH_NODES:
                raise ValueError(f"{node!r} is not a graph node")
            for tool in tools:
                if not _TOOL_NAME.match(tool):
                    raise ValueError(f"node {node!r} lists malformed tool {tool!r}")
        return allowlist

    @field_validator("rate_limit_rpm")
    @classmethod
    def _limits_name_tools(cls, limits: dict[str, int]) -> dict[str, int]:
        for tool in limits:
            if not _TOOL_NAME.match(tool):
                raise ValueError(f"rate limit names malformed tool {tool!r}")
        return limits

    @field_validator("internal_cidrs")
    @classmethod
    def _cidrs_parse(cls, cidrs: list[str]) -> list[str]:
        for cidr in cidrs:
            try:
                ipaddress.ip_network(cidr, strict=True)
            except ValueError as exc:
                raise ValueError(f"{cidr!r} is not a network in CIDR form") from exc
        return cidrs


# --------------------------------------------------------------------------- suppressions.yaml
# Alert-level (not per-event) fields a condition may reference, resolved from the Alert model
# instead of a NormalizedEvent's fields. All three are T0: detection-rule metadata and the
# alert's own declared host, never attacker-influenceable content.
ALERT_SUPPRESSION_FIELDS: frozenset[str] = frozenset(
    {"alert.family", "alert.rule_id", "alert.host"}
)


class SuppressionCondition(BaseModel):
    """One condition on a field. The tier is declared here and checked against provenance."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    field: str
    tier: Tier
    equals: str | None = None
    one_of: list[str] | None = None

    @model_validator(mode="after")
    def _value_and_tier(self) -> SuppressionCondition:
        if (self.equals is None) == (self.one_of is None):
            raise ValueError("set exactly one of equals or one_of")
        if self.tier == Tier.T2:
            raise ValueError(f"suppression field {self.field!r} is T2; suppressions may not use T2")
        if self.field in ALERT_SUPPRESSION_FIELDS and self.tier != Tier.T0:
            raise ValueError(f"{self.field!r} is alert metadata (T0); declared tier must be T0")
        return self


class SuppressionRule(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    rule_id: str
    reason: str
    conditions: list[SuppressionCondition] = Field(min_length=1)

    @model_validator(mode="after")
    def _t1_needs_t0_corroboration(self) -> SuppressionRule:
        # ARCHITECTURE §6.3 R4: an allowlisted T1 value (e.g. a known signed binary path) may only
        # suppress when paired with a T0 fact in the same rule (e.g. its T0 hash) -- never alone.
        tiers = {condition.tier for condition in self.conditions}
        if Tier.T1 in tiers and Tier.T0 not in tiers:
            raise ValueError(
                f"rule {self.rule_id!r} has a T1 condition with no T0 condition to corroborate "
                "it (ARCHITECTURE §6.3 R4)"
            )
        return self


class SuppressionsConfig(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    rules: list[SuppressionRule]


# --------------------------------------------------------------------------- assets.yaml
class HostAsset(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str
    role: str
    criticality: Literal["low", "medium", "high"]
    owner: str
    crown_jewel: bool = False


class UserAsset(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str
    role: str
    crown_jewel: bool = False


class AssetsConfig(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    hosts: list[HostAsset]
    users: list[UserAsset]


# --------------------------------------------------------------------------- datasets.yaml
class DatasetEntry(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str
    url: str
    commit: str
    include: list[str] = Field(default_factory=list)
    licence: str
    sha256: str | None = None


class DatasetsConfig(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    datasets: list[DatasetEntry]


# --------------------------------------------------------------------------- dataset_labels.yaml
ATTACK_TECHNIQUE = re.compile(r"^T\d{4}(\.\d{3})?$")


class DatasetLabelFile(BaseModel):
    """A per-file ATT&CK technique override, keyed by the file's basename -- the only thing a
    ``NormalizedEvent.source_file`` actually carries (``ingest/pipeline.py`` enforces basenames
    are unique across every ingested file, so this lookup is never ambiguous)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    local: str = Field(min_length=1)
    attack_techniques: list[str] = Field(default_factory=list)

    @field_validator("attack_techniques")
    @classmethod
    def _valid_technique_ids(cls, techniques: list[str]) -> list[str]:
        for technique in techniques:
            if not ATTACK_TECHNIQUE.fullmatch(technique):
                raise ValueError(f"{technique!r} is not an ATT&CK technique id (e.g. T1059.001)")
        return techniques


class DatasetLabelSource(BaseModel):
    """One ``config/datasets.yaml`` source's ground-truth label (REQUIREMENTS §6.2). An empty
    ``attack_techniques`` list -- the shipped default for every attack-dataset source until a
    human verifies the real techniques -- means no alert from that source can be auto-labelled
    malicious yet: ``eval/labeling.py`` treats "no verified technique on file" the same as
    "technique unknown", never as "any technique matches"."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    label: Literal["malicious", "benign"]
    attack_techniques: list[str] = Field(default_factory=list)
    files: list[DatasetLabelFile] = Field(default_factory=list)

    @field_validator("attack_techniques")
    @classmethod
    def _valid_technique_ids(cls, techniques: list[str]) -> list[str]:
        for technique in techniques:
            if not ATTACK_TECHNIQUE.fullmatch(technique):
                raise ValueError(f"{technique!r} is not an ATT&CK technique id (e.g. T1059.001)")
        return techniques

    @model_validator(mode="after")
    def _benign_sources_name_no_techniques(self) -> DatasetLabelSource:
        if self.label == "benign" and (self.attack_techniques or self.files):
            raise ValueError("a benign source does not take attack_techniques or per-file entries")
        return self

    @model_validator(mode="after")
    def _unique_file_locals(self) -> DatasetLabelSource:
        locals_ = [file.local for file in self.files]
        if len(set(locals_)) != len(locals_):
            raise ValueError("duplicate file entries (by basename)")
        return self

    def techniques_for(self, source_file: str) -> list[str]:
        """The file-specific technique list if one is on file, else this source's own default."""
        for file in self.files:
            if file.local == source_file:
                return file.attack_techniques
        return self.attack_techniques


class DatasetLabelsConfig(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    sources: dict[str, DatasetLabelSource]


# --------------------------------------------------------------------------- eval/*.yaml
class EvalConfig(BaseModel):
    """One evaluated configuration (REQUIREMENTS §6.3, ARCHITECTURE §13)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str
    use_field_analyst: bool = True
    use_sentinel: bool = True
    use_verifier: bool = True
    use_gate: bool = True
    prompt_variant: str = "default"
    baseline: Literal["none", "b0", "b1"] = "none"
