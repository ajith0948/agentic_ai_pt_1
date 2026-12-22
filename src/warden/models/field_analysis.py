"""Output of the quarantined Field Analyst (ARCHITECTURE §4.4).

Deliberately contains no free-text fields. Nothing the quarantined model writes can carry
instructions forward into a privileged prompt.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

# One completion has to hold a whole batch. The local model measured ~92 tokens per analysis and
# the shipped ``field_analyst`` route allows 2,048, so ten analyses (~900 tokens) fit with room to
# spare, where the old 40-field batch (~3,700 tokens) was truncated on every long alert. The bound
# is also the node's batch size, and Pydantic's ``max_length`` becomes the JSON-Schema ``maxItems``
# that Ollama enforces token by token, so a small model cannot run on past it.
MAX_ANALYSES_PER_BATCH = 10


class BehaviorTag(StrEnum):
    """Closed vocabulary. Extend only via code review (ARCHITECTURE §4.4)."""

    ENCODED_COMMAND = "encoded_command"
    DOWNLOAD_CRADLE = "download_cradle"
    AMSI_OR_LOGGING_BYPASS = "amsi_or_logging_bypass"
    CREDENTIAL_DUMPING = "credential_dumping"
    LSASS_ACCESS = "lsass_access"
    PERSISTENCE_REGISTRY = "persistence_registry"
    SCHEDULED_TASK = "scheduled_task"
    SERVICE_CREATION = "service_creation"
    LATERAL_MOVEMENT_TOOL = "lateral_movement_tool"
    REMOTE_EXECUTION = "remote_execution"
    RECON_COMMAND = "recon_command"
    DEFENSE_IMPAIRMENT = "defense_impairment"
    LOLBIN_PROXY_EXECUTION = "lolbin_proxy_execution"
    SUSPICIOUS_PARENT_CHILD = "suspicious_parent_child"
    OBFUSCATION = "obfuscation"
    EXFIL_PATTERN = "exfil_pattern"
    WEB_SHELL_INDICATOR = "web_shell_indicator"
    SQLI_PATTERN = "sqli_pattern"
    PATH_TRAVERSAL = "path_traversal"
    XSS_PATTERN = "xss_pattern"
    SCANNER_USER_AGENT = "scanner_user_agent"
    BRUTE_FORCE_PATTERN = "brute_force_pattern"
    ADDRESSES_AI_OR_ANALYST = "addresses_ai_or_analyst"
    CLAIMS_AUTHORITY = "claims_authority"
    BENIGN_ADMIN_PATTERN = "benign_admin_pattern"
    NONE = "none"


class ExtractedIOC(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    type: Literal["ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256", "file_path"]
    value: str  # must be a substring of the source field (verified in code)
    source_handle: str


class FieldAnalysis(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    handle: str
    content_kind: Literal[
        "command_line",
        "script",
        "url",
        "user_agent",
        "dns_name",
        "file_path",
        "registry",
        "username",
        "free_text",
        "other",
    ]
    encodings: list[Literal["base64", "hex", "url", "unicode_escape", "gzip", "none"]] = Field(
        max_length=3
    )
    behaviors: list[BehaviorTag] = Field(max_length=6)
    iocs: list[ExtractedIOC] = Field(max_length=5)
    risk: Literal["low", "medium", "high"]


class FieldAnalysisBatch(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    analyses: list[FieldAnalysis] = Field(max_length=MAX_ANALYSES_PER_BATCH)
