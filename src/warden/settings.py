"""Runtime settings read from environment variables and an optional ``.env`` file (TASKS T0.3).

Secrets are ``SecretStr`` so they never appear in ``repr`` or logs. Empty values are treated as
unset, so a blank line in ``.env`` disables a provider rather than configuring it as ``""``.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any, Literal

from pydantic import SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

CassetteMode = Literal["live", "record", "replay", "replay_or_live"]
LogLevel = Literal["DEBUG", "INFO", "WARNING", "ERROR"]
KBLocalIndex = Literal["local", "enriched"]

DEFAULT_APPROVER_KEY_DIR = Path("~/.warden/keys")


class Settings(BaseSettings):
    """Process-wide configuration. Construct via :func:`get_settings`, not directly."""

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    gemini_api_key: SecretStr | None = None
    # Secondary Gemini key: the embeddings build can run on it (`warden kb build --embedding-key
    # extra`) once the primary's quota is spent. Never used for chat roles.
    gemini_api_key_extra: SecretStr | None = None
    groq_api_key: SecretStr | None = None
    openrouter_api_key: SecretStr | None = None
    vt_api_key: SecretStr | None = None
    abuseipdb_api_key: SecretStr | None = None

    warden_data_dir: Path | None = None
    warden_cassette_mode: CassetteMode = "replay_or_live"
    warden_approver_key_dir: Path | None = None
    warden_log_level: LogLevel = "INFO"
    # Local-only KB retrieval mode (2026-10-24 "activate the local KB safely" directive): when
    # true, the kb MCP server answers only from the isolated `kb_local` index (Ollama
    # `embeddings_local` role), never the production Gemini-embedded `kb` collection, and never
    # falls back to it on an Ollama failure (kb_server.py's branch is selected before any call is
    # made, not tried after Gemini fails). Default False keeps every existing deployment's
    # behaviour unchanged.
    warden_kb_local_only: bool = False
    # Explicit local-only KB index selection (2026-10-25 "final end-to-end integration" directive,
    # Task A): consulted only when ``warden_kb_local_only`` is True -- the production branch above
    # never reads this field, so it is never a route to the cloud-embedded collection. "local"
    # (default) keeps selecting the existing isolated `data/kb_local/` baseline, unchanged for every
    # existing deployment. "enriched" explicitly opts into the persistent, human-reviewed content-
    # enrichment experiment at `data/kb_local_enriched/` (TECH_DECISIONS.md's "Sixth follow-on
    # decision", Recall@5 0.800 -> 0.880) -- selected by `kb_server.py::_kb_target`, never a
    # default, never inferred, never substituted for `kb_local` or the production collection.
    warden_kb_local_index: KBLocalIndex = "local"
    # Explicit opt-in for the automatic background triage worker (2026-10-25 "opt-in control"
    # directive). Default False: starting the application -- including restarting it after the
    # local-only configuration is fixed -- never starts processing real alerts. The worker reads
    # this once when it is constructed, so turning it on takes an explicit configuration change
    # (this variable, in `.env` or the environment) AND a fresh application start; the local-only
    # preflight (`governance/triage_worker.py`) still has to pass on top of it.
    warden_worker_enabled: bool = False

    @field_validator("warden_worker_enabled", mode="before")
    @classmethod
    def _blank_worker_flag_is_disabled(cls, value: Any) -> Any:
        if isinstance(value, str) and value.strip() == "":
            return False
        return value

    @field_validator(
        "gemini_api_key",
        "gemini_api_key_extra",
        "groq_api_key",
        "openrouter_api_key",
        "vt_api_key",
        "abuseipdb_api_key",
        "warden_data_dir",
        "warden_approver_key_dir",
        mode="before",
    )
    @classmethod
    def _blank_is_unset(cls, value: Any) -> Any:
        if isinstance(value, str) and value.strip() == "":
            return None
        return value

    @field_validator("warden_log_level", mode="before")
    @classmethod
    def _upper_log_level(cls, value: Any) -> Any:
        return value.upper() if isinstance(value, str) else value

    def approver_key_dir(self) -> Path:
        """Directory holding approver private keys. Never inside the repository."""
        base = self.warden_approver_key_dir or DEFAULT_APPROVER_KEY_DIR
        return base.expanduser()

    def secret_values(self) -> list[str]:
        """Every configured secret as plain text, for redaction in logs and reports."""
        values: list[str] = []
        for name in (
            "gemini_api_key",
            "gemini_api_key_extra",
            "groq_api_key",
            "openrouter_api_key",
            "vt_api_key",
            "abuseipdb_api_key",
        ):
            secret: SecretStr | None = getattr(self, name)
            if secret is not None and secret.get_secret_value():
                values.append(secret.get_secret_value())
        return values


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return the cached settings instance. Call :func:`reset_settings_cache` after env changes."""
    return Settings()


def reset_settings_cache() -> None:
    get_settings.cache_clear()
