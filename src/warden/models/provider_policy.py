"""Result models for the provider-policy preflight (``governance/provider_policy.py``).

These cross the module boundary into the worker, the manual-processing guard and the dashboard, so
they are Pydantic models here (CLAUDE.md rule 6). Nothing in them can hold a secret: credentials
are reported as a three-way status and unused keys by their environment-variable *name* only.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict

CredentialStatus = Literal["not_required", "present", "missing"]


class RouteHop(BaseModel):
    """One provider/model a stage can reach, in the order a call would try them."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    provider: str
    model: str


class StageRoute(BaseModel):
    """What one processing stage actually uses under the effective configuration."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    stage: str
    label: str
    active: bool  # False: nothing in this stage can call a provider (e.g. rules-only)
    hops: list[RouteHop] = []
    allowed: bool = True  # every hop's provider is listed for this stage in the policy
    credentials: CredentialStatus = "not_required"
    note: str = ""

    @property
    def providers(self) -> list[str]:
        return [hop.provider for hop in self.hops]

    @property
    def is_local(self) -> bool:
        return all(hop.provider == "ollama" for hop in self.hops)


class ProviderAssessment(BaseModel):
    """Whether the active routes are permitted, credentialed and (for the local KB) present.
    ``ok=False`` means automatic processing must not start; ``reasons`` says exactly why."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    ok: bool
    routes: list[StageRoute]
    # Environment-variable names of cloud keys that are configured but used by no active route.
    unused_cloud_keys: list[str] = []
    reasons: list[str] = []
    kb_index: str | None = None  # the local KB index in use, when local-only mode is on

    @property
    def all_local(self) -> bool:
        return all(route.is_local for route in self.routes if route.active)


class RuntimeReadiness(BaseModel):
    """Whether the local services the active routes need are actually up right now."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    ok: bool
    reasons: list[str] = []
    ollama_models: list[str] = []
