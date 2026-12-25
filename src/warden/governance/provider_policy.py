"""Explicit provider policy and the routes it is checked against (2026-10-25 "final completion"
directive; TECH_DECISIONS ADR-020).

The previous automatic-processing preflight refused to run whenever *any* cloud API key was present
in the effective settings. Key presence alone proves nothing about where a call goes: the three
triage LLM roles are Ollama-only in ``config/models.yaml``, the KB branch is chosen by
``WARDEN_KB_LOCAL_ONLY`` before any call is made, and the Prompt Guard classifier is not wired into
the graph at all -- so a Gemini/Groq key that no active route uses is inert. This module replaces
that blunt test with one that looks at the *routes*:

1. **Active routes, from the real configuration.** For each processing stage it derives which
   providers a call could actually reach -- the provider chain of the stage's role in
   ``models.yaml`` (every hop, because the router falls through a chain in order), the KB embedding
   role the effective settings select (``embeddings_local`` or the production ``embeddings``), and
   the threat-intel providers whose keys the broker would hand to the intel server.
2. **Against an explicit policy.** ``config/provider_policy.yaml`` lists the providers each stage
   may use. A route to an unlisted provider is refused -- including a *fallback* hop further down
   a chain, so nothing can silently fall back to an unexpected provider.
3. **With credentials and local assets checked.** A permitted cloud route without its key is
   refused (the call would fail closed anyway; the preflight says so up front), and a local KB
   selection whose index files are missing is refused.

Cloud keys that no active route uses are *reported* (by environment-variable name only) and never
block. Nothing here reads, prints or logs a key value. ``check_runtime_readiness`` is the separate,
network-touching half (is the local Ollama daemon up and are the needed models pulled); it only
ever talks to ``localhost``.

A hybrid configuration is a deliberate, two-step change: add the cloud provider to a stage's chain
in ``models.yaml`` **and** list it for that stage in ``provider_policy.yaml`` (and configure its
key). Neither edit alone enables anything.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Final

import httpx
import yaml
from pydantic import ValidationError

from warden.llm.providers import OLLAMA_BASE_URL, ModelsConfigError, load_models_config
from warden.models.config_models import ROLE_NOT_CONFIGURED, ModelsConfig, ProviderPolicyConfig
from warden.models.provider_policy import (
    CredentialStatus,
    ProviderAssessment,
    RouteHop,
    RuntimeReadiness,
    StageRoute,
)
from warden.paths import WardenPaths
from warden.settings import Settings

POLICY_FILENAME: Final = "provider_policy.yaml"
OLLAMA_PROBE_TIMEOUT_S: Final[float] = 3.0

_LLM_STAGES: Final[tuple[tuple[str, str], ...]] = (
    ("field_analyst", "Field analyst"),
    ("behavioral_analyst", "Behavioral analyst"),
    ("adjudicator", "Adjudicator"),
    ("request_reader", "Request reader"),
    ("host_reader", "Host-log reader"),
    ("triage_judge", "Triage judge"),
    ("web_reader", "Web reader"),
    ("host_team_reader", "Windows and server reader"),
    ("proposer", "Proposer"),
    ("challenger", "Challenger"),
    ("judge", "Judge"),
)
# Settings field holding the key each provider's calls use, and that key's environment name. The
# gemini "extra" key is deliberately absent from the first table: it is only ever used by the
# offline embedding build (`kb build --embedding-key extra`), never by a runtime route.
_PRIMARY_KEY_FIELD: Final[dict[str, str]] = {
    "gemini": "gemini_api_key",
    "groq": "groq_api_key",
    "openrouter": "openrouter_api_key",
    "virustotal": "vt_api_key",
    "abuseipdb": "abuseipdb_api_key",
}
_KEY_ENV_NAME: Final[dict[str, str]] = {
    "gemini_api_key": "GEMINI_API_KEY",
    "gemini_api_key_extra": "GEMINI_API_KEY_EXTRA",
    "groq_api_key": "GROQ_API_KEY",
    "openrouter_api_key": "OPENROUTER_API_KEY",
    "vt_api_key": "VT_API_KEY",
    "abuseipdb_api_key": "ABUSEIPDB_API_KEY",
}


class ProviderPolicyError(ValueError):
    """``provider_policy.yaml`` is missing, malformed or incomplete. Processing must not start."""


def load_provider_policy(path: Path) -> ProviderPolicyConfig:
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise ProviderPolicyError(f"{path.name} could not be read: {exc}") from exc
    try:
        return ProviderPolicyConfig.model_validate(raw)
    except ValidationError as exc:
        raise ProviderPolicyError(f"invalid {path.name}: {exc}") from exc


def _credential(settings: Settings, provider: str) -> CredentialStatus:
    field = _PRIMARY_KEY_FIELD.get(provider)
    if field is None:
        return "not_required"  # ollama: a local server, never keyed
    return "present" if getattr(settings, field) is not None else "missing"


def _stage_route(
    stage: str,
    label: str,
    hops: list[RouteHop],
    *,
    policy: ProviderPolicyConfig,
    settings: Settings,
    reasons: list[str],
    source: str,
    note: str = "",
) -> StageRoute:
    """Check every hop of one stage against the policy and the credentials, appending a reason for
    each violation, and return the stage as it will actually run."""
    permitted = set(policy.stages.get(stage, []))
    allowed = True
    statuses: list[CredentialStatus] = []
    for position, hop in enumerate(hops, start=1):
        if hop.provider not in permitted:
            allowed = False
            reasons.append(
                f"{label}: {source} reaches provider '{hop.provider}' (position {position}), "
                f"which {POLICY_FILENAME} does not allow for stage '{stage}'"
            )
        status = _credential(settings, hop.provider)
        statuses.append(status)
        if status == "missing":
            env_name = _KEY_ENV_NAME[_PRIMARY_KEY_FIELD[hop.provider]]
            reasons.append(
                f"{label}: the route to '{hop.provider}' needs {env_name}, which is not configured"
            )
    credentials: CredentialStatus = "not_required"
    if "missing" in statuses:
        credentials = "missing"
    elif "present" in statuses:
        credentials = "present"
    return StageRoute(
        stage=stage,
        label=label,
        active=True,
        hops=hops,
        allowed=allowed,
        credentials=credentials,
        note=note,
    )


def _llm_routes(
    models: ModelsConfig, policy: ProviderPolicyConfig, settings: Settings, reasons: list[str]
) -> list[StageRoute]:
    routes: list[StageRoute] = []
    for stage, label in _LLM_STAGES:
        if stage not in models.roles:  # an optional v2 role: the router would refuse the call
            routes.append(
                StageRoute(stage=stage, label=label, active=False, note=ROLE_NOT_CONFIGURED)
            )
            continue
        hops = [RouteHop(provider=r.provider, model=r.model) for r in models.roles[stage]]
        routes.append(
            _stage_route(
                stage,
                label,
                hops,
                policy=policy,
                settings=settings,
                reasons=reasons,
                source=f"models.yaml role '{stage}'",
                note="every hop of the chain, in fallback order",
            )
        )
    return routes


def _local_kb_missing(paths: WardenPaths, index: str) -> list[str]:
    if index == "enriched":
        required = (
            paths.kb_local_enriched_chunks_file,
            paths.kb_local_enriched_embeddings_db,
            paths.kb_local_enriched_qdrant_dir,
        )
    else:
        required = (
            paths.kb_local_chunks_file,
            paths.kb_local_embeddings_db,
            paths.kb_local_qdrant_dir,
        )
    return [p.relative_to(paths.data).as_posix() for p in required if not p.exists()]


def _kb_route(
    models: ModelsConfig,
    policy: ProviderPolicyConfig,
    settings: Settings,
    paths: WardenPaths,
    reasons: list[str],
) -> tuple[StageRoute, str | None]:
    """The KB embedding route the effective settings select. ``kb_server._kb_target`` makes this
    choice once, up front, and only the first route of the role is ever used."""
    index: str | None
    if settings.warden_kb_local_only:
        role, index = "embeddings_local", settings.warden_kb_local_index
        description = f"local-only KB ('{index}' index) with the '{role}' embedding role"
        if index != policy.kb_local_index:
            reasons.append(
                f"KB retrieval: WARDEN_KB_LOCAL_INDEX is '{index}', but {POLICY_FILENAME} allows "
                f"automatic processing only the '{policy.kb_local_index}' index"
            )
        missing = _local_kb_missing(paths, index)
        if missing:
            reasons.append(
                f"KB retrieval: the local '{index}' index is not available "
                f"(missing: {', '.join('data/' + m for m in missing)})"
            )
    else:
        role, index = "embeddings", None
        description = "production KB with the 'embeddings' role (WARDEN_KB_LOCAL_ONLY is not on)"
        if not paths.kb_chunks_file.exists() or not paths.qdrant_dir.exists():
            reasons.append("KB retrieval: the production KB index is not available on disk")
    source = f"the '{role}' role"
    if not settings.warden_kb_local_only:
        source += " (the production KB, because WARDEN_KB_LOCAL_ONLY is not on)"
    chain = models.roles.get(role)
    if not chain:
        reasons.append(f"KB retrieval: {source}: {ROLE_NOT_CONFIGURED}")
        route = StageRoute(stage="kb_retrieval", label="KB retrieval", active=True, allowed=False)
        return route, index
    first = chain[0]
    route = _stage_route(
        "kb_retrieval",
        "KB retrieval",
        [RouteHop(provider=first.provider, model=first.model)],
        policy=policy,
        settings=settings,
        reasons=reasons,
        source=source,
        note=description,
    )
    return route, index


def _threat_intel_route(
    policy: ProviderPolicyConfig, settings: Settings, reasons: list[str]
) -> StageRoute:
    """The intel server only reaches VirusTotal/AbuseIPDB if the broker hands it their keys, which
    ``graph/runner._servers`` does exactly when the keys are set."""
    hops = [
        RouteHop(provider=provider, model="lookup")
        for provider in ("virustotal", "abuseipdb")
        if getattr(settings, _PRIMARY_KEY_FIELD[provider]) is not None
    ]
    if not hops:
        return StageRoute(
            stage="threat_intel",
            label="Threat intel",
            active=False,
            note="no VirusTotal/AbuseIPDB key is configured; only the local indicator list is used",
        )
    return _stage_route(
        "threat_intel",
        "Threat intel",
        hops,
        policy=policy,
        settings=settings,
        reasons=reasons,
        source="a configured threat-intel key",
        note="keys are handed to the intel server, so lookups can leave the machine",
    )


def _unused_cloud_keys(settings: Settings, routes: list[StageRoute]) -> list[str]:
    used = {
        _PRIMARY_KEY_FIELD[hop.provider]
        for route in routes
        if route.active
        for hop in route.hops
        if hop.provider in _PRIMARY_KEY_FIELD
    }
    return sorted(
        env_name
        for field, env_name in _KEY_ENV_NAME.items()
        if getattr(settings, field) is not None and field not in used
    )


def assess_provider_routes(settings: Settings, paths: WardenPaths) -> ProviderAssessment:
    """Which providers automatic processing would actually reach, and whether that is permitted.
    Pure and offline (it reads two config files and checks that local index files exist)."""
    reasons: list[str] = []
    try:
        policy = load_provider_policy(paths.config / POLICY_FILENAME)
        models = load_models_config(paths.config / "models.yaml")
    except (ProviderPolicyError, ModelsConfigError, OSError) as exc:
        return ProviderAssessment(ok=False, routes=[], reasons=[f"configuration error: {exc}"])

    routes = _llm_routes(models, policy, settings, reasons)
    kb_route, kb_index = _kb_route(models, policy, settings, paths, reasons)
    routes.append(kb_route)
    routes.append(
        StageRoute(
            stage="injection_classifier",
            label="Injection classifier",
            active=False,
            note=(
                "not wired into the triage graph: the sentinel runs its deterministic rules only, "
                "so no classifier provider is ever called"
            ),
        )
    )
    routes.append(_threat_intel_route(policy, settings, reasons))
    return ProviderAssessment(
        ok=not reasons,
        routes=routes,
        unused_cloud_keys=_unused_cloud_keys(settings, routes),
        reasons=reasons,
        kb_index=kb_index,
    )


# --- runtime readiness: the local services the active routes need are actually up ---------------

OllamaTagsFn = Callable[[], list[str]]


def _installed_ollama_models() -> list[str]:
    response = httpx.get(f"{OLLAMA_BASE_URL}/api/tags", timeout=OLLAMA_PROBE_TIMEOUT_S)
    response.raise_for_status()
    return [str(entry["name"]) for entry in response.json().get("models", [])]


def _is_installed(wanted: str, installed: list[str]) -> bool:
    if wanted in installed:
        return True
    return ":" not in wanted and f"{wanted}:latest" in installed


def check_runtime_readiness(
    settings: Settings, paths: WardenPaths, *, installed_models: OllamaTagsFn | None = None
) -> RuntimeReadiness:
    """Is the local Ollama daemon reachable and does it have every model the active routes name?

    Run before a batch so an offline daemon blocks processing instead of burning every alert's
    bounded retry attempts on a failure that has nothing to do with the alert. Only ever contacts
    ``localhost``. ``installed_models`` is injectable so tests need no daemon."""
    assessment = assess_provider_routes(settings, paths)
    wanted = sorted(
        {
            hop.model
            for route in assessment.routes
            if route.active
            for hop in route.hops
            if hop.provider == "ollama"
        }
    )
    if not wanted:
        return RuntimeReadiness(ok=True)
    fetch = installed_models if installed_models is not None else _installed_ollama_models
    try:
        installed = fetch()
    except (httpx.HTTPError, OSError, ValueError, KeyError) as exc:
        return RuntimeReadiness(
            ok=False,
            reasons=[
                f"the local Ollama daemon is not reachable at {OLLAMA_BASE_URL} "
                f"({type(exc).__name__}); start it with `ollama serve`"
            ],
        )
    reasons = [
        f"Ollama model '{m}' is not installed; run `ollama pull {m}`"
        for m in wanted
        if not _is_installed(m, installed)
    ]
    return RuntimeReadiness(ok=not reasons, reasons=reasons, ollama_models=sorted(installed))
