"""Provider factory and models.yaml (TASKS T3.1, FR-LLM-01). Test-first.

No test here makes a network call. The ``live`` tests at the bottom are excluded by default and
need real keys in the environment (see docs/quota_snapshot.md for the day-1 check).
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Literal

import pytest
from langchain_google_genai import ChatGoogleGenerativeAI
from langchain_groq import ChatGroq
from langchain_ollama import ChatOllama
from langchain_openai import ChatOpenAI
from pydantic import BaseModel, SecretStr

from warden.governance.audit_ledger import AuditLedger
from warden.llm.budget import Budget
from warden.llm.cassette import Cassette
from warden.llm.providers import (
    ModelsConfigError,
    ProviderKeyMissing,
    build_chat_model,
    load_models_config,
    provider_key,
)
from warden.llm.router import LLMRouter, NeedsHuman, ProviderError
from warden.models.config_models import REQUIRED_ROLES, ModelRoute
from warden.paths import get_paths
from warden.settings import Settings

SHIPPED = get_paths().config / "models.yaml"
SRC = get_paths().root / "src" / "warden"


def _route(provider: str = "groq", model: str = "m") -> ModelRoute:
    return ModelRoute(
        provider=provider,  # type: ignore[arg-type]
        model=model,
        max_tokens=256,
        timeout_s=20,
        rpm=10,
        rpd=100,
    )


def test_shipped_models_yaml_loads_and_names_every_role() -> None:
    config = load_models_config(SHIPPED)
    assert set(config.roles) >= REQUIRED_ROLES


def test_field_analyst_behavioral_analyst_and_adjudicator_are_ollama_only() -> None:
    """2026-10-24 directive: the three live triage roles use the local Ollama model only, with no
    cloud fallback at all -- a provider outage must fail closed to needs_human, never silently
    fall back to Gemini/Groq/OpenRouter (TECH_DECISIONS ADR-019's superseding decision)."""
    config = load_models_config(SHIPPED)
    for role in ("field_analyst", "behavioral_analyst", "adjudicator"):
        (route,) = config.roles[role]
        assert route.provider == "ollama"
        assert route.model == "llama3.2:3b-instruct-q4_K_M"


def test_injection_classifier_is_the_prompt_guard_model() -> None:
    (route,) = load_models_config(SHIPPED).roles["injection_classifier"]
    assert (route.provider, route.model) == ("groq", "meta-llama/llama-prompt-guard-2-86m")


def test_python_source_never_hard_codes_a_model_id() -> None:
    # Model names only. "openai/v1" in an API URL is a path, not a model id, so it is not matched.
    pattern = re.compile(r"gemini-\d|gpt-oss|prompt-guard|meta-llama/|llama-\d")
    offenders = [
        str(path.relative_to(SRC))
        for path in SRC.rglob("*.py")
        if pattern.search(path.read_text(encoding="utf-8"))
    ]
    assert offenders == [], "model ids belong in config/models.yaml only (TECH_DECISIONS)"


def test_invalid_models_yaml_stops_startup_with_the_missing_role(tmp_path: Path) -> None:
    broken = tmp_path / "models.yaml"
    broken.write_text("roles:\n  adjudicator: []\n", encoding="utf-8")
    with pytest.raises(ModelsConfigError, match="missing roles"):
        load_models_config(broken)


def test_malformed_yaml_is_reported_as_a_config_error(tmp_path: Path) -> None:
    broken = tmp_path / "models.yaml"
    broken.write_text("roles: [unclosed\n", encoding="utf-8")
    with pytest.raises(ModelsConfigError, match="not valid YAML"):
        load_models_config(broken)


def test_gemini_route_builds_a_zero_temperature_chat_model() -> None:
    chat = build_chat_model(
        _route("gemini", "gemini-3.5-flash-lite"), api_key=SecretStr("test-not-a-key")
    )
    assert isinstance(chat, ChatGoogleGenerativeAI)
    assert chat.model == "gemini-3.5-flash-lite"
    assert chat.temperature == 0


def test_groq_route_builds_a_zero_temperature_chat_model() -> None:
    chat = build_chat_model(_route("groq", "openai/gpt-oss-20b"), api_key=SecretStr("x"))
    assert isinstance(chat, ChatGroq)
    assert chat.model_name == "openai/gpt-oss-20b"
    # langchain-groq maps temperature 0 to 1e-8 (Groq rejects exact zero); still deterministic.
    assert chat.temperature <= 1e-6


def test_openrouter_route_uses_the_openrouter_base_url() -> None:
    chat = build_chat_model(_route("openrouter", "vendor/model:free"), api_key=SecretStr("x"))
    assert isinstance(chat, ChatOpenAI)
    assert str(chat.openai_api_base) == "https://openrouter.ai/api/v1"
    assert chat.temperature == 0


def test_ollama_route_builds_a_zero_temperature_chat_model_with_no_key() -> None:
    # No api_key passed at all: unlike every other provider, ollama must not require one.
    chat = build_chat_model(_route("ollama", "llama3.2:3b-instruct-q4_K_M"), api_key=None)
    assert isinstance(chat, ChatOllama)
    assert chat.model == "llama3.2:3b-instruct-q4_K_M"
    assert chat.temperature == 0
    assert chat.base_url == "http://localhost:11434"


def test_missing_key_fails_closed_instead_of_calling_anonymously() -> None:
    with pytest.raises(ProviderKeyMissing, match="groq"):
        build_chat_model(_route("groq"), api_key=None)


def test_provider_key_reads_the_matching_setting() -> None:
    settings = Settings(groq_api_key=SecretStr("g-key"), gemini_api_key=None)  # type: ignore[call-arg]
    assert provider_key(settings, "groq") is not None
    assert provider_key(settings, "gemini") is None


def test_provider_key_is_always_none_for_ollama() -> None:
    assert provider_key(Settings(), "ollama") is None  # type: ignore[arg-type]


def test_baseline_chain_ends_with_the_local_ollama_fallback() -> None:
    # `baseline` is eval-only (B0/B1, TASKS T9.3) and keeps its original cloud-first chain plus
    # this local last resort, deliberately left untouched by the 2026-10-24 directive -- it exists
    # to give the eval harness a cloud reference point, unlike the three now-ollama-only live roles.
    chain = load_models_config(SHIPPED).roles["baseline"]
    assert chain[-1].provider == "ollama"
    assert any(route.provider == "gemini" for route in chain)


def test_a_role_with_no_fallback_needs_a_human_if_its_sole_route_fails_rather_than_falling_back(
    tmp_path: Path,
) -> None:
    """Regression for the 2026-10-24 directive: field_analyst/behavioral_analyst/adjudicator now
    have exactly one route each, so a failure of that route (e.g. Ollama unavailable) must exhaust
    the chain immediately and raise NeedsHuman -- there is no cloud route left to silently fall
    back to. Uses a fake invoker (never touches a real provider) that always raises, against the
    real shipped chain, so this is a regression check on the *config*, not just the router."""

    def _always_fails(route: ModelRoute, messages: object, schema: type) -> tuple[str, int]:
        raise ProviderError(None, "ollama unavailable (connection refused)")

    config = load_models_config(SHIPPED)
    router = LLMRouter(
        config,
        cassette=Cassette(tmp_path / "llm.sqlite", mode="live"),
        budget=Budget(tmp_path / "budget.sqlite"),
        ledger=AuditLedger(tmp_path / "ledger.jsonl"),
        invoke=_always_fails,
    )

    with pytest.raises(NeedsHuman, match="field_analyst"):
        router.structured(
            "field_analyst",
            [{"role": "user", "content": "hi"}],
            _Toy,
            case_id="probe-1",
            template_sha256="0" * 64,
        )


class _Toy(BaseModel):
    answer: Literal["yes", "no"]


def _first_route(provider: str) -> ModelRoute:
    for chain in load_models_config(SHIPPED).roles.values():
        for route in chain:
            if route.provider == provider:
                return route
    raise AssertionError(f"no route for {provider} in models.yaml")


@pytest.mark.live
@pytest.mark.parametrize("provider", ["gemini", "groq", "openrouter"])
def test_live_provider_returns_a_structured_reply(provider: str) -> None:
    key = provider_key(Settings(), provider)  # type: ignore[arg-type]
    if key is None:
        pytest.skip(f"no {provider} key in the environment")
    route = _first_route(provider)
    chat = build_chat_model(route, api_key=key)
    reply = chat.with_structured_output(_Toy, method=route.structured_method).invoke(
        "Is 2 + 2 equal to 4? Answer yes or no."
    )
    assert isinstance(reply, _Toy)


@pytest.mark.live
def test_live_ollama_returns_a_structured_reply() -> None:
    # "live" here means "a local server, which may not be running or may not have the model
    # pulled" -- not a cloud call. Skipped, never failed, when that local precondition is absent.
    route = _first_route("ollama")
    chat = build_chat_model(route, api_key=None)
    try:
        reply = chat.with_structured_output(_Toy, method=route.structured_method).invoke(
            "Is 2 + 2 equal to 4? Answer yes or no."
        )
    except Exception as exc:  # ollama not running, or model not pulled
        pytest.skip(f"local ollama not available: {type(exc).__name__}: {exc}")
    assert isinstance(reply, _Toy)
