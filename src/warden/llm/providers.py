"""Provider factory: ``ModelRoute`` -> LangChain chat model (ARCHITECTURE §8, TASKS T3.1).

Model ids live only in ``config/models.yaml``. Nothing in this module names a model, and a test
enforces that. Clients get ``max_retries=0`` because the router's tenacity layer owns retries, so
two retry layers never multiply each other.
"""

from __future__ import annotations

from pathlib import Path
from typing import Final

import yaml
from langchain_core.language_models import BaseChatModel
from langchain_google_genai import ChatGoogleGenerativeAI
from langchain_groq import ChatGroq
from langchain_ollama import ChatOllama
from langchain_openai import ChatOpenAI
from pydantic import SecretStr, ValidationError

from warden.models.config_models import ModelRoute, ModelsConfig
from warden.settings import Settings

OPENROUTER_BASE_URL: Final = "https://openrouter.ai/api/v1"
# Local Ollama server (TECH_DECISIONS ADR-019). Not a cloud endpoint, so there is no base-url
# override in ModelRoute -- a self-hosted Ollama always runs on its own machine's default port.
# Not "localhost": Windows tries its IPv6 address first, which costs 2 seconds on every call.
OLLAMA_BASE_URL: Final = "http://127.0.0.1:11434"


class ModelsConfigError(ValueError):
    """``models.yaml`` is malformed or incomplete. Startup must stop (FR-GOV-01)."""


class ProviderKeyMissing(RuntimeError):
    """No API key for a provider that a route needs. The call is refused, never made anonymously."""


def load_models_config(path: Path) -> ModelsConfig:
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ModelsConfigError(f"{path.name} is not valid YAML: {exc}") from exc
    try:
        return ModelsConfig.model_validate(raw)
    except ValidationError as exc:
        raise ModelsConfigError(f"invalid {path.name}: {exc}") from exc


def provider_key(settings: Settings, provider: str) -> SecretStr | None:
    keys = {
        "gemini": settings.gemini_api_key,
        "groq": settings.groq_api_key,
        "openrouter": settings.openrouter_api_key,
        "ollama": None,  # local server, never keyed
    }
    return keys[provider]


def build_chat_model(route: ModelRoute, *, api_key: SecretStr | None) -> BaseChatModel:
    """A zero-temperature chat model for one route. Raises if a required key is missing."""
    if route.provider == "ollama":
        # Local, unauthenticated, zero-cost (TECH_DECISIONS ADR-019). No api_key check: Ollama
        # never needs one, by design -- unlike the other three providers, where a missing key
        # must fail closed rather than call anonymously.
        return ChatOllama(
            model=route.model,
            base_url=OLLAMA_BASE_URL,
            temperature=0,
            num_predict=route.max_tokens,
            reasoning=route.think,  # sent as Ollama's `think`; None keeps the model's default
            num_ctx=route.num_ctx,
            client_kwargs={"timeout": route.timeout_s},  # else a hung model stalls the run
        )
    if api_key is None:
        raise ProviderKeyMissing(f"no API key configured for provider {route.provider!r}")
    key = api_key.get_secret_value()
    if route.provider == "gemini":
        # The Gemini client takes no request timeout here, so timeout_s is enforced by the router.
        return ChatGoogleGenerativeAI(
            model=route.model,
            api_key=key,
            temperature=0,
            max_tokens=route.max_tokens,
            max_retries=0,
        )
    if route.provider == "groq":
        return ChatGroq(
            model_name=route.model,
            api_key=key,
            temperature=0,
            max_tokens=route.max_tokens,
            timeout=route.timeout_s,
            max_retries=0,
        )
    return ChatOpenAI(
        model=route.model,
        api_key=key,
        base_url=OPENROUTER_BASE_URL,
        temperature=0,
        max_tokens=route.max_tokens,
        timeout=route.timeout_s,
        max_retries=0,
    )
