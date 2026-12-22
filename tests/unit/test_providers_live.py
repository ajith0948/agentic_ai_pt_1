"""Live provider checks: a structured reply from each provider (TASKS T3.1 done-when, @live).

These call the real APIs with the keys in .env, so they are skipped in CI (addopts deselects them).
Run with `uv run pytest -m live tests/unit/test_providers_live.py`. They go through the production
invoker, so a passing run proves the route, the model id and the structured-output path together.
"""

from __future__ import annotations

from typing import Literal

import pytest
from pydantic import BaseModel

from warden.llm.providers import load_models_config, provider_key
from warden.llm.router import default_invoker
from warden.paths import get_paths
from warden.settings import get_settings


class Colour(BaseModel):
    colour: Literal["red", "green", "blue"]


MESSAGES = [
    {"role": "user", "content": "What colour is a clear daytime sky? Answer with one colour."}
]


@pytest.mark.live
@pytest.mark.parametrize("provider", ["gemini", "groq"])
def test_each_provider_returns_a_structured_reply_on_the_baseline_route(provider: str) -> None:
    # `baseline` (TASKS T9.3, eval-only) is the role to read a real gemini/groq route from now:
    # the 2026-10-24 directive made field_analyst/behavioral_analyst/adjudicator ollama-only, so
    # none of them has a cloud route left to find (TECH_DECISIONS ADR-019's superseding decision).
    models = load_models_config(get_paths().config / "models.yaml")
    route = next(item for item in models.roles["baseline"] if item.provider == provider)
    settings = get_settings()
    invoke = default_invoker(
        {"gemini": provider_key(settings, "gemini"), "groq": provider_key(settings, "groq")}
    )
    raw, tokens = invoke(route, MESSAGES, Colour)
    assert Colour.model_validate_json(raw).colour == "blue", raw
    assert tokens > 0
