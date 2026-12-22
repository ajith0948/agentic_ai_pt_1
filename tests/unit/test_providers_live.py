"""Live provider check: a structured reply from the local model (TASKS T3.1 done-when, @live).

This calls the local Ollama daemon, so it is skipped by default (addopts deselects it).
Run with `uv run pytest -m live tests/unit/test_providers_live.py`. It goes through the production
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
def test_the_local_baseline_route_returns_a_structured_reply() -> None:
    # Every shipped route is local (ADR-022), so no hosted provider is checked here.
    models = load_models_config(get_paths().config / "models.yaml")
    (route,) = models.roles["baseline"]
    invoke = default_invoker({route.provider: provider_key(get_settings(), route.provider)})
    raw, tokens = invoke(route, MESSAGES, Colour)
    assert Colour.model_validate_json(raw).colour == "blue", raw
    assert tokens > 0
