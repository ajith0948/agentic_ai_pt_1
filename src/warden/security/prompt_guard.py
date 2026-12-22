"""Prompt Guard 2 client: the injection classifier behind the sentinel (ARCH §6.2, TASKS T2.2).

The route comes from ``config/models.yaml`` (role ``injection_classifier``); nothing here names a
model. The shipped config has no such role (ADR-022), so :func:`classifier_route` raises.
Text is split into windows of the sentinel's size with its overlap, and each window is scored
by the provider. The text's score is the highest window score, so one malicious window is enough.

Every failure raises :class:`ClassifierUnavailable`: a rate limit, a transport error, a reply that
is not a probability, or a replay with no recording. The sentinel then drops to rules-only mode and
the report says so. A failure is never read as a benign score (fail closed).
"""

from __future__ import annotations

import functools
import json
import math
from collections.abc import Callable
from typing import Any

import httpx

from warden.llm.cassette import Cassette, CassetteMiss
from warden.models.config_models import ROLE_NOT_CONFIGURED, ModelRoute, ModelsConfig
from warden.security.injection_sentinel import (
    WINDOW_CHARS,
    WINDOW_OVERLAP,
    ClassifierUnavailable,
)

GROQ_CHAT_URL = "https://api.groq.com/openai/v1/chat/completions"
CHUNK_CHARS = WINDOW_CHARS
CHUNK_OVERLAP = WINDOW_OVERLAP

Poster = Callable[[dict[str, Any]], tuple[int, bytes]]


def classifier_route(models: ModelsConfig) -> ModelRoute:
    """The classifier's route. No role means unavailable, never a score (fail closed)."""
    chain = models.roles.get("injection_classifier")
    if not chain:
        raise ClassifierUnavailable(ROLE_NOT_CONFIGURED)
    return chain[0]


def chunks(text: str) -> list[str]:
    """Windows of at most ``CHUNK_CHARS``, each sharing ``CHUNK_OVERLAP`` with the next.

    Every character is in at least one window, and the last window ends at the end of the text.
    """
    if not text:
        return []
    if len(text) <= CHUNK_CHARS:
        return [text]
    step = CHUNK_CHARS - CHUNK_OVERLAP
    parts: list[str] = []
    start = 0
    while True:
        parts.append(text[start : start + CHUNK_CHARS])
        if start + CHUNK_CHARS >= len(text):
            return parts
        start += step


def parse_score(body: Any) -> float:
    """The malicious-probability in a chat-completion reply. Anything else is unavailable."""
    try:
        content = body["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError) as exc:
        raise ClassifierUnavailable("unexpected Prompt Guard reply shape") from exc
    if not isinstance(content, str):
        raise ClassifierUnavailable("Prompt Guard reply content is not text")
    try:
        score = float(content)
    except ValueError as exc:
        raise ClassifierUnavailable("Prompt Guard reply is not a number") from exc
    if not math.isfinite(score) or not 0.0 <= score <= 1.0:
        raise ClassifierUnavailable("Prompt Guard score is outside [0, 1]")
    return score


def _groq_post(api_key: str, timeout_s: float, request: dict[str, Any]) -> tuple[int, bytes]:
    response = httpx.post(
        GROQ_CHAT_URL,
        headers={"Authorization": f"Bearer {api_key}"},
        json=request,
        timeout=timeout_s,
    )
    return response.status_code, response.content


class PromptGuardClassifier:
    """Scores text for injection intent, as the sentinel's ``InjectionClassifier`` protocol asks."""

    def __init__(
        self,
        route: ModelRoute,
        *,
        api_key: str,
        cassette: Cassette,
        post: Poster | None = None,
    ) -> None:
        self._route = route
        self._cassette = cassette
        self._post: Poster = (
            post if post is not None else functools.partial(_groq_post, api_key, route.timeout_s)
        )

    def score(self, text: str) -> float:
        parts = chunks(text)
        if not parts:
            return 0.0
        return max(self._score_chunk(part) for part in parts)

    def _score_chunk(self, chunk: str) -> float:
        request: dict[str, Any] = {
            "model": self._route.model,
            "messages": [{"role": "user", "content": chunk}],
            "temperature": 0,
            "max_tokens": self._route.max_tokens,
        }
        try:
            content, _ = self._cassette.call(
                kind="classifier",
                provider=self._route.provider,
                model=self._route.model,
                request=request,
                live=lambda: self._fetch(request),
            )
        except CassetteMiss as exc:
            raise ClassifierUnavailable("no recorded Prompt Guard reply for this text") from exc
        return parse_score(json.loads(content))

    def _fetch(self, request: dict[str, Any]) -> bytes:
        try:
            status, content = self._post(request)
        except httpx.HTTPError as exc:
            raise ClassifierUnavailable(f"transport error: {type(exc).__name__}") from exc
        if status != 200:
            raise ClassifierUnavailable(f"HTTP {status}")
        try:
            body = json.loads(content)
        except ValueError as exc:
            raise ClassifierUnavailable("Prompt Guard reply is not JSON") from exc
        parse_score(body)  # validated before the cassette can store it
        return content
