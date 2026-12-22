"""LLM router: role -> ordered provider chain with checks on every reply (ARCHITECTURE §8.2, T3.4).

For each call the router does these steps in order:

1. Cassette lookup. In replay modes a hit is served without touching budget or provider.
2. Budget reservation, then the live call (only on a cassette miss, in live modes).
3. Transient provider failures (429, 5xx, network) retry with backoff. Other 4xx skip retries.
4. The reply must parse into the schema and pass the caller's ``validate`` (the output guard,
   ARCHITECTURE §6.6). A rejected reply is retried up to twice, then the call needs a human.
5. A ledger entry records hashes, model id, tokens and latency. Reply text is never written.

A route that is out of quota, has no key, or has no recording in replay mode is skipped. The
chain then moves to its next route. If every route fails, the router raises :class:`NeedsHuman`.

A caller that passes ``revise`` (the v2 agents, ARCHITECTURE §17.6) gets a new request for each
retry, built from the failure codes, and never one already sent: that raises
:class:`IdenticalResend`. Without ``revise`` a retry repeats the request, as in v1.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Final

from pydantic import BaseModel, SecretStr, ValidationError
from tenacity import Retrying, retry_if_exception, stop_after_attempt, wait_exponential
from tenacity.wait import wait_base

from warden.canonical import canonical_json, sha256_hex
from warden.governance.audit_ledger import AuditLedger
from warden.llm.budget import Budget, QuotaExceeded
from warden.llm.cassette import Cassette, CassetteMiss, request_key
from warden.llm.providers import ProviderKeyMissing, build_chat_model
from warden.models.config_models import ModelRoute, ModelsConfig
from warden.observability import get_logger

MAX_CONTENT_ATTEMPTS: Final = 3  # the first reply plus two retries (TASKS T3.4)
MAX_PROVIDER_ATTEMPTS: Final = 3
_log = get_logger(__name__)

Invoker = Callable[[ModelRoute, Sequence[Mapping[str, str]], type[BaseModel]], tuple[str, int]]
Validator = Callable[[str], list[str]]
# Failure codes of the last reply -> the messages of the next attempt.
Reviser = Callable[[list[str]], Sequence[Mapping[str, str]]]


class ProviderError(Exception):
    """A provider call failed. ``status`` is the HTTP status when the SDK reports one."""

    def __init__(self, status: int | None, detail: str = "") -> None:
        super().__init__(f"provider error {status}{': ' + detail if detail else ''}")
        self.status = status

    @property
    def retryable(self) -> bool:
        return self.status is None or self.status == 429 or self.status >= 500


class NeedsHuman(RuntimeError):
    """No route produced an accepted reply. The case must go to a human analyst."""

    def __init__(self, role: str, reason: str) -> None:
        super().__init__(f"{role}: {reason}")
        self.role = role
        self.reason = reason


class IdenticalResend(NeedsHuman):
    """A revised retry would repeat a request byte for byte, so it could only fail the same way."""


@dataclass(frozen=True)
class CallMeta:
    role: str
    provider: str
    model: str
    attempt: int
    cached: bool
    tokens: int
    latency_ms: float
    request_sha256: str
    response_sha256: str
    template_sha256: str


def _is_retryable(exc: BaseException) -> bool:
    return isinstance(exc, ProviderError) and exc.retryable


def _total_tokens(raw: Any) -> int:
    usage = getattr(raw, "usage_metadata", None)
    if not usage:
        return 0
    return int(usage.get("total_tokens", 0))


def default_invoker(keys: Mapping[str, SecretStr | None]) -> Invoker:
    """The real provider call: LangChain structured output, SDK errors mapped to ProviderError."""

    def invoke(
        route: ModelRoute, messages: Sequence[Mapping[str, str]], schema: type[BaseModel]
    ) -> tuple[str, int]:
        chat = build_chat_model(route, api_key=keys.get(route.provider))
        runnable = chat.with_structured_output(
            schema, method=route.structured_method, include_raw=True
        )
        try:
            result: Any = runnable.invoke([dict(message) for message in messages])
        except Exception as exc:  # each SDK has its own exception types
            status = getattr(exc, "status_code", None)
            raise ProviderError(status, type(exc).__name__) from exc
        if not isinstance(result, dict):  # include_raw=True always returns a dict
            raise ProviderError(None, "unexpected structured output type")
        raw = result.get("raw")
        tokens = _total_tokens(raw)
        parsed = result.get("parsed")
        if parsed is None:
            return str(getattr(raw, "content", "")), tokens
        return parsed.model_dump_json(), tokens

    return invoke


class LLMRouter:
    """Routes a role through its provider chain, with every reply checked before use."""

    def __init__(
        self,
        models: ModelsConfig,
        *,
        cassette: Cassette,
        budget: Budget,
        ledger: AuditLedger | None = None,
        invoke: Invoker | None = None,
        keys: Mapping[str, SecretStr | None] | None = None,
        wait: wait_base | None = None,
    ) -> None:
        self._models = models
        self._cassette = cassette
        self._budget = budget
        self._ledger = ledger
        self._invoke = invoke if invoke is not None else default_invoker(keys or {})
        self._wait = wait if wait is not None else wait_exponential(multiplier=0.5, max=8)

    def has_role(self, role: str) -> bool:
        return bool(self._models.roles.get(role))

    def structured(
        self,
        role: str,
        messages: Sequence[Mapping[str, str]],
        schema: type[BaseModel],
        *,
        case_id: str,
        template_sha256: str,
        validate: Validator | None = None,
        revise: Reviser | None = None,
        max_attempts: int = MAX_CONTENT_ATTEMPTS,
    ) -> tuple[BaseModel, CallMeta]:
        chain = self._models.roles.get(role, [])
        if not chain:
            raise NeedsHuman(role, "no provider chain configured")
        reasons: list[str] = []
        for route in chain:
            try:
                return self._run_route(
                    route,
                    role,
                    messages,
                    schema,
                    case_id=case_id,
                    template_sha256=template_sha256,
                    validate=validate,
                    revise=revise,
                    max_attempts=max_attempts,
                )
            except (ProviderError, QuotaExceeded, CassetteMiss, ProviderKeyMissing) as exc:
                label = f"{route.provider}/{route.model}"
                reasons.append(f"{label}: {exc.__class__.__name__}")
                _log.warning(
                    "llm_route_skipped", role=role, route=label, reason=exc.__class__.__name__
                )
        raise NeedsHuman(role, "every route failed (" + "; ".join(reasons) + ")")

    def _run_route(
        self,
        route: ModelRoute,
        role: str,
        messages: Sequence[Mapping[str, str]],
        schema: type[BaseModel],
        *,
        case_id: str,
        template_sha256: str,
        validate: Validator | None,
        revise: Reviser | None,
        max_attempts: int,
    ) -> tuple[BaseModel, CallMeta]:
        base_request: dict[str, Any] = {
            "role": role,
            "schema": schema.model_json_schema(),
            "temperature": 0,
            "max_tokens": route.max_tokens,
        }
        # Only when set, so the keys of recordings made without these options do not change.
        for option in ("think", "num_ctx"):
            if (value := getattr(route, option)) is not None:
                base_request[option] = value
        sent: set[bytes] = set()
        failures: list[str] = []
        for attempt in range(max_attempts):
            if revise is not None:
                if attempt:
                    messages = revise(failures)
                encoded = canonical_json([dict(message) for message in messages])
                if encoded in sent:
                    raise IdenticalResend(role, "a retry would resend the same request")
                sent.add(encoded)
            request = {
                **base_request,
                "messages": [dict(message) for message in messages],
                "attempt": attempt,
            }
            text, tokens, cached, latency_ms = self._call_with_provider_retries(
                route, messages, schema, request
            )
            meta = CallMeta(
                role=role,
                provider=route.provider,
                model=route.model,
                attempt=attempt,
                cached=cached,
                tokens=tokens,
                latency_ms=latency_ms,
                request_sha256=request_key(
                    kind="llm", provider=route.provider, model=route.model, request=request
                ),
                response_sha256=sha256_hex(text.encode("utf-8")),
                template_sha256=template_sha256,
            )
            parsed, failures = _check_reply(text, schema, validate)
            self._record(case_id, route, meta, "rejected" if failures else "accepted", failures)
            if parsed is not None:
                return parsed, meta
        label = f"{route.provider}/{route.model}"
        raise NeedsHuman(role, f"{label} output rejected {max_attempts} times")

    def _call_with_provider_retries(
        self,
        route: ModelRoute,
        messages: Sequence[Mapping[str, str]],
        schema: type[BaseModel],
        request: Mapping[str, Any],
    ) -> tuple[str, int, bool, float]:
        retrying = Retrying(
            stop=stop_after_attempt(MAX_PROVIDER_ATTEMPTS),
            wait=self._wait,
            retry=retry_if_exception(_is_retryable),
            reraise=True,
        )
        return retrying(self._once, route, messages, schema, request)

    def _once(
        self,
        route: ModelRoute,
        messages: Sequence[Mapping[str, str]],
        schema: type[BaseModel],
        request: Mapping[str, Any],
    ) -> tuple[str, int, bool, float]:
        started = time.perf_counter()

        def live() -> bytes:
            # Quota is spent before the call and is not refunded if the call fails.
            self._budget.reserve(route, tokens=route.max_tokens)
            text, tokens = self._invoke(route, messages, schema)
            return canonical_json({"text": text, "tokens": tokens})

        response, cached = self._cassette.call(
            kind="llm",
            provider=route.provider,
            model=route.model,
            request=request,
            live=live,
        )
        envelope = json.loads(response)
        latency_ms = (time.perf_counter() - started) * 1000
        return str(envelope["text"]), int(envelope["tokens"]), cached, latency_ms

    def _record(
        self,
        case_id: str,
        route: ModelRoute,
        meta: CallMeta,
        outcome: str,
        failures: list[str],
    ) -> None:
        if self._ledger is None:
            return
        self._ledger.append(
            case_id=case_id,
            node=f"llm:{meta.role}",
            kind="llm_call",
            data={
                "role": meta.role,
                "provider": route.provider,
                "model": route.model,
                "attempt": meta.attempt,
                "outcome": outcome,
                "failures": failures,
                "cached": meta.cached,
                "tokens": meta.tokens,
                "latency_ms": round(meta.latency_ms, 3),
                "template_sha256": meta.template_sha256,
                "request_sha256": meta.request_sha256,
                "response_sha256": meta.response_sha256,
            },
        )


def _check_reply(
    text: str, schema: type[BaseModel], validate: Validator | None
) -> tuple[BaseModel | None, list[str]]:
    try:
        parsed = schema.model_validate_json(text)
    except ValidationError:
        return None, ["schema"]
    failures = validate(text) if validate is not None else []
    if failures:
        return None, failures
    return parsed, []
