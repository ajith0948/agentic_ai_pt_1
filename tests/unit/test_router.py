"""LLM router: fallback chain, retries, output checks, budget, cassette and ledger (TASKS T3.4).

Test-first with a scripted invoker, so no test reaches a provider. The shipped models.yaml is used
for the role names; each test replaces only the chain it exercises.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any, Literal

import pytest
from pydantic import BaseModel
from tenacity import wait_none

from warden.governance.audit_ledger import AuditLedger
from warden.llm.budget import Budget
from warden.llm.cassette import Cassette, request_key
from warden.llm.providers import load_models_config
from warden.llm.router import IdenticalResend, LLMRouter, NeedsHuman, ProviderError
from warden.models.config_models import ModelRoute, ModelsConfig
from warden.models.evidence import EvidenceRef, KBRef
from warden.models.field_analysis import BehaviorTag
from warden.models.verdict import BehaviorAssessment, CandidateTechnique, Claim
from warden.models.verdict import Verdict as RealVerdict
from warden.paths import get_paths
from warden.security.output_guard import KnownIds, constrained_verdict_schema

SHIPPED = get_paths().config / "models.yaml"
MALICIOUS = '{"verdict": "malicious"}'
MESSAGES: Sequence[Mapping[str, str]] = [{"role": "user", "content": "classify this"}]
TEMPLATE_SHA = "a" * 64


class Verdict(BaseModel):
    verdict: Literal["benign", "malicious"]


def _route(provider: str, model: str, *, rpd: int = 1000) -> ModelRoute:
    return ModelRoute(
        provider=provider,  # type: ignore[arg-type]
        model=model,
        max_tokens=256,
        timeout_s=10,
        rpm=1000,
        rpd=rpd,
    )


def _models(chain: list[ModelRoute]) -> ModelsConfig:
    base = load_models_config(SHIPPED)
    return base.model_copy(update={"roles": {**base.roles, "field_analyst": chain}})


class ScriptedInvoker:
    """Plays one outcome per call for each route: a text reply, or an exception to raise."""

    def __init__(self, script: Mapping[str, list[object]]) -> None:
        self._script = {key: list(outcomes) for key, outcomes in script.items()}
        self.calls: list[str] = []

    def __call__(
        self, route: ModelRoute, messages: Sequence[Mapping[str, str]], schema: type[BaseModel]
    ) -> tuple[str, int]:
        key = f"{route.provider}/{route.model}"
        self.calls.append(key)
        outcome = self._script[key].pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        assert isinstance(outcome, str)
        return outcome, 42


def _router(
    tmp_path: Path,
    models: ModelsConfig,
    invoker: Callable[..., tuple[str, int]],
    *,
    mode: str = "live",
) -> LLMRouter:
    return LLMRouter(
        models,
        cassette=Cassette(tmp_path / "llm.sqlite", mode=mode),  # type: ignore[arg-type]
        budget=Budget(tmp_path / "budget.sqlite"),
        ledger=AuditLedger(tmp_path / "ledger.jsonl"),
        invoke=invoker,
        wait=wait_none(),
    )


def _call(router: LLMRouter, validate: Callable[[str], list[str]] | None = None) -> Any:
    return router.structured(
        "field_analyst",
        MESSAGES,
        Verdict,
        case_id="C-1",
        template_sha256=TEMPLATE_SHA,
        validate=validate,
    )


PRIMARY = _route("gemini", "primary-model")
SECONDARY = _route("groq", "secondary-model")


def test_429_on_primary_is_retried_then_the_fallback_is_used(tmp_path: Path) -> None:
    invoker = ScriptedInvoker(
        {
            "gemini/primary-model": [ProviderError(429), ProviderError(429), ProviderError(429)],
            "groq/secondary-model": [MALICIOUS],
        }
    )
    router = _router(tmp_path, _models([PRIMARY, SECONDARY]), invoker)

    parsed, meta = _call(router)

    assert parsed == Verdict(verdict="malicious")
    assert meta.provider == "groq"
    assert invoker.calls == ["gemini/primary-model"] * 3 + ["groq/secondary-model"]


def test_non_retryable_client_error_skips_straight_to_the_fallback(tmp_path: Path) -> None:
    invoker = ScriptedInvoker(
        {
            "gemini/primary-model": [ProviderError(400)],
            "groq/secondary-model": [MALICIOUS],
        }
    )
    router = _router(tmp_path, _models([PRIMARY, SECONDARY]), invoker)
    _call(router)
    assert invoker.calls == ["gemini/primary-model", "groq/secondary-model"]


def test_schema_failures_are_retried_twice_then_need_a_human(tmp_path: Path) -> None:
    invoker = ScriptedInvoker({"gemini/primary-model": ["not json", "still not", "nope"]})
    router = _router(tmp_path, _models([PRIMARY]), invoker)

    with pytest.raises(NeedsHuman, match="rejected 3 times"):
        _call(router)
    assert invoker.calls == ["gemini/primary-model"] * 3


def test_a_valid_reply_after_one_bad_reply_succeeds_on_attempt_two(tmp_path: Path) -> None:
    invoker = ScriptedInvoker({"gemini/primary-model": ["not json", MALICIOUS]})
    router = _router(tmp_path, _models([PRIMARY]), invoker)

    _, meta = _call(router)

    assert meta.attempt == 1
    assert invoker.calls == ["gemini/primary-model"] * 2


def test_output_guard_rejections_are_retried_like_schema_failures(tmp_path: Path) -> None:
    invoker = ScriptedInvoker({"gemini/primary-model": ["BAD", MALICIOUS]})
    router = _router(tmp_path, _models([PRIMARY]), invoker)

    def guard(text: str) -> list[str]:
        return ["instruction_like"] if "BAD" in text else []

    parsed, _ = _call(router, validate=guard)
    assert parsed.verdict == "malicious"


def test_persistent_guard_rejection_needs_a_human(tmp_path: Path) -> None:
    invoker = ScriptedInvoker({"gemini/primary-model": [MALICIOUS] * 3})
    router = _router(tmp_path, _models([PRIMARY]), invoker)

    with pytest.raises(NeedsHuman):
        _call(router, validate=lambda _text: ["unknown_reference"])


def test_quota_exhaustion_on_primary_moves_to_the_fallback(tmp_path: Path) -> None:
    invoker = ScriptedInvoker(
        {
            "gemini/primary-model": [MALICIOUS],
            "groq/secondary-model": [MALICIOUS],
        }
    )
    tight_primary = _route("gemini", "primary-model", rpd=1)
    router = _router(tmp_path, _models([tight_primary, SECONDARY]), invoker)

    _call(router)  # spends the primary's only daily request
    _, meta = _call(router)

    assert meta.provider == "groq"
    assert invoker.calls == ["gemini/primary-model", "groq/secondary-model"]


def test_every_route_exhausted_needs_a_human(tmp_path: Path) -> None:
    invoker = ScriptedInvoker({"gemini/primary-model": [ProviderError(503)] * 3})
    router = _router(tmp_path, _models([PRIMARY]), invoker)
    with pytest.raises(NeedsHuman, match="gemini/primary-model"):
        _call(router)


def test_each_successful_call_writes_one_ledger_entry(tmp_path: Path) -> None:
    invoker = ScriptedInvoker({"gemini/primary-model": [MALICIOUS, MALICIOUS]})
    router = _router(tmp_path, _models([PRIMARY]), invoker)
    _call(router)
    _call(router)

    entries = [e for e in AuditLedger(tmp_path / "ledger.jsonl").read_all() if e.kind == "llm_call"]
    assert len(entries) == 2
    data = entries[0].data
    assert data["model"] == "primary-model"
    assert data["provider"] == "gemini"
    assert data["template_sha256"] == TEMPLATE_SHA
    assert data["tokens"] == 42
    assert {"request_sha256", "response_sha256", "latency_ms", "cached"} <= set(data)


def test_replay_serves_the_recorded_reply_without_calling_a_provider(tmp_path: Path) -> None:
    recording = ScriptedInvoker({"gemini/primary-model": [MALICIOUS]})
    first, _ = _call(_router(tmp_path, _models([PRIMARY]), recording, mode="record"))

    def must_not_be_called(*_args: object) -> tuple[str, int]:
        raise AssertionError("replay reached a provider")

    replayed, meta = _call(_router(tmp_path, _models([PRIMARY]), must_not_be_called, mode="replay"))
    assert replayed == first
    assert meta.cached is True


def test_a_reply_recorded_under_other_model_settings_is_not_replayed(tmp_path: Path) -> None:
    recording = ScriptedInvoker({"gemini/primary-model": [MALICIOUS]})
    _call(_router(tmp_path, _models([PRIMARY]), recording, mode="record"))

    for changed in ({"think": False}, {"num_ctx": 8192}):
        route = PRIMARY.model_copy(update=changed)
        with pytest.raises(NeedsHuman):
            _call(_router(tmp_path, _models([route]), ScriptedInvoker({}), mode="replay"))


def test_unset_model_settings_leave_the_recording_key_unchanged(tmp_path: Path) -> None:
    invoker = ScriptedInvoker({"gemini/primary-model": [MALICIOUS]})
    _, meta = _call(_router(tmp_path, _models([PRIMARY]), invoker))
    request = {
        "role": "field_analyst",
        "messages": [dict(message) for message in MESSAGES],
        "schema": Verdict.model_json_schema(),
        "temperature": 0,
        "max_tokens": PRIMARY.max_tokens,
        "attempt": 0,
    }
    assert meta.request_sha256 == request_key(
        kind="llm", provider="gemini", model="primary-model", request=request
    )


def test_the_real_degenerate_repetition_truncation_is_rejected_as_a_schema_failure(
    tmp_path: Path,
) -> None:
    """Regression for the 2026-10-25 "fix local behavioral analyst structured output" directive:
    reproduces, offline and deterministically, the exact failure shape observed live against
    ollama/llama3.2:3b-instruct-q4_K_M -- the model repeated a single BehaviorTag value inside the
    `behaviors` array and never closed it before the configured completion budget was exhausted,
    leaving truncated, unparseable JSON (Ollama's own done_reason was 'length', eval_count exactly
    the configured max_tokens). This pins that such a payload is correctly classified as a schema
    failure -- never silently accepted -- and that persistent truncation across all 3 attempts
    still reaches NeedsHuman: the fail-closed behavior any future fix to the generation length or
    sampling must preserve (CLAUDE.md rule 3).
    """
    truncated = '{"behaviors": [' + '"encoded_command", ' * 600
    route = _route("ollama", "llama3.2:3b-instruct-q4_K_M")
    invoker = ScriptedInvoker({"ollama/llama3.2:3b-instruct-q4_K_M": [truncated] * 3})
    router = _router(tmp_path, _models([route]), invoker)
    with pytest.raises(NeedsHuman, match="rejected 3 times"):
        router.structured(
            "field_analyst",
            MESSAGES,
            BehaviorAssessment,
            case_id="C-1",
            template_sha256=TEMPLATE_SHA,
        )
    assert invoker.calls == ["ollama/llama3.2:3b-instruct-q4_K_M"] * 3


def test_a_bounded_behavior_assessment_reply_succeeds(tmp_path: Path) -> None:
    valid = BehaviorAssessment(
        behaviors=[BehaviorTag.ENCODED_COMMAND],
        techniques=[
            CandidateTechnique(
                technique_id="T1059.001",
                kb_refs=[KBRef(source="attack", ref_id="T1059.001", chunk_id="attack:T1059.001:0")],
            )
        ],
        chain_hypothesis="x",
        extra_queries=[],
    ).model_dump_json()
    route = _route("ollama", "llama3.2:3b-instruct-q4_K_M")
    invoker = ScriptedInvoker({"ollama/llama3.2:3b-instruct-q4_K_M": [valid]})
    router = _router(tmp_path, _models([route]), invoker)
    parsed, _ = router.structured(
        "field_analyst", MESSAGES, BehaviorAssessment, case_id="C-1", template_sha256=TEMPLATE_SHA
    )
    assert isinstance(parsed, BehaviorAssessment)
    assert parsed.behaviors == [BehaviorTag.ENCODED_COMMAND]


def test_replay_skips_a_route_that_failed_at_record_time(tmp_path: Path) -> None:
    recording = ScriptedInvoker(
        {
            "gemini/primary-model": [ProviderError(429)] * 3,
            "groq/secondary-model": [MALICIOUS],
        }
    )
    _call(_router(tmp_path, _models([PRIMARY, SECONDARY]), recording, mode="record"))

    def must_not_be_called(*_args: object) -> tuple[str, int]:
        raise AssertionError("replay reached a provider")

    _, meta = _call(
        _router(tmp_path, _models([PRIMARY, SECONDARY]), must_not_be_called, mode="replay")
    )
    assert meta.provider == "groq"


# ------------------------------------------------------------- adjudicator reliability fix (T6)
# Regression tests for the 2026-10-25 "final adjudicator reliability fix" directive's root cause:
# the local Ollama model repeatedly wrote a `supports_malicious` claim with empty `kb_refs`,
# which `Claim._malicious_needs_kb` (models/verdict.py) correctly rejects every time, exhausting
# the router's retries. These tests pin the router's own generic schema-check/retry/fallback
# mechanism (unchanged by this directive) against the real `Verdict`/`Claim` shape and the new
# `constrained_verdict_schema`, not just against the locally-defined stub `Verdict` the rest of
# this file uses for the simpler routing-chain tests above.

_OLLAMA_ROUTE = _route("ollama", "llama3.2:3b-instruct-q4_K_M")

_BAD_MALICIOUS_CLAIM_EMPTY_KB_REFS = json.dumps(
    {
        "verdict": "suspicious",
        "severity": "low",
        "confidence": 0.5,
        "claims": [
            {
                "claim_id": "C1",
                "statement": "Encoded PowerShell command line observed on the host.",
                "stance": "supports_malicious",
                "evidence_refs": [{"evidence_id": "EV-001", "handle": None}],
                "kb_refs": [],
                "behaviors": ["encoded_command"],
                "iocs": [],
            }
        ],
        "attack_techniques": ["T1059.001"],
        "recommended_actions": [],
        "acknowledged_injections": [],
    }
)


def test_a_malicious_claim_with_empty_kb_refs_is_rejected_as_a_schema_failure(
    tmp_path: Path,
) -> None:
    """Regression for this directive's root cause: reproduces, offline and deterministically, the
    exact failure shape observed live against the local Ollama model -- a `Verdict` reply whose
    only claim carries `"stance": "supports_malicious"` with `"kb_refs": []`, rejected by
    `Claim._malicious_needs_kb`. Pins that this remains a schema failure -- never silently
    accepted -- and that persistent repetition across all 3 attempts still reaches `NeedsHuman`:
    the fail-closed behavior this directive's own fix (the adjudicator's prompt escape hatch +
    `constrained_verdict_schema`) must help the model avoid triggering, never weaken or bypass
    (CLAUDE.md rule 3; this directive's step 5)."""
    invoker = ScriptedInvoker(
        {"ollama/llama3.2:3b-instruct-q4_K_M": [_BAD_MALICIOUS_CLAIM_EMPTY_KB_REFS] * 3}
    )
    router = _router(tmp_path, _models([_OLLAMA_ROUTE]), invoker)
    with pytest.raises(NeedsHuman, match="rejected 3 times"):
        router.structured(
            "field_analyst",
            MESSAGES,
            RealVerdict,
            case_id="C-1",
            template_sha256=TEMPLATE_SHA,
        )
    assert invoker.calls == ["ollama/llama3.2:3b-instruct-q4_K_M"] * 3


def test_a_grounded_malicious_verdict_reply_succeeds(tmp_path: Path) -> None:
    """The valid, prompt-compliant shape: a `supports_malicious` claim with a real `kb_refs`
    entry succeeds on the first attempt, never retried."""
    valid = RealVerdict(
        verdict="malicious",
        severity="high",
        confidence=0.8,
        claims=[
            Claim(
                claim_id="C1",
                statement="Encoded PowerShell command line observed on the host.",
                stance="supports_malicious",
                evidence_refs=[EvidenceRef(evidence_id="EV-001")],
                kb_refs=[KBRef(source="attack", ref_id="T1059.001", chunk_id="attack:T1059.001:0")],
                behaviors=[BehaviorTag.ENCODED_COMMAND],
            )
        ],
        attack_techniques=["T1059.001"],
        recommended_actions=[],
        acknowledged_injections=[],
    ).model_dump_json()
    invoker = ScriptedInvoker({"ollama/llama3.2:3b-instruct-q4_K_M": [valid]})
    router = _router(tmp_path, _models([_OLLAMA_ROUTE]), invoker)
    parsed, meta = router.structured(
        "field_analyst", MESSAGES, RealVerdict, case_id="C-1", template_sha256=TEMPLATE_SHA
    )
    assert isinstance(parsed, RealVerdict)
    assert parsed.claims[0].kb_refs[0].chunk_id == "attack:T1059.001:0"
    assert meta.attempt == 0


def test_a_hallucinated_chunk_id_against_the_constrained_verdict_schema_is_rejected(
    tmp_path: Path,
) -> None:
    """The schema half of this directive's fix: when the adjudicator node passes
    `constrained_verdict_schema`'s per-case result as `router.structured`'s own `schema` argument
    (not merely used to validate the reply afterward), a chunk id the real, unmodified `Verdict`
    would accept syntactically -- but that was never retrieved for this case -- must still be
    rejected at the router's own schema-check step, before `guard_verdict` ever runs. Same
    structural narrowing already proven for the behavioral analyst's
    `constrained_assessment_schema` (test_output_guard.py), exercised here through the router."""
    known = KnownIds(
        evidence_ids=frozenset({"EV-001"}),
        handles=frozenset(),
        chunk_ids=frozenset({"attack:T1059.001:0"}),
        action_names=frozenset(),
    )
    schema = constrained_verdict_schema(known)
    hallucinated = RealVerdict(
        verdict="malicious",
        severity="high",
        confidence=0.8,
        claims=[
            Claim(
                claim_id="C1",
                statement="x",
                stance="supports_malicious",
                evidence_refs=[EvidenceRef(evidence_id="EV-001")],
                kb_refs=[KBRef(source="attack", ref_id="T9999", chunk_id="attack:T9999:0")],
            )
        ],
        attack_techniques=["T9999"],
        recommended_actions=[],
        acknowledged_injections=[],
    ).model_dump_json()
    # The real, unmodified Verdict has no chunk_id constraint and accepts this syntactically --
    # exactly why guard_verdict remains the backstop, never replaced by this schema narrowing.
    assert isinstance(RealVerdict.model_validate_json(hallucinated), RealVerdict)

    invoker = ScriptedInvoker({"ollama/llama3.2:3b-instruct-q4_K_M": [hallucinated] * 3})
    router = _router(tmp_path, _models([_OLLAMA_ROUTE]), invoker)
    with pytest.raises(NeedsHuman, match="rejected 3 times"):
        router.structured(
            "field_analyst", MESSAGES, schema, case_id="C-1", template_sha256=TEMPLATE_SHA
        )


def test_malformed_json_against_the_constrained_verdict_schema_is_rejected(
    tmp_path: Path,
) -> None:
    """Malformed (non-JSON) output against the new per-case schema is rejected the same way as
    against the real schema -- the narrowing never changes how a syntactically broken reply is
    handled."""
    known = KnownIds(
        evidence_ids=frozenset(),
        handles=frozenset(),
        chunk_ids=frozenset({"attack:T1059.001:0"}),
        action_names=frozenset(),
    )
    schema = constrained_verdict_schema(known)
    invoker = ScriptedInvoker({"ollama/llama3.2:3b-instruct-q4_K_M": ["not json at all"] * 3})
    router = _router(tmp_path, _models([_OLLAMA_ROUTE]), invoker)
    with pytest.raises(NeedsHuman, match="rejected 3 times"):
        router.structured(
            "field_analyst", MESSAGES, schema, case_id="C-1", template_sha256=TEMPLATE_SHA
        )


def test_ollama_connection_failure_on_every_attempt_needs_a_human(tmp_path: Path) -> None:
    """'Ollama unavailable' shape (this directive's step 6): a connection failure (no HTTP status
    -- the shape `default_invoker` maps an SDK connection error to, e.g. the local Ollama server
    isn't running) is retryable (`ProviderError.retryable` is `True` when `status is None`),
    retried `MAX_PROVIDER_ATTEMPTS` times, then -- with no fallback configured -- the whole chain
    fails closed to `NeedsHuman`, never a silent benign verdict."""
    invoker = ScriptedInvoker(
        {"ollama/llama3.2:3b-instruct-q4_K_M": [ProviderError(None, "ConnectError")] * 3}
    )
    router = _router(tmp_path, _models([_OLLAMA_ROUTE]), invoker)
    with pytest.raises(NeedsHuman, match=re.escape("llama3.2:3b-instruct-q4_K_M")):
        router.structured(
            "field_analyst", MESSAGES, RealVerdict, case_id="C-1", template_sha256=TEMPLATE_SHA
        )
    assert invoker.calls == ["ollama/llama3.2:3b-instruct-q4_K_M"] * 3


# ------------------------------------------------ retries that revise the request (TASKS V4.6)


class _Recorder:
    """Keeps the messages of every call and plays the replies in order."""

    def __init__(self, *replies: str) -> None:
        self.replies = list(replies)
        self.sent: list[list[dict[str, str]]] = []

    def __call__(
        self, route: ModelRoute, messages: Sequence[Mapping[str, str]], schema: type[BaseModel]
    ) -> tuple[str, int]:
        self.sent.append([dict(message) for message in messages])
        return self.replies.pop(0), 1


def _revised_call(router: LLMRouter, **kwargs: Any) -> Any:
    return router.structured(
        "field_analyst",
        MESSAGES,
        Verdict,
        case_id="C-1",
        template_sha256=TEMPLATE_SHA,
        **kwargs,
    )


def test_a_retry_sends_the_revised_messages_built_from_the_failures(tmp_path: Path) -> None:
    invoker = _Recorder("not json", MALICIOUS)
    router = _router(tmp_path, _models([PRIMARY]), invoker)
    seen: list[list[str]] = []

    def revise(failures: list[str]) -> list[dict[str, str]]:
        seen.append(failures)
        return [{"role": "user", "content": "classify this; fix: " + ",".join(failures)}]

    _, meta = _revised_call(router, revise=revise)

    assert meta.attempt == 1
    assert seen == [["schema"]]
    assert invoker.sent[0] == list(MESSAGES)
    assert invoker.sent[1] == [{"role": "user", "content": "classify this; fix: schema"}]


def test_a_byte_identical_resend_raises(tmp_path: Path) -> None:
    invoker = _Recorder("not json", MALICIOUS)
    router = _router(tmp_path, _models([PRIMARY]), invoker)

    with pytest.raises(IdenticalResend):
        _revised_call(router, revise=lambda failures: list(MESSAGES))
    assert len(invoker.sent) == 1
    assert issubclass(IdenticalResend, NeedsHuman)


def test_max_attempts_limits_the_calls(tmp_path: Path) -> None:
    invoker = _Recorder("not json", MALICIOUS)
    router = _router(tmp_path, _models([PRIMARY]), invoker)

    with pytest.raises(NeedsHuman, match="rejected 1 times"):
        _revised_call(router, max_attempts=1)
    assert len(invoker.sent) == 1


def test_has_role_says_whether_a_chain_is_configured(tmp_path: Path) -> None:
    models = _models([PRIMARY])
    without = models.model_copy(
        update={"roles": {k: v for k, v in models.roles.items() if k != "judge"}}
    )
    router = _router(tmp_path, without, _Recorder())

    assert router.has_role("field_analyst")
    assert not router.has_role("judge")
