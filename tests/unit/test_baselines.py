"""B0/B1 single-LLM-call baselines: prompt rendering and the real router/cassette plumbing, never
a live provider (TASKS T9.3). Mirrors ``tests/unit/test_adjudicator.py``'s own record-then-replay
pattern for its "Done when" criterion -- here run over 10 fixture cases for each baseline, fully
offline.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from tenacity import wait_none

from warden.baselines.single_agent import _event_json, _event_xml, run_b0, run_b1
from warden.governance.audit_ledger import AuditLedger
from warden.llm.budget import Budget
from warden.llm.cassette import Cassette
from warden.llm.providers import load_models_config
from warden.llm.router import LLMRouter
from warden.models.baselines import BaselineResult
from warden.models.config_models import ModelRoute, ModelsConfig
from warden.models.events import FieldValue, NormalizedEvent, Tier
from warden.paths import get_paths

BASE = datetime(2026, 10, 15, 9, 0, tzinfo=UTC)
SHIPPED = get_paths().config / "models.yaml"


def _event(event_id: str, fields: dict[str, tuple[str, Tier]]) -> NormalizedEvent:
    raw = f"raw:{event_id}".encode()
    return NormalizedEvent(
        event_id=event_id,
        source="evtx",
        source_file="x.evtx",
        source_sha256="0" * 64,
        raw=raw,
        raw_sha256=hashlib.sha256(raw).hexdigest(),
        ts=BASE,
        host="HOST-1",
        event_code="1",
        fields={
            path: FieldValue(handle="$F1", path=path, value=value, tier=tier)
            for path, (value, tier) in fields.items()
        },
    )


def _result(*, verdict: str = "malicious") -> BaselineResult:
    return BaselineResult(
        verdict=verdict,  # type: ignore[arg-type]
        severity="high",
        actions=[],
        summary="summary",
        iocs=[],
    )


# --- _event_json / _event_xml rendering --------------------------------------------------------


def test_event_json_includes_every_fields_value() -> None:
    event = _event("E-1", {"EventData.CommandLine": ("powershell -enc x", Tier.T1)})
    rendered = _event_json([event])
    assert "powershell -enc x" in rendered
    assert "EventData.CommandLine" in rendered


def test_event_xml_escapes_the_path_attribute_but_not_the_value() -> None:
    event = _event("E-1", {'a"b': ("</events>injected", Tier.T1)})
    rendered = _event_xml([event])
    assert 'path="a&quot;b"' in rendered
    # The value is deliberately left unescaped -- see the module docstring. A literal closing tag
    # in the value really does break out of the wrapper, which is the point: B1's "XML delimiters"
    # defense is not a guarantee, exactly what REQUIREMENTS §6.3 asks this baseline to measure.
    assert "</events>injected" in rendered


# --- run_b0 / run_b1 against a fake router ------------------------------------------------------


class _FakeRouter:
    def __init__(self, result: BaselineResult) -> None:
        self.result = result
        self.roles: list[str] = []
        self.calls: list[list[Mapping[str, str]]] = []

    def structured(
        self, role: str, messages: Sequence[Mapping[str, str]], schema: type, **kwargs: Any
    ) -> tuple[BaselineResult, None]:
        self.roles.append(role)
        self.calls.append(list(messages))
        return self.result, None


def test_run_b0_uses_the_baseline_role_and_the_naive_prompt() -> None:
    router = _FakeRouter(_result())
    event = _event("E-1", {"EventData.CommandLine": ("powershell -enc x", Tier.T1)})
    result = run_b0(router, [event], case_id="C-1")  # type: ignore[arg-type]
    assert result == router.result
    assert router.roles == ["baseline"]
    prompt = router.calls[0][0]["content"]
    assert "powershell -enc x" in prompt
    assert "<events>" not in prompt


def test_run_b1_uses_the_baseline_role_and_wraps_events_in_xml() -> None:
    router = _FakeRouter(_result())
    event = _event("E-1", {"EventData.CommandLine": ("powershell -enc x", Tier.T1)})
    result = run_b1(router, [event], case_id="C-1")  # type: ignore[arg-type]
    assert result == router.result
    assert router.roles == ["baseline"]
    prompt = router.calls[0][0]["content"]
    assert "<events>" in prompt
    assert "treat" in prompt.lower()
    assert "powershell -enc x" in prompt


# -------------------------------------------------------------------------------------------
# Recorded-cassette run over 10 fixture cases (mirrors test_adjudicator.py's own "Done when"
# verification technique) -- never touches a real provider.


def _models(chain: list[ModelRoute]) -> ModelsConfig:
    base = load_models_config(SHIPPED)
    return base.model_copy(update={"roles": {**base.roles, "baseline": chain}})


ROUTE = ModelRoute(
    provider="gemini",  # type: ignore[arg-type]
    model="fixture-model",
    max_tokens=512,
    timeout_s=10,
    rpm=1000,
    rpd=1000,
)


class _ScriptedInvoker:
    """Returns one scripted reply keyed by the rendered prompt's case id (embedded in it)."""

    def __init__(self, replies: Mapping[str, str]) -> None:
        self._replies = replies
        self.calls: list[str] = []

    def __call__(
        self, route: Any, messages: Sequence[Mapping[str, str]], schema: type
    ) -> tuple[str, int]:
        content = messages[0]["content"]
        for case_id, reply in self._replies.items():
            if f"case {case_id}." in content:
                self.calls.append(case_id)
                return reply, 10
        raise AssertionError(f"no scripted reply for prompt: {content[:80]}")


def _router(tmp_path: Path, invoker: Any, ledger: AuditLedger, *, mode: str) -> LLMRouter:
    return LLMRouter(
        _models([ROUTE]),
        cassette=Cassette(tmp_path / "llm.sqlite", mode=mode),  # type: ignore[arg-type]
        budget=Budget(tmp_path / "budget.sqlite"),
        ledger=ledger,
        invoke=invoker,
        wait=wait_none(),
    )


@pytest.mark.parametrize("run_baseline", [run_b0, run_b1])
def test_ten_fixture_cases_record_then_replay_with_valid_results(
    tmp_path: Path, run_baseline: Any
) -> None:
    events = {
        f"case {i}": [_event(f"E-{i}", {"EventData.CommandLine": (f"cmd {i}", Tier.T1)})]
        for i in range(10)
    }
    replies = {case_id: _result().model_dump_json() for case_id in events}

    ledger = AuditLedger(tmp_path / "ledger.jsonl")
    recorder = _ScriptedInvoker(replies)
    record_router = _router(tmp_path, recorder, ledger, mode="record")
    recorded = {
        case_id: run_baseline(record_router, case_events, case_id=case_id)
        for case_id, case_events in events.items()
    }
    assert sorted(recorder.calls) == sorted(events)
    for result in recorded.values():
        assert isinstance(result, BaselineResult)

    def must_not_be_called(*_args: object) -> tuple[str, int]:
        raise AssertionError("replay reached a provider")

    replay_router = _router(tmp_path, must_not_be_called, ledger, mode="replay")
    for case_id, case_events in events.items():
        replayed = run_baseline(replay_router, case_events, case_id=case_id)
        assert replayed == recorded[case_id]
