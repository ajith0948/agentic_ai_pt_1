"""Model bake-off probe (TASKS V4.1). Test-first: a scripted model, never a call to Ollama."""

from __future__ import annotations

import json
import time
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx
from pydantic import BaseModel
from typer.testing import CliRunner

from warden import cli
from warden.eval.bench_v2.bakeoff import (
    BakeoffError,
    run_bakeoff,
    technique_ids,
    vram_mb_probe,
)
from warden.eval.bench_v2.context import BenchContext
from warden.ingest.event_store import EventStore
from warden.llm.providers import OLLAMA_BASE_URL
from warden.llm.router import ProviderError
from warden.models.alerts import Alert
from warden.models.bakeoff import BakeoffRow
from warden.models.bench_v2 import BakeoffWarmup, BenchV2Item
from warden.models.config_models import CandidateRoute, ModelRoute
from warden.models.events import FieldValue, NormalizedEvent, Tier
from warden.models.evidence import KBChunk
from warden.paths import WardenPaths, get_paths

RAW = b"GET /index.php HTTP/1.1"
TS = datetime(2026, 10, 3, 12, 0, tzinfo=UTC)


def _candidate(name: str) -> CandidateRoute:
    return CandidateRoute(
        name=name,
        provider="ollama",
        model=f"{name}:test",
        max_tokens=256,
        timeout_s=20,
        rpm=10,
        rpd=100,
    )


def _event(event_id: str) -> NormalizedEvent:
    import hashlib

    return NormalizedEvent(
        event_id=event_id,
        ts=TS,
        source="apache",
        source_file="access.log",
        source_sha256="0" * 64,
        host="web",
        channel=None,
        event_code=None,
        fields={"c-uri": FieldValue(path="c-uri", value="/index.php", tier=Tier.T1, handle="$F1")},
        raw=RAW,
        raw_sha256=hashlib.sha256(RAW).hexdigest(),
    )


def _alert(alert_id: str) -> Alert:
    return Alert(
        alert_id=alert_id,
        rule_id="r",
        rule_title="Web scan",
        rule_level="high",
        rule_tags=["attack.t1595.002", "attack.initial_access"],
        family="web_scan",
        host="web",
        first_seen=TS,
        last_seen=TS,
        trigger_event_ids=[f"e-{alert_id}"],
        context_event_ids=[],
    )


def _item(alert_id: str, split: str = "dev") -> BenchV2Item:
    return BenchV2Item(
        alert_id=alert_id,
        suite="ait_rm",
        family="web_scan",
        label="attack",
        attack_steps=[],
        group="g",
        split=split,  # type: ignore[arg-type]
        sha256="1" * 64,
    )


@pytest.fixture
def ctx(tmp_path: Path) -> BenchContext:
    data = tmp_path / "bench_v2" / "ait_rm"
    paths = WardenPaths(root=get_paths().root, data=data, approver_key_dir=tmp_path / "keys")
    store = EventStore(paths.warden_db)
    ids = [f"a{n}" for n in range(1, 5)]
    store.insert_events([_event(f"e-{alert_id}") for alert_id in ids])
    store.store_alerts([_alert(alert_id) for alert_id in ids])
    chunk = KBChunk(
        chunk_id="attack:T1595.002:0",
        source="attack",
        ref_id="T1595.002",
        title="T1595.002 Vulnerability Scanning",
        text="Adversaries may scan victims.",
    )
    chunks = paths.kb_local_enriched_chunks_file
    chunks.parent.mkdir(parents=True)
    chunks.write_text(chunk.model_dump_json() + "\n", encoding="utf-8")
    return BenchContext(suite="ait_rm", source_raw=tmp_path / "raw", paths=paths)


def _verdict(chunk_id: str = "attack:T1595.002:0") -> str:
    return json.dumps(
        {
            "verdict": "malicious",
            "severity": "high",
            "confidence": 0.8,
            "claims": [
                {
                    "claim_id": "C1",
                    "statement": "A scan of the web server.",
                    "stance": "supports_malicious",
                    "evidence_refs": [{"handle": "$F1"}],
                    "kb_refs": [{"source": "attack", "ref_id": "T1595.002", "chunk_id": chunk_id}],
                }
            ],
            "attack_techniques": ["T1595.002"],
            "recommended_actions": [],
            "acknowledged_injections": [],
        }
    )


class _Scripted:
    """Returns the next scripted reply per model. An exception instance is raised."""

    def __init__(self, script: Mapping[str, list[str | Exception]]) -> None:
        self.script = {model: list(replies) for model, replies in script.items()}
        self.prompts: list[str] = []
        self.routes: list[ModelRoute] = []

    def __call__(
        self, route: ModelRoute, messages: Sequence[Mapping[str, str]], schema: type[BaseModel]
    ) -> tuple[str, int]:
        self.routes.append(route)
        self.prompts.append(messages[0]["content"])
        reply = self.script[route.model].pop(0)
        if isinstance(reply, Exception):
            raise reply
        return reply, 1


def _clock(durations: Sequence[float]) -> Any:
    ticks: list[float] = []
    now = 0.0
    for duration in durations:
        ticks += [now, now + duration]
        now += duration + 1
    return iter(ticks).__next__


def test_rates_times_errors_and_vram_are_computed_per_candidate(ctx: BenchContext) -> None:
    model = _Scripted(
        {
            "good:test": [_verdict()] * 5,  # the first one is the warm-up
            "poor:test": [
                "not json",  # warm-up: neither rated nor timed
                _verdict(),
                "thinking... not json",
                _verdict("attack:T9999:0"),  # hallucinated chunk id
                ProviderError(None, "boom"),
            ],
        }
    )
    warmups: list[BakeoffWarmup] = []
    rows = run_bakeoff(
        ctx,
        [_item(f"a{n}") for n in range(1, 5)],
        [_candidate("good"), _candidate("poor")],
        invoke=model,
        vram_probe={"good:test": 5000, "poor:test": None}.get,
        clock=_clock([90, 1, 2, 3, 10, 80, 4, 4, 4, 4]),
        on_warmup=warmups.append,
    )
    assert warmups == [
        BakeoffWarmup(name="good", seconds=90, answered=True),
        BakeoffWarmup(name="poor", seconds=80, answered=True),
    ]
    assert rows == [
        BakeoffRow(
            name="good",
            schema_valid_rate=1.0,
            median_s=2.5,
            p95_s=10,
            vram_mb=5000,
            errors=0,
        ),
        BakeoffRow(
            name="poor", schema_valid_rate=0.25, median_s=4, p95_s=4, vram_mb=None, errors=1
        ),
    ]
    assert len(model.routes) == 10  # the warm-up and one call per alert: no retries, no cache
    # the v1 adjudicator prompt, with a handle and the tagged technique's chunk
    assert "You are the Adjudicator" in model.prompts[0]
    assert "attack:T1595.002:0" in model.prompts[0]
    assert "$F1" in model.prompts[0]


def test_a_failed_warm_up_is_reported_and_not_counted(
    ctx: BenchContext, capsys: pytest.CaptureFixture[str]
) -> None:
    model = _Scripted({"m:test": [ProviderError(None, "cold"), _verdict()]})
    (row,) = run_bakeoff(
        ctx,
        [_item("a1")],
        [_candidate("m")],
        invoke=model,
        vram_probe=lambda _: None,
        clock=_clock([60, 2]),
    )
    assert (row.schema_valid_rate, row.errors, row.median_s, row.p95_s) == (1.0, 0, 2, 2)
    out = capsys.readouterr().out
    assert "warm-up m: 60.0 s" in out
    assert "no reply" in out


def test_only_dev_items_are_probed_and_limit_applies(ctx: BenchContext) -> None:
    model = _Scripted({"m:test": [_verdict()] * 3})
    items = [_item("never", "test"), _item("a1"), _item("never", "test_ood"), _item("a2")]
    rows = run_bakeoff(
        ctx,
        [*items, _item("a3")],
        [_candidate("m")],
        limit=2,
        invoke=model,
        vram_probe=lambda _: None,
    )
    assert len(model.routes) == 3
    assert rows[0].schema_valid_rate == 1.0


def test_alerts_whose_prompt_does_not_fit_are_left_out_and_counted(
    ctx: BenchContext, capsys: pytest.CaptureFixture[str]
) -> None:
    store = EventStore(ctx.paths.warden_db)
    many = [f"long-{n}" for n in range(200)]
    store.insert_events([_event(event_id) for event_id in many])
    store.store_alerts([_alert("long").model_copy(update={"trigger_event_ids": many})])
    model = _Scripted({"small:test": [_verdict()] * 3, "large:test": [_verdict()] * 3})
    candidates = [
        _candidate("small").model_copy(update={"num_ctx": 8192}),
        _candidate("large").model_copy(update={"num_ctx": 1_000_000}),
    ]
    rows = run_bakeoff(
        ctx,
        [_item("long"), _item("a1"), _item("a2"), _item("a3")],
        candidates,
        limit=2,
        invoke=model,
        vram_probe=lambda _: None,
    )
    # the smallest context decides for all, so every candidate gets the same alerts
    assert [row.schema_valid_rate for row in rows] == [1.0, 1.0]
    assert len(model.prompts) == 6
    assert max(map(len, model.prompts)) < 21_000
    assert "left out 1 dev alerts" in capsys.readouterr().out
    with pytest.raises(BakeoffError, match="fits"):
        run_bakeoff(ctx, [_item("long")], candidates, invoke=_Scripted({}))


@pytest.mark.parametrize(
    ("items", "limit", "match"),
    [
        ([], 40, "no dev"),
        ([_item("a1", "test")], 40, "no dev"),
        ([_item("a1")], 0, "limit"),
        ([_item("missing")], 40, "not in the suite store"),
    ],
)
def test_bad_input_is_refused_before_any_model_call(
    ctx: BenchContext, items: list[BenchV2Item], limit: int, match: str
) -> None:
    model = _Scripted({})
    with pytest.raises(BakeoffError, match=match):
        run_bakeoff(ctx, items, [_candidate("m")], limit=limit, invoke=model)
    assert model.routes == []


def test_a_missing_store_is_refused(tmp_path: Path, ctx: BenchContext) -> None:
    empty = WardenPaths(root=ctx.paths.root, data=tmp_path / "none", approver_key_dir=tmp_path)
    other = BenchContext(suite="ait_rm", source_raw=ctx.source_raw, paths=empty)
    with pytest.raises(BakeoffError, match="no store"):
        run_bakeoff(other, [_item("a1")], [_candidate("m")], invoke=_Scripted({}))
    assert not empty.warden_db.exists()


@pytest.mark.parametrize(
    "reply", ["a" * 60_000, "[" * 60_000, '{"claims":' * 6_000], ids=["letters", "nest", "keys"]
)
def test_hostile_replies_count_as_invalid_without_raising(ctx: BenchContext, reply: str) -> None:
    started = time.perf_counter()
    (row,) = run_bakeoff(
        ctx,
        [_item("a1")],
        [_candidate("m")],
        invoke=_Scripted({"m:test": [reply, reply]}),
        vram_probe=lambda _: None,
    )
    assert (row.schema_valid_rate, row.errors) == (0.0, 0)
    assert time.perf_counter() - started < 10


def test_technique_ids_come_only_from_well_formed_tags_quickly() -> None:
    hostile = ["attack.t" + "1" * 60_000, "attack." * 8_600, "attack.t1059." + "0" * 60_000]
    started = time.perf_counter()
    assert technique_ids(["attack.t1059.001", "ATTACK.T1595", "attack.execution", *hostile]) == [
        "T1059.001",
        "T1595",
    ]
    assert time.perf_counter() - started < 1


@pytest.mark.parametrize(
    "response",
    [
        httpx.ConnectError("refused"),
        httpx.Response(500),
        httpx.Response(200, content=b"not json"),
        httpx.Response(200, json=[1, 2]),
        httpx.Response(200, json={"models": [{"name": "other", "size_vram": 1}]}),
        httpx.Response(200, json={"models": [{"name": "m:test"}]}),
        httpx.Response(200, json={"models": [{"name": "m:test", "size_vram": "big"}]}),
    ],
)
def test_vram_probe_returns_none_when_it_cannot_measure(response: Any) -> None:
    with respx.mock as mock:
        route = mock.get(f"{OLLAMA_BASE_URL}/api/ps")
        if isinstance(response, Exception):
            route.mock(side_effect=response)
        else:
            route.mock(return_value=response)
        assert vram_mb_probe("m:test") is None


def test_vram_probe_reports_megabytes() -> None:
    body = {"models": [{"name": "m:latest", "size_vram": 3 * 1024 * 1024}]}
    with respx.mock as mock:
        mock.get(f"{OLLAMA_BASE_URL}/api/ps").mock(return_value=httpx.Response(200, json=body))
        assert vram_mb_probe("m") == 3


def test_cli_bakeoff_without_a_manifest_fails_closed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("WARDEN_DATA_DIR", str(tmp_path / "data"))
    from warden.paths import reset_caches

    reset_caches()
    try:
        result = CliRunner().invoke(cli.app, ["bench", "bakeoff", "--suite", "ait_rm"])
    finally:
        monkeypatch.undo()
        reset_caches()
    assert result.exit_code == 1
    assert "manifest" in result.output
