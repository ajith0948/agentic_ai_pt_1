"""Model bake-off: does a candidate return guard-valid output on the v1 adjudicator call, and how
fast (TASKS V4.1, FR-AG2-01)?

The probe runs the unchanged ``adjudicator`` node, so prompt, per-case schema and output guard are
exactly v1's. Only the router is replaced: one call per alert, with no retry, cassette or budget,
so the time and the rate belong to the model alone. Before them each model gets one warm-up call
that is left out of every number, so that loading it is not counted; its time is reported apart.
What the two earlier LLM stages would supply is built by code and is the same for every candidate:
the knowledge chunks and the assessment's techniques come from the alert's own rule tags. Only
``dev`` items are ever probed, and only alerts whose prompt fits the smallest context of the
candidates: Ollama refuses a longer one, so it would measure the prompt and not the model. The
number of alerts left out for that reason is printed.
"""

from __future__ import annotations

import math
import re
import statistics
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any

import httpx
from langchain_core.runnables import RunnableConfig
from pydantic import BaseModel

from warden.agents.adjudicator import adjudicator
from warden.agents.sentinel_node import GROUP_PATHS
from warden.eval.bench_v2.context import BenchContext, assert_inside_bench
from warden.ingest.event_store import EventStore
from warden.ingest.handles import assign_handles
from warden.kb.catalog import load_chunk_index
from warden.llm.providers import OLLAMA_BASE_URL
from warden.llm.router import Invoker, NeedsHuman, Validator, default_invoker
from warden.models.alerts import Alert
from warden.models.bakeoff import BakeoffRow
from warden.models.bench_v2 import BakeoffWarmup, BenchV2Item
from warden.models.config_models import CandidateRoute
from warden.models.evidence import KBChunk, KBRef
from warden.models.state import TriageState
from warden.models.verdict import BehaviorAssessment, CandidateTechnique
from warden.security.injection_sentinel import inspect_events

_TECHNIQUE_TAG = re.compile(r"attack\.(t\d{4}(?:\.\d{3})?)", re.IGNORECASE)
_MAX_TECHNIQUES = 5  # BehaviorAssessment.techniques
_PROBE_TIMEOUT_S = 3.0
# A cautious estimate for JSON prompts: 3.0 to 3.1 characters per token were measured.
_CHARS_PER_TOKEN = 2.8
_REPLY_TOKENS = 1024  # room kept for the reply; measured verdicts took about 700


class BakeoffError(RuntimeError):
    """The bake-off cannot measure what it claims to. Nothing is reported."""


def technique_ids(rule_tags: Sequence[str]) -> list[str]:
    """ATT&CK technique ids named by Sigma-style rule tags, in tag order."""
    found = (_TECHNIQUE_TAG.fullmatch(tag) for tag in rule_tags)
    return list(dict.fromkeys(match.group(1).upper() for match in found if match))


def vram_mb_probe(model: str) -> int | None:
    """VRAM held by a loaded model according to the local Ollama daemon, or ``None``."""
    wanted = {model, f"{model}:latest"}
    try:
        response = httpx.get(f"{OLLAMA_BASE_URL}/api/ps", timeout=_PROBE_TIMEOUT_S)
        response.raise_for_status()
        for entry in response.json()["models"]:
            if entry.get("name") in wanted or entry.get("model") in wanted:
                return int(entry["size_vram"]) // (1024 * 1024)
    except Exception:  # a measurement only: whatever goes wrong, it was not measured
        return None
    return None


@dataclass
class _Call:
    seconds: float
    valid: bool
    error: bool


class _ProbeRouter:
    """Stands in for ``LLMRouter`` inside the adjudicator node: one timed call, then the node's
    own checks."""

    def __init__(self, route: CandidateRoute, invoke: Invoker, clock: Callable[[], float]) -> None:
        self._route = route
        self._invoke = invoke
        self._clock = clock
        self.calls: list[_Call] = []

    def structured(
        self,
        role: str,
        messages: Sequence[dict[str, str]],
        schema: type[BaseModel],
        *,
        case_id: str,
        template_sha256: str,
        validate: Validator | None = None,
    ) -> tuple[BaseModel, None]:
        started = self._clock()
        try:
            text, _tokens = self._invoke(self._route, messages, schema)
        except Exception as exc:  # a failed call is a result, not a fault of the probe
            self.calls.append(_Call(self._clock() - started, valid=False, error=True))
            raise NeedsHuman(role, type(exc).__name__) from exc
        call = _Call(self._clock() - started, valid=False, error=False)
        self.calls.append(call)
        parsed = schema.model_validate_json(text)  # raising leaves the call invalid
        if validate is not None and validate(text):
            raise NeedsHuman(role, "output rejected")
        call.valid = True
        return parsed, None


class _LengthRouter:
    """Records how long the adjudicator's prompt is. No model is called."""

    chars: int | None = None

    def structured(self, role: str, messages: Sequence[dict[str, str]], *_: Any, **__: Any) -> Any:
        self.chars = sum(len(message["content"]) for message in messages)
        raise NeedsHuman(role, "length only")


class _NoLedger:
    """A probe is not a triage run, so it writes nothing to the audit ledger."""

    def append(self, **_entry: Any) -> None:
        return None


def _case_state(store: EventStore, alert: Alert, chunks: dict[str, KBChunk]) -> TriageState:
    """The state the adjudicator reads, built as ``load_case`` and ``sentinel`` build it."""
    events = assign_handles(
        store.normalized_events([*alert.trigger_event_ids, *alert.context_event_ids])
    )
    by_technique: dict[str, KBChunk] = {}
    for chunk in chunks.values():
        if chunk.source == "attack":
            by_technique.setdefault(chunk.ref_id, chunk)
    wanted = technique_ids(alert.rule_tags)
    context = [by_technique[ref] for ref in wanted if ref in by_technique][:_MAX_TECHNIQUES]
    assessment = BehaviorAssessment(
        behaviors=[],
        techniques=[
            CandidateTechnique(
                technique_id=c.ref_id,
                kb_refs=[KBRef(source=c.source, ref_id=c.ref_id, chunk_id=c.chunk_id)],
            )
            for c in context
        ],
        chain_hypothesis="",
    )
    return {
        "case_id": alert.alert_id,
        "alert": alert,
        "events": events,
        "handles": {field.handle: field for event in events for field in event.fields.values()},
        "taint": inspect_events(events, group_paths=GROUP_PATHS),
        "evidence": [],
        "kb_context": context,
        "assessment": assessment,
    }


def _prompt_chars(state: TriageState) -> int:
    router = _LengthRouter()
    config: RunnableConfig = {"configurable": {"router": router, "ledger": _NoLedger()}}
    update = adjudicator(state, config)
    if router.chars is None:  # the node failed before it reached the model
        raise BakeoffError(f"{state['case_id']}: {update['errors'][0].message}")
    return router.chars


def _max_prompt_chars(candidates: Sequence[CandidateRoute]) -> float:
    """The longest prompt that every candidate can read and still answer."""
    contexts = [c.num_ctx for c in candidates if c.num_ctx is not None]
    return (min(contexts) - _REPLY_TOKENS) * _CHARS_PER_TOKEN if contexts else math.inf


def _case_states(
    ctx: BenchContext, items: Sequence[BenchV2Item], limit: int, max_chars: float
) -> tuple[list[TriageState], int]:
    """The first ``limit`` dev cases that fit, and how many were passed over as too long."""
    if limit <= 0:
        raise BakeoffError(f"limit must be positive, got {limit}")
    chosen = [item for item in items if item.split == "dev"]
    if not chosen:
        raise BakeoffError("no dev items to probe")
    assert_inside_bench(ctx.paths.warden_db, ctx)
    if not ctx.paths.warden_db.is_file():
        raise BakeoffError(f"no store at {ctx.paths.warden_db}: ingest and detect the suite first")
    chunks_file = ctx.paths.kb_local_enriched_chunks_file
    if not chunks_file.is_file():
        raise BakeoffError(f"no KB chunks at {chunks_file}: run `warden bench init` first")
    chunks = load_chunk_index(chunks_file)
    store = EventStore(ctx.paths.warden_db)
    states: list[TriageState] = []
    too_long = 0
    for item in chosen:
        if len(states) == limit:
            break
        alert = store.get_alert(item.alert_id)
        if alert is None:
            raise BakeoffError(f"alert {item.alert_id} is not in the suite store")
        state = _case_state(store, alert, chunks)
        if _prompt_chars(state) > max_chars:
            too_long += 1
        else:
            states.append(state)
    if not states:
        raise BakeoffError("no dev alert has a prompt that fits the candidates' context")
    return states, too_long


def _print_warmup(warmup: BakeoffWarmup) -> None:
    note = "" if warmup.answered else ", no reply"
    print(f"warm-up {warmup.name}: {warmup.seconds:.1f} s (not counted{note})", flush=True)


def _probe(candidate: CandidateRoute, state: TriageState, router: _ProbeRouter) -> None:
    """The adjudicator node on one case, which must reach the model."""
    before = len(router.calls)
    config: RunnableConfig = {"configurable": {"router": router, "ledger": _NoLedger()}}
    update = adjudicator(state, config)
    if len(router.calls) != before + 1:  # the node failed before it reached the model
        raise BakeoffError(f"{state['case_id']}: {update['errors'][0].message}")


def run_bakeoff(
    ctx: BenchContext,
    items: Sequence[BenchV2Item],
    candidates: Sequence[CandidateRoute],
    *,
    limit: int = 40,
    invoke: Invoker | None = None,
    vram_probe: Callable[[str], int | None] = vram_mb_probe,
    clock: Callable[[], float] = time.perf_counter,
    on_warmup: Callable[[BakeoffWarmup], None] = _print_warmup,
) -> list[BakeoffRow]:
    """One row per candidate over the first ``limit`` dev items that fit, in the given order."""
    states, too_long = _case_states(ctx, items, limit, _max_prompt_chars(candidates))
    if too_long:
        print(f"left out {too_long} dev alerts: their prompt does not fit the context", flush=True)
    call = invoke if invoke is not None else default_invoker({})
    rows = []
    for candidate in candidates:
        warm = _ProbeRouter(candidate, call, clock)
        _probe(candidate, states[0], warm)
        [first] = warm.calls
        on_warmup(
            BakeoffWarmup(name=candidate.name, seconds=first.seconds, answered=not first.error)
        )
        router = _ProbeRouter(candidate, call, clock)
        for state in states:
            _probe(candidate, state, router)
        seconds = sorted(c.seconds for c in router.calls)
        rows.append(
            BakeoffRow(
                name=candidate.name,
                schema_valid_rate=sum(c.valid for c in router.calls) / len(seconds),
                median_s=statistics.median(seconds),
                p95_s=seconds[math.ceil(0.95 * len(seconds)) - 1],
                vram_mb=vram_probe(candidate.model),
                errors=sum(c.error for c in router.calls),
            )
        )
    return rows
