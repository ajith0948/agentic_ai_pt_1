"""The ``agents`` method of ``warden bench run``: the v2 graph on one alert at a time
(ARCHITECTURE §17.6, §17.8, TASKS V4.8).

Everything a run reads and writes is in the suite root: the store the tool servers answer from, the
knowledge index, the cassette (`record` mode), and one ledger and case file per alert. Nothing can
act on a host: the response server is not started and the ``execute`` and ``human_review`` stages
are replaced.

Each result holds the final outcome (``prediction``, after the closing rule and the gate) and what
the agents judged before them (``opinion``, for measurement only). An alert for which the model or
the knowledge search gave no answer at all is stored only once a later alert gets one, so a service
that is down stops the run instead of filling it with abstentions.

``without_challenger`` is the ablation arm (FR-EV2-04), on `dev` only. It keeps its own ledger and
case files and takes saved replies from the cassette, so only requests the full agents never made
reach the model.
"""

from __future__ import annotations

import re
import time
from collections import defaultdict
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal

from langchain_core.runnables import RunnableConfig
from pydantic import BaseModel

from warden.agents.base import NodeBody, node
from warden.agents.proposer import V2_ROLES
from warden.detection.risk_score import load_weights, score_alert
from warden.eval.bench_builder import alert_sha256
from warden.eval.bench_v2.context import BenchContext, assert_inside_bench
from warden.eval.bench_v2.freeze import load_manifest
from warden.governance.audit_ledger import AuditLedger
from warden.governance.policy_engine import LoadedPolicy, load_policy
from warden.graph.build import build_graph
from warden.graph.routing import agreed_threat
from warden.ingest.event_store import EventStore
from warden.kb.catalog import load_chunk_index
from warden.llm.budget import Budget
from warden.llm.cassette import Cassette
from warden.llm.providers import load_models_config
from warden.llm.router import CallMeta, Invoker, LLMRouter, NeedsHuman, default_invoker
from warden.ml import alert_model as am
from warden.ml import training_data as td
from warden.models.agents_v2 import MAX_SELECTED, Challenge, Judgement
from warden.models.alerts import Alert
from warden.models.bench_v2 import BenchV2Item, BinaryLabel, MethodResult
from warden.models.config_models import ModelRoute, ModelsConfig, ToolPolicyConfig
from warden.models.evidence import KBChunk
from warden.models.ml import MLAlertScore
from warden.models.risk import RiskWeights
from warden.models.state import RunConfig, TriageState
from warden.paths import WardenPaths
from warden.tools.args import RULE_ID_PATTERN
from warden.tools.broker import RESULT_MODELS, ServerSpec, StdioTransport, ToolBroker, Transport
from warden.tools.case import load_case_scope
from warden.tools.playbooks import LoadedPlaybook, load_playbooks
from warden.tools.validation import load_tool_policy

AgentMode = Literal["blind", "informed"]
ScoreFn = Callable[[BenchContext, Sequence[BenchV2Item]], Mapping[str, MLAlertScore]]
TransportFactory = Callable[[WardenPaths], Transport]

_MODES: dict[str, AgentMode] = {"blind": "blind", "informed": "informed"}
_ROLES = ("field_analyst", *V2_ROLES)
_LABEL: dict[str, BinaryLabel] = {"malicious": "attack", "suspicious": "attack", "benign": "benign"}
# No threat-intel call is planned: a benchmark run sends nothing to an outside service.
_NO_INTEL = frozenset(tool for tool in RESULT_MODELS if tool.startswith("intel."))
MAX_UNANSWERED = 3  # alerts in a row without any answer from a service
_NO_ROUTE = "every route failed"  # the router's reason when no model gave a reply
_SAFE_NAME = re.compile(r"[A-Za-z0-9_-]{1,128}")  # an alert id names its ledger and case file


class AgentRunError(RuntimeError):
    """The agents cannot run, or cannot go on. The message holds no case text."""


def local_servers(paths: WardenPaths) -> dict[str, ServerSpec]:
    """The tool servers of a benchmark run, on the suite root. No ``response`` server, so no
    action can be taken, and no ``intel`` server."""
    env = {"WARDEN_DATA_DIR": str(paths.data)}
    kb = {**env, "WARDEN_KB_LOCAL_ONLY": "true", "WARDEN_KB_LOCAL_INDEX": "enriched"}
    return {
        name: ServerSpec(args=("-m", f"warden.tools.servers.{name}_server"), env=own)
        for name, own in (("siem", env), ("assets", env), ("kb", kb))
    }


def local_transport(paths: WardenPaths) -> Transport:
    return StdioTransport(local_servers(paths), cwd=paths.root)


@node("execute")
def _no_action(state: TriageState, config: RunnableConfig) -> dict[str, Any]:
    return {"executed_actions": []}


@node("human_review")
def _no_review(state: TriageState, config: RunnableConfig) -> dict[str, Any]:
    return {"approvals": []}  # nobody is asked and nothing is approved


@node("challenger")
def _no_challenge(state: TriageState, config: RunnableConfig) -> dict[str, Any]:
    """Nobody tests the proposal: a stand-in that agrees with it and adds nothing. As with a real
    agreement, a threat stands as proposed and anything else goes to the judge."""
    proposal = state["proposal"]
    reply = Challenge(agrees=True, counter_selected=[], unanswered=[], verdict=proposal.verdict)
    update: dict[str, Any] = {"challenge": reply}
    if agreed_threat(proposal, reply):
        update["judgement"] = Judgement(
            verdict=proposal.verdict,
            selected=proposal.selected[:MAX_SELECTED],
            actions=[],
            extra_query=None,
        )
    return update


_STAGES: dict[str, NodeBody] = {"execute": _no_action, "human_review": _no_review}


@dataclass
class _Meter:
    """Counts the requests that reach the model for one alert."""

    invoke: Invoker
    calls: int = 0
    tokens: int = 0

    def __call__(
        self, route: ModelRoute, messages: Sequence[Mapping[str, str]], schema: type[BaseModel]
    ) -> tuple[str, int]:
        self.calls += 1
        text, tokens = self.invoke(route, messages, schema)
        self.tokens += tokens
        return text, tokens


@dataclass
class _Watched:
    """The router, noting a call that no route answered."""

    router: LLMRouter
    unanswered: bool = field(default=False)

    def has_role(self, role: str) -> bool:
        return self.router.has_role(role)

    def structured(
        self,
        role: str,
        messages: Sequence[Mapping[str, str]],
        schema: type[BaseModel],
        **kwargs: Any,
    ) -> tuple[BaseModel, CallMeta]:
        try:
            return self.router.structured(role, messages, schema, **kwargs)
        except NeedsHuman as exc:
            self.unanswered = self.unanswered or exc.reason.startswith(_NO_ROUTE)
            raise


@dataclass(frozen=True)
class _Config:
    models: ModelsConfig
    tool_policy: ToolPolicyConfig
    playbooks: dict[str, LoadedPlaybook]
    policy: LoadedPolicy
    weights: RiskWeights
    chunks: dict[str, KBChunk]


@dataclass(frozen=True)
class _Session:
    """What every alert of one run shares."""

    ctx: BenchContext
    mode: AgentMode
    config: _Config
    store: EventStore
    alerts: dict[str, Alert]  # those of the run
    neighbours: dict[str, list[Alert]]  # all of the run's split, by host, without event ids
    scores: Mapping[str, MLAlertScore]  # `informed` only
    cassette: Cassette
    budget: Budget
    graph: Any


def _load_config(ctx: BenchContext) -> _Config:
    """Everything the run is configured by, checked before the first alert."""
    index = ctx.paths.kb_local_enriched_dir
    assert_inside_bench(index, ctx)
    chunks = ctx.paths.kb_local_enriched_chunks_file
    if not chunks.is_file() or not ctx.paths.kb_local_enriched_qdrant_dir.is_dir():
        raise AgentRunError(
            f"no knowledge index in the {ctx.suite} suite root ({index}): run "
            f"`uv run warden bench init --suite {ctx.suite}` first"
        )
    try:
        models = load_models_config(ctx.paths.config / "models.yaml")
        for role in _ROLES:
            routes = models.roles.get(role)
            if not routes or any(route.provider != "ollama" for route in routes):
                raise AgentRunError(f"models.yaml needs a local route and no other for {role!r}")
        tool_policy = load_tool_policy(ctx.paths.config / "tool_policy.yaml")
        return _Config(
            models=models,
            tool_policy=tool_policy,
            playbooks=load_playbooks(ctx.paths.config / "playbooks", tool_policy),
            policy=load_policy(ctx.paths.config / "policy.yaml"),
            weights=load_weights(ctx.paths.config / "risk_score.yaml"),
            chunks=load_chunk_index(chunks),
        )
    except (OSError, ValueError) as exc:
        raise AgentRunError(f"cannot load the agents' configuration: {exc}") from exc


def _unavailable(alert: Alert) -> frozenset[str]:
    """Tools the plan leaves out. A rule id that is not one of ours (every ``real_alerts`` one)
    is refused as a tool argument, so its history lookup could only send the alert to a person."""
    if re.fullmatch(RULE_ID_PATTERN, alert.rule_id):
        return _NO_INTEL
    return _NO_INTEL | {"siem.prior_alerts"}


class AgentsMethod:
    """A ``METHODS`` entry. ``invoke`` and ``transport`` are replaced by tests."""

    checkpoint = 1  # a result costs minutes of model time: write each one at once
    slow = True  # the runner prints an estimate first

    def __init__(
        self,
        scores: ScoreFn,
        *,
        invoke: Invoker | None = None,
        transport: TransportFactory = local_transport,
        challenger: bool = True,
    ) -> None:
        self.scores = scores
        self._invoke = invoke
        self._transport = transport
        self._challenger = challenger

    def without_challenger(self) -> AgentsMethod:
        """The same agents without the challenger, for the `dev` ablation."""
        return AgentsMethod(
            self.scores, invoke=self._invoke, transport=self._transport, challenger=False
        )

    def prepare(self, ctx: BenchContext, mode: str | None) -> None:
        """Every check that needs no alert, before the test lock is taken."""
        if mode not in _MODES:
            raise AgentRunError("the agents method needs --mode blind or --mode informed")
        if not ctx.paths.warden_db.is_file():
            raise AgentRunError(f"no event store at {ctx.paths.warden_db}: build the suite first")
        _load_config(ctx)
        if mode == "informed":
            try:
                source = td.model_source(ctx)
                am.load_chosen_model(source.root, variant=source.variant)
            except (td.TrainingDataError, am.AlertModelError) as exc:
                raise AgentRunError(f"informed mode needs a trained model: {exc}") from exc

    def __call__(
        self, ctx: BenchContext, items: Sequence[BenchV2Item], mode: str | None
    ) -> Iterator[MethodResult]:
        if not self._challenger and any(item.split != "dev" for item in items):
            raise AgentRunError("the agents run without a challenger on the dev split only")
        self.prepare(ctx, mode)
        assert mode is not None  # checked by prepare
        session = self._open(ctx, items, _MODES[mode])
        held: list[MethodResult] = []  # no service answered for these
        answered = False
        for item in items:
            result, unanswered = self._triage(session, item)
            if unanswered:
                held.append(result)
                if len(held) >= MAX_UNANSWERED:
                    self._stop(held)
                continue
            yield from held
            held.clear()
            answered = True
            yield result
        if len(held) > 1 and not answered:
            self._stop(held)
        yield from held

    @staticmethod
    def _stop(held: Sequence[MethodResult]) -> None:
        errors = ", ".join(sorted({error for result in held for error in result.errors}))
        raise AgentRunError(
            f"the model or a tool did not answer for {len(held)} alerts in a row ({errors}); "
            "nothing is stored for them. Check that `ollama serve` is running and the daily call "
            "limit in config/models.yaml, then run the same command again to resume"
        )

    @property
    def _cassette_mode(self) -> Literal["record", "replay_or_live"]:
        return "record" if self._challenger else "replay_or_live"

    def _name(self, mode: AgentMode) -> str:
        return mode if self._challenger else f"{mode}-no-challenger"

    def _open(self, ctx: BenchContext, items: Sequence[BenchV2Item], mode: AgentMode) -> _Session:
        config = _load_config(ctx)
        for path in (ctx.paths.warden_db, ctx.paths.llm_db, ctx.paths.data / "agent_runs"):
            assert_inside_bench(path, ctx)
        split = items[0].split
        manifest = load_manifest(ctx.paths.bench_manifest_file)
        wanted = {other.alert_id for other in manifest.items if other.split == split}
        store = EventStore(ctx.paths.warden_db)
        chosen = {item.alert_id for item in items}
        alerts: dict[str, Alert] = {}
        neighbours: defaultdict[str, list[Alert]] = defaultdict(list)
        for found in store.iter_alerts(only=wanted):
            if found.alert_id in chosen:
                alerts[found.alert_id] = found
            neighbours[found.host].append(td.neighbour_view(found))
        for item in items:
            alert = alerts.get(item.alert_id)
            if alert is None or alert_sha256(alert) != item.sha256:
                raise AgentRunError(
                    "the stored alerts and the manifest differ: freeze the suite again"
                )
        return _Session(
            ctx=ctx,
            mode=mode,
            config=config,
            store=store,
            alerts=alerts,
            neighbours=neighbours,
            scores=self.scores(ctx, items) if mode == "informed" else {},
            cassette=Cassette(ctx.paths.llm_db, mode=self._cassette_mode),
            budget=Budget(ctx.paths.llm_db),
            graph=build_graph(
                stages=_STAGES if self._challenger else {**_STAGES, "challenger": _no_challenge}
            ),
        )

    def _triage(self, session: _Session, item: BenchV2Item) -> tuple[MethodResult, bool]:
        """One alert through the graph: its result, and whether a service never answered."""
        meter = _Meter(self._invoke or default_invoker({}))  # no key: no hosted provider
        final: Mapping[str, Any] = {}
        opinion: BinaryLabel | None = None
        errors: list[str] = []
        unanswered = False
        started = time.perf_counter()
        try:
            if not _SAFE_NAME.fullmatch(item.alert_id):
                raise ValueError("an alert id cannot name a file")
            final, opinion, unanswered = self._run_graph(session, item, meter)
        except Exception as exc:  # fail closed: the alert is abstained, never called benign
            errors, unanswered = [type(exc).__name__], True
        seconds = time.perf_counter() - started
        prediction: BinaryLabel | None = None
        if not errors:
            errors = [f"{e.node}: {e.error_type}" for e in final.get("errors", [])]
        if not errors:
            gate, verdict, fast = (final.get(key) for key in ("gate", "verdict", "fast_path"))
            if gate is None and fast is not None and fast.suppressed:
                prediction = "benign"  # closed by a deterministic rule before any agent
            elif gate is None:
                errors = ["no gate decision"]
            elif gate.outcome != "needs_human" and verdict is not None:
                prediction = _LABEL.get(verdict.verdict)
        result = MethodResult(
            alert_id=item.alert_id,
            suite=session.ctx.suite,
            split=item.split,
            method="agents",
            mode=session.mode,
            prediction=prediction,
            score=None,
            latency_s=seconds,
            calls=meter.calls,
            tokens=meter.tokens,
            errors=errors,
            opinion=opinion,
        )
        return result, unanswered

    def _run_graph(
        self, session: _Session, item: BenchV2Item, meter: _Meter
    ) -> tuple[Mapping[str, Any], BinaryLabel | None, bool]:
        """The final state, the agents' judgement before the closing rule, and whether the model
        or the knowledge search gave no answer."""
        ctx, config, alert_id = session.ctx, session.config, item.alert_id
        alert = session.alerts[alert_id]
        folder = ctx.paths.data / "agent_runs" / self._name(session.mode) / item.split
        ledger = AuditLedger(folder / "ledger" / f"{alert_id}.jsonl")
        router = _Watched(
            LLMRouter(
                config.models,
                cassette=session.cassette,
                budget=session.budget,
                ledger=ledger,
                invoke=meter,
            )
        )
        given: dict[str, Any] = {}
        if session.mode == "informed" and alert_id in session.scores:
            # An alert without a score gets neither, so the graph sends it to a human.
            given = {
                "ml_score": session.scores[alert_id],
                "rule_risk": score_alert(alert, session.neighbours[alert.host], config.weights),
            }
        initial: TriageState = {
            "case_id": alert_id,
            "run_config": RunConfig(
                config_name=f"bench-agents-{self._name(session.mode)}",
                agent_design="v2",
                agent_mode=session.mode,
                cassette_mode=self._cassette_mode,
                policy_sha256=config.policy.sha256,
            ),
        }
        final: Mapping[str, Any] = {}
        opinion: BinaryLabel | None = None
        with ToolBroker(
            policy=config.tool_policy,
            scope=load_case_scope(session.store, alert_id),
            cassette=session.cassette,
            ledger=ledger,
            transport=self._transport(ctx.paths),
        ) as broker:
            run: RunnableConfig = {
                "configurable": {
                    "thread_id": alert_id,
                    "store": session.store,
                    "ledger": ledger,
                    "cases_dir": folder / "cases",
                    "router": router,
                    "broker": broker,
                    "playbooks": config.playbooks,
                    "policy": config.tool_policy,
                    "kb_chunks": config.chunks,
                    "unavailable_tools": _unavailable(alert),
                    "neighbours": session.neighbours[alert.host],
                    **given,
                }
            }
            for kind, chunk in session.graph.stream(
                initial, run, stream_mode=["updates", "values"]
            ):
                if kind == "values":
                    final = chunk
                    continue
                # The closing rule later replaces the judgement, so it is read as it is made.
                for name in ("challenger", "judge"):
                    judged = (chunk.get(name) or {}).get("judgement")
                    if judged is not None:
                        opinion = _LABEL.get(judged.verdict)
        no_search = any(
            e.node == "retrieve_kb" and e.error_type == "ToolCallRefused"
            for e in final.get("errors", [])
        )
        return final, opinion, router.unanswered or no_search
