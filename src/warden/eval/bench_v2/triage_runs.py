"""The ``triage`` and ``combined`` methods of ``warden bench run`` (ARCHITECTURE §17.11).

``triage`` is the triage team on one alert at a time: a reader, the memory of solved cases and a
judge. The memory holds the `dev` alerts of the suites with labels that are not held out, never an
alert of another split, and leaves out the cases related to the alert that is judged.

``combined`` gives one answer for every alert from the stored ``triage`` answers and ``ml``:
"attack" if ``ml`` says so, or if the team says so firmly. The rule was chosen on `dev`. Both
methods are best guesses for a person. Neither closes an alert; the frozen ``hybrid`` keeps its own
stricter rule.
"""

from __future__ import annotations

import re
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from pathlib import Path

from warden.agents.case_memory import (
    CaseMemory,
    CaseMemoryError,
    case_facts,
    load_cases,
    save_cases,
)
from warden.agents.triage_team import TEAM_ROLES, triage_alert
from warden.eval.bench_builder import alert_sha256
from warden.eval.bench_v2.agent_runs import MAX_UNANSWERED, AgentRunError, _Meter
from warden.eval.bench_v2.context import BenchContext, BenchIsolationError, assert_inside_bench
from warden.governance.audit_ledger import AuditLedger
from warden.ingest.event_store import EventStore
from warden.llm.budget import Budget
from warden.llm.cassette import Cassette
from warden.llm.providers import load_models_config
from warden.llm.router import Invoker, LLMRouter, NeedsHuman, default_invoker
from warden.ml import training_data as td
from warden.models.bench_v2 import (
    BenchV2Item,
    BenchV2Manifest,
    BinaryLabel,
    MethodResult,
    SplitV2,
    Suite,
)
from warden.models.config_models import ModelsConfig
from warden.models.triage import SolvedCase, TriageDecision

CASES_NAME = "cases.jsonl"
CASE_SUITES: tuple[Suite, ...] = ("real_alerts", "windows", "ait_rm")  # none is held out
_NO_ROUTE = "every route failed"
_SAFE_NAME = re.compile(r"[A-Za-z0-9_-]{1,128}")

TriageResults = Callable[[BenchContext, SplitV2], Mapping[str, MethodResult]]
MLAnswers = Callable[[BenchContext, Sequence[BenchV2Item]], Iterator[MethodResult]]


# --- the solved cases ------------------------------------------------------------------------


def build_cases(ctx: BenchContext, manifest: BenchV2Manifest) -> list[SolvedCase]:
    """The solved cases of one suite: its `dev` alerts and their labels."""
    if ctx.suite not in CASE_SUITES:
        raise AgentRunError(f"the alerts of {ctx.suite} are held out: they never become examples")
    data = td.load_split(ctx, manifest, "dev")
    cases = []
    for alert, label, group in zip(data.alerts, data.labels, data.groups, strict=True):
        cases.append(
            SolvedCase(
                alert_id=alert.alert_id,
                suite=ctx.suite,
                group=group,
                label="attack" if label == "attack" else "benign",
                family=alert.family,
                facts=case_facts(data.facts[alert.alert_id]),
            )
        )
    return cases


def cases_path(suite_root: Path) -> Path:
    return suite_root / "triage" / CASES_NAME


def load_memory(ctx: BenchContext) -> CaseMemory:
    """The solved cases of every suite that has them. Outside its own root this reads one file per
    suite and nothing else."""
    root = ctx.paths.data
    if root.name != ctx.suite or root.parent.name != ctx.paths.bench_v2_root.name:
        raise BenchIsolationError(f"not the root of suite {ctx.suite}: {root}")
    return shared_memory(root.parent)


def shared_memory(bench_root: Path) -> CaseMemory:
    """The solved cases of every suite below ``bench_root``."""
    found: list[SolvedCase] = []
    missing: list[str] = []
    for suite in CASE_SUITES:
        path = cases_path(bench_root / suite)
        if not path.is_file():
            missing.append(suite)
            continue
        if path.resolve() != path:
            raise BenchIsolationError(f"the solved cases of {suite} lead elsewhere")
        cases = load_cases(path)
        if any(case.suite != suite for case in cases):
            raise AgentRunError(f"the solved cases of {suite} hold another suite's")
        found.extend(cases)
    if missing:
        raise AgentRunError(
            f"no solved cases of {', '.join(missing)}: run `warden bench cases --suite <suite>`"
        )
    return CaseMemory(found)


def local_models(config_dir: Path) -> ModelsConfig:
    """models.yaml, refused unless every role of the team has local routes only."""
    try:
        models = load_models_config(config_dir / "models.yaml")
    except (OSError, ValueError) as exc:
        raise AgentRunError(f"cannot load models.yaml: {type(exc).__name__}") from exc
    for role in TEAM_ROLES:
        routes = models.roles.get(role)
        if not routes or any(route.provider != "ollama" for route in routes):
            raise AgentRunError(f"models.yaml needs a local route and no other for {role!r}")
    return models


# --- triage ----------------------------------------------------------------------------------


def _share(decision: TriageDecision) -> float:
    """How many of the three signals point to an attack, for ordering alerts."""
    if decision.judge is None:
        return 1.0
    near = decision.similar
    solved = sum(case.label == "attack" for case in near) / len(near) if near else 0.0
    return ((decision.judge == "attack") + decision.hostile_act + solved) / 3


class TriageMethod:
    """A ``METHODS`` entry. ``invoke`` is replaced by tests."""

    checkpoint = 10
    slow = True

    def __init__(self, invoke: Invoker | None = None) -> None:
        self._invoke = invoke

    def prepare(self, ctx: BenchContext, mode: str | None) -> None:
        """Every check that needs no alert, before the test lock is taken."""
        if not ctx.paths.warden_db.is_file():
            raise AgentRunError(f"no event store at {ctx.paths.warden_db}: build the suite first")
        local_models(ctx.paths.config)
        try:
            load_memory(ctx)
        except (CaseMemoryError, BenchIsolationError) as exc:
            raise AgentRunError(str(exc)) from exc

    def __call__(
        self, ctx: BenchContext, items: Sequence[BenchV2Item], mode: str | None
    ) -> Iterator[MethodResult]:
        self.prepare(ctx, mode)
        assert_inside_bench(ctx.paths.llm_db, ctx)
        models, memory = local_models(ctx.paths.config), load_memory(ctx)
        store = EventStore(ctx.paths.warden_db)
        cassette = Cassette(ctx.paths.llm_db, mode="record")
        budget = Budget(ctx.paths.llm_db)
        silent = 0
        for item in items:
            meter = _Meter(self._invoke or default_invoker({}))  # no key: no hosted provider
            started = time.perf_counter()
            decision: TriageDecision | None = None
            errors: list[str] = []
            try:
                if not _SAFE_NAME.fullmatch(item.alert_id):
                    raise ValueError("an alert id cannot name a file")
                ledger = AuditLedger(
                    ctx.paths.data / "agent_runs" / "triage" / item.split / f"{item.alert_id}.jsonl"
                )
                router = LLMRouter(
                    models, cassette=cassette, budget=budget, ledger=ledger, invoke=meter
                )
                decision = self._decide(store, memory, router, item)
                silent = 0
            except NeedsHuman as exc:
                errors = [f"{exc.role}: no accepted answer"]
                silent = silent + 1 if exc.reason.startswith(_NO_ROUTE) else 0
            except Exception as exc:  # fail closed: no answer, never called benign
                errors = [type(exc).__name__]
            if silent >= MAX_UNANSWERED:
                raise AgentRunError(
                    f"the model did not answer for {silent} alerts in a row. Check that `ollama "
                    "serve` is running and the call limits in config/models.yaml, then run the "
                    "same command again with --force-rerun"
                )
            yield MethodResult(
                alert_id=item.alert_id,
                suite=ctx.suite,
                split=item.split,
                method="triage",
                mode=None,
                prediction=None if decision is None else decision.verdict,
                score=None if decision is None else _share(decision),
                latency_s=time.perf_counter() - started,
                calls=meter.calls,
                tokens=meter.tokens,
                errors=errors,
                opinion=None if decision is None else decision.judge,
                firm=None if decision is None else decision.firm,
            )

    @staticmethod
    def _decide(
        store: EventStore, memory: CaseMemory, router: LLMRouter, item: BenchV2Item
    ) -> TriageDecision:
        alert = store.get_alert(item.alert_id)
        if alert is None or alert_sha256(alert) != item.sha256:
            raise AgentRunError("the stored alerts and the manifest differ: freeze the suite again")
        events = store.normalized_events(alert.trigger_event_ids)
        return triage_alert(router, memory, alert, events, leave_out_group=(item.suite, item.group))

    def notes(self, ctx: BenchContext, mode: str | None, split: SplitV2) -> list[str]:
        return ["best guess for a person: nothing is closed and no action is started"]


# --- combined --------------------------------------------------------------------------------


def combined_prediction(
    ml: BinaryLabel | None, team: BinaryLabel | None, *, firm: bool
) -> BinaryLabel | None:
    """ "attack" if ``ml`` says so, or if the team says so firmly (``TriageDecision.firm``).
    "benign" needs the team's answer: without it only an attack found by ``ml`` is an answer.
    ``ml`` may be missing, as it cannot score every kind of log: then the team's answer counts."""
    if ml == "attack":
        return "attack"
    if ml == "benign" and team == "attack" and not firm:
        return "benign"
    return team


class CombinedMethod:
    """A ``METHODS`` entry. It calls no model: it reads the stored ``triage`` answers."""

    def __init__(self, ml: MLAnswers, triage: TriageResults) -> None:
        self.ml = ml
        self.triage = triage

    def check_inputs(
        self, ctx: BenchContext, mode: str | None, split: SplitV2, items: Sequence[BenchV2Item]
    ) -> None:
        found = self.triage(ctx, split)
        missing = sum(item.alert_id not in found for item in items)
        if missing:
            raise AgentRunError(f"{missing} selected alert(s) have no triage answer: run it first")
        old = [i for i in items if (row := found[i.alert_id]).prediction and row.firm is None]
        if old:
            raise AgentRunError(
                f"{len(old)} triage answer(s) are from an older version: run triage again with "
                "--force-rerun"
            )

    def __call__(
        self, ctx: BenchContext, items: Sequence[BenchV2Item], mode: str | None
    ) -> Iterator[MethodResult]:
        split = items[0].split
        self.check_inputs(ctx, mode, split, items)
        team = self.triage(ctx, split)
        for item, ml in zip(items, self.ml(ctx, items), strict=True):
            if ml.alert_id != item.alert_id:
                raise AgentRunError("ml answered for another alert")
            own = team[item.alert_id]
            scores = [score for score in (ml.score, own.score) if score is not None]
            yield MethodResult(
                alert_id=item.alert_id,
                suite=ctx.suite,
                split=item.split,
                method="combined",
                mode=None,
                prediction=combined_prediction(ml.prediction, own.prediction, firm=bool(own.firm)),
                score=sum(scores) / len(scores) if scores else None,
                latency_s=ml.latency_s + own.latency_s,
                calls=own.calls,
                tokens=own.tokens,
                errors=list(own.errors),
            )

    def notes(self, ctx: BenchContext, mode: str | None, split: SplitV2) -> list[str]:
        return [
            "attack if ml says so, or the triage team firmly; the rule was chosen on dev",
            "best guess for a person: nothing is closed and no action is started",
        ]


def write_cases(ctx: BenchContext, manifest: BenchV2Manifest) -> tuple[Path, int]:
    """Build and save the solved cases of one suite."""
    path = cases_path(ctx.paths.data)
    assert_inside_bench(path, ctx)
    cases = build_cases(ctx, manifest)
    save_cases(cases, path)
    return path, len(cases)
