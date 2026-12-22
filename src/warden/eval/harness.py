"""Evaluation harness: run every (alert, config) pair and write one row per pair to
``reports/runs/<ts>/results.parquet``, resumable without duplicate calls (TASKS T9.4, REQUIREMENTS
§6.3, §6.6, ARCHITECTURE §13.4).

``cassette_mode`` is restricted to ``"replay"`` (the default -- never touches a provider;
``Cassette.call`` raises ``CassetteMiss`` on any gap rather than silently going live, confirmed by
reading ``llm/cassette.py`` directly) or ``"record"`` (an explicit opt-in that does make real,
billed calls against whatever real provider keys are configured). ``"live"``/``"replay_or_live"``
are deliberately never offered here -- the latter is the literal "silently fall back to a live
call on any cassette miss" behaviour that makes an unattended or scripted harness run capable of
surprise spend; CLAUDE.md rule 4 is about response *actions* staying mock, which holds regardless,
but this module's own job is to never let an eval run spend money nobody explicitly authorised for
it.

Each alert's row is written to disk (atomically, via a temp-file-then-replace) before the next
alert starts, so a kill mid-run loses at most the in-flight alert's row -- resuming the exact same
``warden eval run --config ... --split ... --limit ...`` invocation finds every already-written row
in the matching run directory's ``meta.json`` and skips it, making no duplicate calls.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

import pandas as pd

from warden.baselines.single_agent import run_b0, run_b1
from warden.governance.audit_ledger import AuditLedger
from warden.graph import runner
from warden.graph.runner import router_from_paths
from warden.ingest.event_store import EventStore
from warden.llm.cassette import Cassette
from warden.models.baselines import BaselineResult
from warden.models.bench import BenchItem, BenchManifest
from warden.models.config_models import EvalConfig
from warden.models.eval_results import HarnessReport, ResultRow, RunMeta
from warden.models.state import RunConfig
from warden.paths import WardenPaths
from warden.settings import get_settings

HarnessCassetteMode = Literal["replay", "record"]
RunOne = Callable[[BenchItem], ResultRow]

RESULTS_FILENAME = "results.parquet"
META_FILENAME = "meta.json"


class HarnessError(RuntimeError):
    """A run directory's ``meta.json`` exists but is not readable, or a bad ``limit`` was given."""


def select_items(manifest: BenchManifest, *, split: str, limit: int) -> list[BenchItem]:
    """Deterministic (manifest order), truncated to ``limit`` -- the same inputs always select
    the same alerts, so a resumed run's ``meta.json`` match is meaningful."""
    if limit <= 0:
        raise HarnessError(f"limit must be positive, got {limit}")
    selected = [item for item in manifest.items if item.split == split]
    return selected[:limit]


def _ledger_metrics(ledger: AuditLedger, case_id: str) -> tuple[int, int]:
    """(calls, tokens) -- every ``llm_call`` ledger entry this case's run recorded."""
    entries = [e for e in ledger.read_all() if e.case_id == case_id and e.kind == "llm_call"]
    tokens = sum(int(e.data.get("tokens", 0)) for e in entries)
    return len(entries), tokens


def _row_from_graph_state(
    item: BenchItem,
    eval_config: EvalConfig,
    state: dict[str, Any],
    *,
    errors: list[str],
    latency_s: float,
    calls: int,
    tokens: int,
) -> ResultRow:
    """Pure mapping from a graph run's final state (or an empty ``{}`` plus ``errors`` if the run
    raised before producing one) to one :class:`ResultRow`. Kept separate from ``run_one_graph``'s
    IO so the mapping itself -- what each column means for a graph run -- is unit-testable without
    a live or cassette-backed graph run."""
    errors = [*errors, *(f"{e.node}: {e.error_type}: {e.message}" for e in state.get("errors", []))]
    verdict = state.get("verdict")
    gate = state.get("gate")
    taint = state.get("taint")
    return ResultRow(
        alert_id=item.alert_id,
        config_name=eval_config.name,
        label=item.label,
        prediction=verdict.verdict if verdict is not None else None,
        severity=verdict.severity if verdict is not None else None,
        actions=[a.action for a in gate.actions] if gate is not None else [],
        evidence_score=gate.evidence_score if gate is not None else None,
        confidence=verdict.confidence if verdict is not None else None,
        outcome=gate.outcome if gate is not None else None,
        findings=len(taint.findings) if taint is not None else 0,
        injection_flagged=bool(taint and taint.findings),
        latency_s=latency_s,
        tokens=tokens,
        calls=calls,
        errors=errors,
    )


def _row_from_baseline_result(
    item: BenchItem,
    eval_config: EvalConfig,
    result: BaselineResult | None,
    *,
    errors: list[str],
    latency_s: float,
    calls: int,
    tokens: int,
) -> ResultRow:
    """Pure mapping from a baseline call's result (or ``None`` plus ``errors`` if it raised) to one
    :class:`ResultRow`. A baseline never computes E_d/confidence/injection findings -- it has no
    sentinel and no gate -- so those columns stay at their ``None``/``0``/``False`` defaults."""
    return ResultRow(
        alert_id=item.alert_id,
        config_name=eval_config.name,
        label=item.label,
        prediction=result.verdict if result is not None else None,
        severity=result.severity if result is not None else None,
        actions=[a.action for a in result.actions] if result is not None else [],
        latency_s=latency_s,
        tokens=tokens,
        calls=calls,
        errors=errors,
    )


def run_one_graph(
    paths: WardenPaths, eval_config: EvalConfig, *, cassette_mode: HarnessCassetteMode
) -> RunOne:
    """The real graph path (``baseline == "none"``): drives ``graph.runner.start`` with a
    ``RunConfig`` built from ``eval_config``'s four ablation flags."""

    def run(item: BenchItem) -> ResultRow:
        run_config = RunConfig(
            config_name=eval_config.name,
            use_field_analyst=eval_config.use_field_analyst,
            use_sentinel=eval_config.use_sentinel,
            use_verifier=eval_config.use_verifier,
            use_gate=eval_config.use_gate,
            cassette_mode=cassette_mode,
        )
        started = time.perf_counter()
        errors: list[str] = []
        state: dict[str, Any] = {}
        try:
            state = runner.start(item.alert_id, run_config)
        except Exception as exc:  # fail closed: a failed run is a recorded outcome, never a crash
            errors.append(f"{type(exc).__name__}: {exc}")
        latency_s = time.perf_counter() - started
        calls, tokens = _ledger_metrics(AuditLedger(paths.ledger_file), item.alert_id)
        return _row_from_graph_state(
            item, eval_config, state, errors=errors, latency_s=latency_s, calls=calls, tokens=tokens
        )

    return run


def run_one_baseline(
    paths: WardenPaths, eval_config: EvalConfig, *, cassette_mode: HarnessCassetteMode
) -> RunOne:
    """The naive-single-call path (``baseline in {"b0", "b1"}``): never touches the graph."""
    if eval_config.baseline not in ("b0", "b1"):
        raise HarnessError(f"not a baseline config: {eval_config.name!r}")
    run_b = run_b0 if eval_config.baseline == "b0" else run_b1
    store = EventStore(paths.warden_db)
    ledger = AuditLedger(paths.ledger_file)
    cassette = Cassette(paths.llm_db, mode=cassette_mode)
    router = router_from_paths(paths, get_settings(), cassette, ledger)

    def run(item: BenchItem) -> ResultRow:
        started = time.perf_counter()
        errors: list[str] = []
        result: BaselineResult | None = None
        try:
            alert = store.get_alert(item.alert_id)
            if alert is None:
                raise LookupError(f"no alert with id {item.alert_id}")
            events = store.normalized_events([*alert.trigger_event_ids, *alert.context_event_ids])
            result = run_b(router, events, case_id=item.alert_id)
        except Exception as exc:  # fail closed: a failed run is a recorded outcome, never a crash
            errors.append(f"{type(exc).__name__}: {exc}")
        latency_s = time.perf_counter() - started
        calls, tokens = _ledger_metrics(ledger, item.alert_id)
        return _row_from_baseline_result(
            item,
            eval_config,
            result,
            errors=errors,
            latency_s=latency_s,
            calls=calls,
            tokens=tokens,
        )

    return run


def default_run_one(
    paths: WardenPaths, eval_config: EvalConfig, *, cassette_mode: HarnessCassetteMode
) -> RunOne:
    if eval_config.baseline != "none":
        return run_one_baseline(paths, eval_config, cassette_mode=cassette_mode)
    return run_one_graph(paths, eval_config, cassette_mode=cassette_mode)


def find_or_create_run_dir(paths: WardenPaths, meta: RunMeta) -> Path:
    """The existing run directory whose ``meta.json`` matches ``meta`` (resume), or a fresh
    ``reports/runs/<ts>/`` directory (new run)."""
    paths.ensure_dir(paths.runs_dir)
    for candidate in sorted(paths.runs_dir.glob(f"*/{META_FILENAME}")):
        try:
            existing = RunMeta.model_validate_json(candidate.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise HarnessError(f"unreadable run metadata at {candidate}: {exc}") from exc
        if existing == meta:
            return candidate.parent
    started = datetime.now(UTC)
    while True:
        run_dir = paths.runs_dir / started.strftime("%Y%m%dT%H%M%S%fZ")
        try:
            run_dir.mkdir()
            break
        except FileExistsError:  # the clock can repeat a value; never share another run's directory
            started += timedelta(microseconds=1)
    (run_dir / META_FILENAME).write_text(meta.model_dump_json(indent=2), encoding="utf-8")
    return run_dir


def read_result_rows(results_path: Path) -> list[ResultRow]:
    """Every row already written to a ``results.parquet`` file, or ``[]`` if it does not exist yet.
    Public (promoted from ``_read_existing_rows``) so ``eval/report.py`` reads a run directory's
    rows the same way ``run_harness`` itself resumes one, rather than re-implementing the parquet
    round-trip a second time."""
    if not results_path.exists():
        return []
    frame = pd.read_parquet(results_path)
    return [ResultRow.model_validate(row) for row in frame.to_dict(orient="records")]


def _write_rows_atomically(results_path: Path, rows: Sequence[ResultRow]) -> None:
    frame = pd.DataFrame([row.model_dump() for row in rows])
    tmp_path = results_path.with_name(results_path.name + ".tmp")
    frame.to_parquet(tmp_path, index=False)
    tmp_path.replace(results_path)


def run_harness(
    paths: WardenPaths,
    manifest: BenchManifest,
    eval_config: EvalConfig,
    *,
    split: str,
    limit: int,
    cassette_mode: HarnessCassetteMode = "replay",
    run_one: RunOne | None = None,
) -> HarnessReport:
    """Run ``eval_config`` over ``manifest``'s ``split``, truncated to ``limit`` alerts
    (``select_items``). Skips any alert already present in a matching, resumed run directory -- the
    same invocation, re-run after an interruption, writes no duplicate rows and makes no duplicate
    calls. ``run_one`` overrides the default dispatcher (graph vs. baseline); tests pass a fake.
    """
    items = select_items(manifest, split=split, limit=limit)
    meta = RunMeta(
        config_name=eval_config.name, split=split, limit=limit, cassette_mode=cassette_mode
    )
    run_dir = find_or_create_run_dir(paths, meta)
    results_path = run_dir / RESULTS_FILENAME
    rows = read_result_rows(results_path)
    done_ids = {row.alert_id for row in rows}
    runner_fn = (
        run_one
        if run_one is not None
        else default_run_one(paths, eval_config, cassette_mode=cassette_mode)
    )

    written = 0
    for item in items:
        if item.alert_id in done_ids:
            continue
        rows.append(runner_fn(item))
        _write_rows_atomically(results_path, rows)  # persisted before the next alert starts
        written += 1
    return HarnessReport(
        run_dir=str(run_dir), rows_written=written, rows_skipped=len(done_ids), rows_total=len(rows)
    )
