"""The ``dev`` ablations of the v2 report (FR-EV2-04): their files, and how each is made.

One file per suite, ablation and method, holding each ``dev`` alert's answer with and without the
part (``models.measured.AblationRun``). Only ``dev`` is ever read or written: an alert of another
split is refused on the way in and on the way out. ``run_no_typed_facts`` is of the alert model and
calls no language model. The two of the agents compare with their stored results: ``no challenger``
runs the agents again without it, and ``no ML evidence`` sets the blind answers beside the informed
ones.
"""

from __future__ import annotations

import os
import sqlite3
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import cast, get_args

import numpy as np

from warden.detection.risk_score import RiskConfigError
from warden.eval.bench_v2.agent_runs import AgentRunError, AgentsMethod
from warden.eval.bench_v2.context import BenchContext, BenchIsolationError, bench_context
from warden.eval.bench_v2.freeze import FreezeError, load_manifest
from warden.eval.bench_v2.runner import (
    METHODS,
    RunError,
    _agent_results,
    _read_results,
    _write_results,
)
from warden.ml import alert_model as am
from warden.ml import training_data as td
from warden.ml.novelty import train_novelty
from warden.ml.train import MIN_TRAINING_EVENTS, TrainError
from warden.models.bench_v2 import BenchV2Manifest, BinaryLabel
from warden.models.measured import (
    AblationMethod,
    AblationName,
    AblationPrediction,
    AblationRun,
    AblationSuite,
    Mode,
)
from warden.models.ml import ModelVariant
from warden.paths import WardenPaths, get_paths

FILE_NAME = "ablation.json"


class AblationError(RuntimeError):
    """An ablation cannot be computed, or its file cannot be trusted. Never quotes a row."""


def ablation_path(
    paths: WardenPaths, suite: AblationSuite, name: AblationName, method: AblationMethod
) -> Path:
    folder = name.lower().replace(" ", "_")
    root = paths.runs_dir / "bench_v2" / suite / "ablations"
    return root / folder / method / "dev" / FILE_NAME


def _check_dev(paths: WardenPaths, run: AblationRun) -> None:
    """Every alert of the run is a ``dev`` alert of the suite's frozen manifest."""
    path = paths.bench_v2_root / run.suite / "bench" / "manifest.json"
    try:
        manifest = load_manifest(path)
    except FreezeError as exc:
        raise AblationError(str(exc)) from None
    dev = {item.alert_id for item in manifest.items if item.split == "dev"}
    if manifest.suite != run.suite or not {row.alert_id for row in run.rows} <= dev:
        raise AblationError(f"{run.suite} {run.name}: an alert is not in the dev split")


def write_ablation(paths: WardenPaths, run: AblationRun) -> Path:
    _check_dev(paths, run)
    path = ablation_path(paths, run.suite, run.name, run.method)
    path.parent.mkdir(parents=True, exist_ok=True)
    partial = path.with_name(path.name + ".partial")
    partial.write_text(run.model_dump_json(), encoding="utf-8", newline="\n")
    os.replace(partial, path)
    return path


def read_ablations(paths: WardenPaths) -> list[AblationRun]:
    """Every ablation file there is, in a fixed order. A doubtful one raises ``AblationError``."""
    runs: list[AblationRun] = []
    for suite in get_args(AblationSuite):
        for name in get_args(AblationName):
            for method in get_args(AblationMethod):
                path = ablation_path(paths, suite, name, method)
                if not path.exists():
                    continue
                try:
                    run = AblationRun.model_validate_json(path.read_bytes())
                except (OSError, ValueError) as exc:
                    # The validation message can quote the file: only its type is passed on.
                    raise AblationError(f"cannot read {path}: {type(exc).__name__}") from None
                if (run.suite, run.name, run.method) != (suite, name, method):
                    raise AblationError(f"{path}: the file is of another ablation")
                _check_dev(paths, run)
                runs.append(run)
    return runs


# --- the agents ------------------------------------------------------------------------------


def _training_suite(ctx: BenchContext, manifest: BenchV2Manifest) -> AblationSuite:
    if ctx.suite not in get_args(AblationSuite) or manifest.suite != ctx.suite:
        raise AblationError(f"not a training suite: choose {' or '.join(get_args(AblationSuite))}")
    return cast(AblationSuite, ctx.suite)


def ablate_challenger(
    ctx: BenchContext, manifest: BenchV2Manifest, paths: WardenPaths, *, mode: Mode
) -> Path:
    """Run the agents without the challenger on the ``dev`` alerts that the full agents answered,
    and write the ablation file. Each result is kept at once beside it, so a stopped run resumes.
    ``paths`` are the project's own, as for ``write_ablation``."""
    suite = _training_suite(ctx, manifest)
    full = _agent_results(ctx, mode, "dev")
    items = [i for i in manifest.items if i.split == "dev" and i.alert_id in full]
    if not items:
        raise AblationError(f"{suite}: no {mode} agents results on dev to compare with")
    kept = ablation_path(paths, suite, "no challenger", "agents").with_name("results.parquet")
    done = _read_results(kept, (suite, "dev", "agents", mode))
    pending = [item for item in items if item.alert_id not in done]
    agents = METHODS["agents"]
    assert isinstance(agents, AgentsMethod)
    if pending:
        try:
            for result in agents.without_challenger()(ctx, pending, mode):
                done[result.alert_id] = result
                _write_results(kept, done)
        except AgentRunError as exc:
            raise AblationError(str(exc)) from exc
    rows = [
        AblationPrediction(
            alert_id=item.alert_id,
            full=full[item.alert_id].prediction,
            ablated=done[item.alert_id].prediction,
        )
        for item in items
    ]
    return write_ablation(
        paths,
        AblationRun(
            name="no challenger", suite=suite, method="agents", mode=mode, split="dev", rows=rows
        ),
    )


def ablate_ml_evidence(ctx: BenchContext, manifest: BenchV2Manifest, paths: WardenPaths) -> Path:
    """The informed answers beside the blind ones, on the ``dev`` alerts with both."""
    suite = _training_suite(ctx, manifest)
    informed, blind = (_agent_results(ctx, mode, "dev") for mode in ("informed", "blind"))
    shared = sorted(
        i.alert_id
        for i in manifest.items
        if i.split == "dev" and i.alert_id in informed and i.alert_id in blind
    )
    if not shared:
        raise AblationError(f"{suite}: no dev alert has both an informed and a blind result")
    rows = [
        AblationPrediction(alert_id=i, full=informed[i].prediction, ablated=blind[i].prediction)
        for i in shared
    ]
    return write_ablation(
        paths,
        AblationRun(
            name="no ML evidence",
            suite=suite,
            method="agents",
            mode="informed",
            split="dev",
            rows=rows,
        ),
    )


def run_agent_ablation(suite: str, name: str, *, mode: str = "blind") -> Path:
    """One of the agents' ablations, by its name in the report."""
    if suite not in get_args(AblationSuite):
        raise AblationError(f"not a training suite: choose {' or '.join(get_args(AblationSuite))}")
    if mode not in get_args(Mode):
        raise AblationError(f"unknown mode: {mode!r}")
    outer = get_paths()  # as in run_no_typed_facts
    try:
        with bench_context(cast(AblationSuite, suite)) as ctx:
            manifest = load_manifest(ctx.paths.bench_manifest_file)
            if name == "no challenger":
                return ablate_challenger(ctx, manifest, outer, mode=cast(Mode, mode))
            if name == "no ML evidence":
                return ablate_ml_evidence(ctx, manifest, outer)
    except (RunError, FreezeError, BenchIsolationError) as exc:
        raise AblationError(f"{suite}: {exc}") from exc  # messages made by the code
    except (ValueError, OSError, sqlite3.Error) as exc:
        raise AblationError(f"{suite}: {type(exc).__name__}") from exc
    raise AblationError("an agent ablation is 'no challenger' or 'no ML evidence'")


# --- no typed facts, for the alert model -----------------------------------------------------


def _fold_novelty(dev: td.SplitData, variant: ModelVariant | None) -> Callable[..., np.ndarray]:
    """The novelty columns of a fold, learned from the benign alerts of its training rows only,
    as in training. Both arms use the same folds, so each is learned once."""
    rows = [td.for_novelty(events, variant) for events in dev.triggers(range(len(dev.alerts)))]
    attacks = {
        event.event_id
        for label, events in zip(dev.labels, rows, strict=True)
        if label == "attack"
        for event in events
    }
    done: dict[bytes, np.ndarray] = {}

    def fold(train: np.ndarray) -> np.ndarray:
        key = train.tobytes()
        if key not in done:
            events = {
                event.event_id: event
                for i in train
                if dev.labels[int(i)] == "benign"
                for event in rows[int(i)]
                if event.event_id not in attacks
            }
            if len(events) < MIN_TRAINING_EVENTS:
                done[key] = np.zeros((len(rows), 2))  # a constant says nothing
            else:
                model = train_novelty(list(events.values()), event_labels={}, random_state=0)
                done[key] = td.novelty_matrix(model, rows)
        return done[key]

    return fold


def _answers(decisions: Sequence[float | None]) -> list[BinaryLabel | None]:
    return [None if v is None else "attack" if v > 0 else "benign" for v in decisions]


def _without_facts(ctx: BenchContext, suite: AblationSuite) -> AblationRun:
    source = td.model_source(ctx)
    model, _ = am.load_chosen_model(source.root, variant=source.variant)
    manifest = load_manifest(ctx.paths.bench_manifest_file)
    if manifest.suite != suite:
        raise AblationError("the manifest is of another suite")
    dev = td.load_split(ctx, manifest, "dev")
    # The two novelty columns are replaced inside every fold.
    blank = np.zeros((len(dev.alerts), 2))
    frame = td.model_frame(dev, blank, model_suite=source.suite, variant=source.variant)
    columns = list(model.base.columns)
    if not set(columns) <= set(frame.columns):
        raise AblationError("the chosen model has columns the frame lacks: train again")
    # A typed fact's column is named "group.name=value"; no other column has a "=".
    without = [name for name in columns if "=" not in name]
    # As in training: a model without novelty columns (`windows`) has none to learn per fold.
    learned = any(name.startswith("novelty_") for name in columns)
    fold = _fold_novelty(dev, source.variant) if learned else None
    full, ablated = (
        _answers(
            am.cross_validate_grouped(
                frame[kept], dev.labels, dev.groups, kind=model.base.kind, novelty_for_fold=fold
            ).oof_decisions
        )
        for kept in (columns, without)
    )
    return AblationRun(
        name="no typed facts",
        suite=suite,
        method="ml",
        mode=None,
        split="dev",
        rows=[
            AblationPrediction(alert_id=alert.alert_id, full=a, ablated=b)
            for alert, a, b in zip(dev.alerts, full, ablated, strict=True)
        ],
    )


def run_no_typed_facts(suite: str) -> Path:
    """Cross-validate the suite's chosen alert model on ``dev`` with and without the typed-fact
    columns, and write the ablation file. No language model is called.

    Both arms are grouped out-of-fold answers at the classifier's own threshold, uncalibrated.
    """
    if suite not in get_args(AblationSuite):
        raise AblationError(f"not a training suite: choose {' or '.join(get_args(AblationSuite))}")
    name = cast(AblationSuite, suite)
    outer = get_paths()  # the results are written beside the runs, not in the suite root
    try:
        with bench_context(name) as ctx:
            run = _without_facts(ctx, name)
    except (td.TrainingDataError, am.AlertModelError) as exc:
        raise AblationError(f"{name}: {exc}") from exc  # messages made by the code
    except (
        BenchIsolationError,
        FreezeError,
        RiskConfigError,
        TrainError,
        ValueError,
        OSError,
        sqlite3.Error,
    ) as exc:
        # The message can quote a stored value: untrusted text.
        raise AblationError(f"{name}: {type(exc).__name__}") from exc
    return write_ablation(outer, run)
