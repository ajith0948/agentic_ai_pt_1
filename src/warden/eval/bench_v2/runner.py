"""Run one method over one split of a suite and keep one result per alert (ARCHITECTURE §17.8).

Results are resumed by alert id. On a ``test*`` split a written result is never computed again,
and the test lock is taken before the method starts. Printed text holds counts, metrics and
cleaned attack-step names only, never anything from an alert or an event.

``ml`` and ``novelty`` score with the models of ``training_data.model_source``. On the `dev` split
of a training suite every score comes from a model that did not learn from the alert's own group.
``novelty`` records its dev thresholds beside its results: the log suites use the one of
``real_alerts``.

``agents`` is in ``agent_runs``. Its `informed` mode shows the agents the scores that ``ml`` gives.
``hybrid`` and ``fit_fusion`` are built on ``fusion_runs``.
"""

from __future__ import annotations

import math
import os
import random
import time
from collections import Counter, defaultdict
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, get_args

import pandas as pd
from pydantic import BaseModel, ConfigDict, Field

from warden.detection.risk_score import load_weights, score_alert
from warden.eval.bench_builder import alert_sha256
from warden.eval.bench_v2 import fusion_runs as fr
from warden.eval.bench_v2.agent_runs import AgentRunError, AgentsMethod
from warden.eval.bench_v2.context import BenchContext, assert_inside_bench
from warden.eval.bench_v2.freeze import load_manifest
from warden.eval.bench_v2.test_lock import check_and_log_test_run
from warden.eval.bench_v2.triage_runs import CombinedMethod, TriageMethod
from warden.eval.metrics_v2 import binary_report, cluster_bootstrap_ci
from warden.ingest.event_store import EventStore
from warden.ml import alert_model as am
from warden.ml import training_data as td
from warden.models.alerts import Alert
from warden.models.bench_v2 import (
    BenchV2Item,
    BenchV2Manifest,
    BinaryLabel,
    Method,
    MethodResult,
    SplitV2,
    Suite,
)
from warden.models.fusion import AlertSignals, FusionArtifact, MLProbabilities
from warden.models.ml import MLAlertScore, ModelVariant, TrainingSuite
from warden.models.risk import RuleRisk

RESULTS_NAME = "results.parquet"
_CHECKPOINT = 25  # results between two writes of the file
_MODES = ("blind", "informed")
_NO_MODE: tuple[Method, ...] = ("rule", "novelty", "ml", "triage", "combined")
_ONE_SPLIT_SUITES: tuple[Suite, ...] = ("ait_rm", "ait_santos", "real_web")
# Only these have labels that support percentages (§17.8).
_PERCENT_SUITES: tuple[Suite, ...] = ("windows", "real_alerts")
_METRICS = (
    "accuracy",
    "balanced_accuracy",
    "precision",
    "recall",
    "f1",
    "mcc",
    "missed_attack_rate",
)
_NAME_WIDTH = 64
_TRAINING_SUITES: tuple[str, ...] = get_args(TrainingSuite)  # they train their own models
THRESHOLD_NAME = "threshold.json"  # beside the `dev` results of `novelty`
_NO_TRIGGER = "no trigger event to score"
_NO_FOLD = "no out-of-fold score: its cross-validation fold could not train"

MethodFn = Callable[[BenchContext, Sequence[BenchV2Item], str | None], Iterator[MethodResult]]


class RunError(RuntimeError):
    """A run cannot go ahead, or its results cannot be trusted."""


@dataclass(frozen=True)
class RunReport:
    suite: Suite
    method: Method
    mode: str | None
    split: SplitV2
    items: tuple[BenchV2Item, ...]  # the selected alerts
    results: tuple[MethodResult, ...]  # one per item, in the same order
    computed: int
    skipped: int  # already in the results file
    results_path: Path
    sample: str | None = None  # how the alerts were chosen, if not all of the split
    notes: tuple[str, ...] = ()  # what the method says about its own answers


def _rule_risks(
    ctx: BenchContext, items: Sequence[BenchV2Item]
) -> tuple[dict[str, RuleRisk], dict[str, float]]:
    """The rule risk of ``items`` and the seconds each took. Neighbour alerts come from the
    alert's own split only. The store is read one alert at a time: a full one does not fit."""
    weights = load_weights(ctx.paths.config / "risk_score.yaml")
    if not ctx.paths.warden_db.is_file():
        raise RunError(f"no event store at {ctx.paths.warden_db}: build the suite first")
    manifest = load_manifest(ctx.paths.bench_manifest_file)
    split_of = {item.alert_id: item.split for item in manifest.items}
    splits = {item.split for item in items}
    # An alert the manifest left out has no split; it belongs where there is only one.
    one_split = ctx.suite in _ONE_SPLIT_SUITES
    only = None if one_split else {name for name, split in split_of.items() if split in splits}
    wanted = {item.alert_id: item for item in items}
    pools: defaultdict[tuple[SplitV2, str], list[Alert]] = defaultdict(list)
    found: dict[str, Alert] = {}
    for alert in EventStore(ctx.paths.warden_db).iter_alerts(only=only):
        split = split_of.get(alert.alert_id)
        if split is None:
            split = items[0].split if one_split else None
        if split not in splits:
            continue
        slim = td.neighbour_view(alert)
        pools[split, alert.host].append(slim)
        item = wanted.get(alert.alert_id)
        if item is not None and alert_sha256(alert) == item.sha256:
            found[alert.alert_id] = slim
    if len(found) != len(wanted):
        raise RunError("the stored alerts and the manifest differ: freeze the suite again")

    risks: dict[str, RuleRisk] = {}
    seconds: dict[str, float] = {}
    for item in items:
        alert = found[item.alert_id]
        started = time.perf_counter()
        risks[item.alert_id] = score_alert(alert, pools[item.split, alert.host], weights)
        seconds[item.alert_id] = time.perf_counter() - started
    return risks, seconds


def _rule(
    ctx: BenchContext, items: Sequence[BenchV2Item], mode: str | None
) -> Iterator[MethodResult]:
    """The rule risk score (§17.4)."""
    risks, seconds = _rule_risks(ctx, items)
    threshold = load_weights(ctx.paths.config / "risk_score.yaml").decision_threshold
    for item in items:
        risk = risks[item.alert_id]
        yield MethodResult(
            alert_id=item.alert_id,
            suite=ctx.suite,
            split=item.split,
            method="rule",
            mode=None,
            prediction="attack" if risk.score >= threshold else "benign",
            score=risk.score,
            latency_s=seconds[item.alert_id],
            calls=0,
            tokens=0,
            errors=[],
        )


# --- ml and novelty -------------------------------------------------------------------------


class _Threshold(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    threshold: float = Field(allow_inf_nan=False)
    novelty_sha256: str  # of the saved novelty model it goes with


class _Thresholds(BaseModel):
    """``threshold.json``: keyed by model variant, "default" for `windows`."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    thresholds: dict[Literal["default", "full", "portable"], _Threshold]


def _answers(
    ctx: BenchContext,
    items: Sequence[BenchV2Item],
    method: Method,
    scores: dict[str, float | None],
    threshold: float,
    missing: str,
    seconds: float,
    reasons: Mapping[str, str] | None = None,
) -> Iterator[MethodResult]:
    """One result per item. An alert without a score is abstained, never called benign.

    Its error is its own entry in ``reasons``, or else ``missing``.
    """
    for item in items:
        if item.alert_id not in scores and missing != _NO_TRIGGER:
            raise RunError("the manifest on disk lacks an alert of this run")
        score = scores.get(item.alert_id)
        prediction: BinaryLabel | None = None
        if score is not None:
            prediction = "attack" if score >= threshold else "benign"
        yield MethodResult(
            alert_id=item.alert_id,
            suite=ctx.suite,
            split=item.split,
            method=method,
            mode=None,
            prediction=prediction,
            score=score,
            latency_s=seconds / len(items),
            calls=0,
            tokens=0,
            errors=[] if score is not None else [(reasons or {}).get(item.alert_id, missing)],
        )


def _scorable(
    ctx: BenchContext, manifest: BenchV2Manifest, items: Sequence[BenchV2Item]
) -> Iterator[td.AlertInputs]:
    """The inputs of ``items``, checked against the manifest, in batches. Neighbours come from the
    whole split."""
    stored = {item.alert_id: item for item in manifest.items if item.split == items[0].split}
    if any(stored.get(item.alert_id) != item for item in items):
        raise RunError("the manifest on disk and the one of this run differ")
    wanted = {item.alert_id for item in items}
    for inputs in td.input_batches(ctx, list(stored.values()), wanted):
        yield inputs.scorable()


@dataclass(frozen=True)
class _Scored:
    source: td.ModelSource
    manifest: BenchV2Manifest
    model_version: str
    threshold: float
    probabilities: dict[str, float | None]
    final: dict[str, MLAlertScore]  # the final model's full scores; empty when out of fold
    missing: str  # why an alert has no score
    reasons: dict[str, str]  # alerts that have none for a reason of their own


def _alert_model_scores(ctx: BenchContext, items: Sequence[BenchV2Item]) -> _Scored:
    """P(attack) of the chosen alert model. On the `dev` split of a training suite every score is
    out of fold: the final model learned from those alerts, so its own would mean nothing."""
    final: dict[str, MLAlertScore] = {}
    reasons: dict[str, str] = {}
    try:
        source = td.model_source(ctx)
        model, entry = am.load_chosen_model(source.root, variant=source.variant)
        manifest = load_manifest(ctx.paths.bench_manifest_file)
        scores: dict[str, float | None]
        if ctx.suite == source.suite and items[0].split == "dev":
            scores = td.dev_probabilities(ctx, manifest, source, model, entry)
            missing = _NO_FOLD
        else:
            novel = am.load_novelty(source.root, variant=source.variant)
            for inputs in _scorable(ctx, manifest, items):
                readable = inputs.readable(source.variant)
                kept = {alert.alert_id for alert in readable.alerts}
                reasons.update(
                    (alert.alert_id, td.NO_WEB_REQUEST)
                    for alert in inputs.alerts
                    if alert.alert_id not in kept
                )
                if readable.alerts:
                    frame = td.scoring_frame(
                        readable, novel, model_suite=source.suite, variant=source.variant
                    )
                    facts = [readable.facts[alert.alert_id] for alert in readable.alerts]
                    final.update((s.alert_id, s) for s in am.score_alerts(model, frame, facts))
            scores = dict.fromkeys(reasons)
            scores.update({alert_id: score.probability for alert_id, score in final.items()})
            missing = _NO_TRIGGER
    except (td.TrainingDataError, am.AlertModelError) as exc:
        raise RunError(str(exc)) from exc
    return _Scored(
        source=source,
        manifest=manifest,
        model_version=model.model_version,
        threshold=entry.decision_threshold,
        probabilities=scores,
        final=final,
        missing=missing,
        reasons=reasons,
    )


def _ml(
    ctx: BenchContext, items: Sequence[BenchV2Item], mode: str | None
) -> Iterator[MethodResult]:
    """P(attack) of the chosen alert model, at the model's own dev threshold."""
    started = time.perf_counter()
    scored = _alert_model_scores(ctx, items)
    seconds = time.perf_counter() - started
    yield from _answers(
        ctx,
        items,
        "ml",
        scored.probabilities,
        scored.threshold,
        scored.missing,
        seconds,
        scored.reasons,
    )


def _informed_scores(ctx: BenchContext, items: Sequence[BenchV2Item]) -> dict[str, MLAlertScore]:
    """What `informed` agents are shown, by alert id: the scores of ``ml``. Out of fold the
    novelty is out of fold too, and no contributing facts are named (the only model that could
    name them is the one that learned from the alert). An alert that ``ml`` gives no score has no
    entry, so informed agents send it to a person."""
    scored = _alert_model_scores(ctx, items)
    if scored.missing != _NO_FOLD:
        return scored.final
    variant = scored.source.variant
    try:
        novelty = td.dev_novelty(ctx, scored.manifest, [variant])[variant].scores
    except (td.TrainingDataError, am.AlertModelError) as exc:
        raise RunError(str(exc)) from exc
    return {
        alert_id: MLAlertScore(
            alert_id=alert_id,
            probability=probability,
            model_version=scored.model_version,
            novelty_max=value,
            top_facts=[],
        )
        for alert_id, probability in scored.probabilities.items()
        if probability is not None and (value := novelty.get(alert_id)) is not None
    }


def _threshold_path(ctx: BenchContext, suite: str) -> Path:
    return ctx.paths.runs_dir / "bench_v2" / suite / "novelty" / "dev" / THRESHOLD_NAME


def _dev_novelty(
    ctx: BenchContext, manifest: BenchV2Manifest, source: td.ModelSource
) -> td.DevNovelty:
    """The out-of-fold novelty of a training suite's dev alerts; its thresholds are recorded."""
    # The log suites need the `portable` threshold, and only this suite may read its dev alerts.
    wanted: tuple[ModelVariant | None, ...] = (
        (None,) if source.variant is None else ("full", "portable")
    )
    hashes = {variant: td.novelty_sha256(source.root, variant) for variant in wanted}
    if hashes[source.variant] is None:
        raise RunError(f"no usable novelty model: run `bench train` for {source.suite} first")
    trained = [variant for variant in wanted if hashes[variant] is not None]
    found = td.dev_novelty(ctx, manifest, trained)
    record = _Thresholds.model_validate(
        {
            "thresholds": {
                variant or "default": {
                    "threshold": found[variant].threshold,
                    "novelty_sha256": hashes[variant],
                }
                for variant in trained
            }
        }
    )
    path = _threshold_path(ctx, ctx.suite)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(record.model_dump_json(indent=2), encoding="utf-8", newline="\n")
    return found[source.variant]


def _recorded_threshold(ctx: BenchContext, source: td.ModelSource) -> float:
    """The `portable` threshold that the ``real_alerts`` dev run recorded."""
    path = _threshold_path(ctx, source.suite)
    again = f"`warden bench run --suite {source.suite} --method novelty --split dev`"
    try:
        found = _Thresholds.model_validate_json(path.read_bytes()).thresholds["portable"]
    except (OSError, ValueError, KeyError) as exc:
        raise RunError(
            f"no dev threshold for the portable novelty model: run {again} first "
            "(with --force-rerun if its results exist)"
        ) from exc
    if found.novelty_sha256 != td.novelty_sha256(source.root, "portable"):
        raise RunError(
            f"the recorded threshold is of another novelty model: run {again} --force-rerun"
        )
    return found.threshold


def _novelty(
    ctx: BenchContext, items: Sequence[BenchV2Item], mode: str | None
) -> Iterator[MethodResult]:
    """``novelty_max`` of the alert's trigger events, at a threshold set on dev."""
    started = time.perf_counter()
    try:
        source = td.model_source(ctx)
        manifest = load_manifest(ctx.paths.bench_manifest_file)
        dev: td.DevNovelty | None = None
        if ctx.suite == source.suite:
            dev = _dev_novelty(ctx, manifest, source)
            threshold = dev.threshold
        else:
            threshold = _recorded_threshold(ctx, source)
        scores: dict[str, float | None]
        if dev is not None and items[0].split == "dev":
            scores, missing = dev.scores, _NO_FOLD
        else:
            novel = am.load_novelty(source.root, variant=source.variant)
            scores = {}
            for inputs in _scorable(ctx, manifest, items):
                values = td.score_novelty(novel, inputs, source.variant)[:, 0]
                scores.update(
                    (alert.alert_id, float(value))
                    for alert, value in zip(inputs.alerts, values, strict=True)
                )
            missing = _NO_TRIGGER
    except (td.TrainingDataError, am.AlertModelError) as exc:
        raise RunError(str(exc)) from exc
    seconds = time.perf_counter() - started
    yield from _answers(ctx, items, "novelty", scores, threshold, missing, seconds)


def _ml_probabilities(ctx: BenchContext, items: Sequence[BenchV2Item]) -> MLProbabilities:
    """What ``ml`` says, for the fusion layer: out of fold on the `dev` split of its suite."""
    scored = _alert_model_scores(ctx, items)
    return MLProbabilities(
        probabilities={item.alert_id: scored.probabilities.get(item.alert_id) for item in items},
        reasons=scored.reasons,
        missing=scored.missing,
        model_version=scored.model_version,
    )


def _risk_values(ctx: BenchContext, items: Sequence[BenchV2Item]) -> dict[str, float]:
    """The rule risk score of each item; ``real_alerts`` has none."""
    if ctx.suite == "real_alerts":
        return {}
    return {name: risk.score for name, risk in _rule_risks(ctx, items)[0].items()}


def _agent_results(ctx: BenchContext, mode: str, split: SplitV2) -> dict[str, MethodResult]:
    path = results_path(ctx, method="agents", mode=mode, split=split)
    return _read_results(path, (ctx.suite, split, "agents", mode))


def fit_fusion(
    ctx: BenchContext, manifest: BenchV2Manifest, *, mode: str = "informed"
) -> FusionArtifact:
    """Fit the stacker on `dev` and the thresholds on `calibration`, and save them as
    ``<suite root>/ml/fusion.json`` (§17.7). ``ml`` and ``rule`` are computed here, with the
    functions the methods use; the agents' opinions come from their stored ``mode`` results."""
    if ctx.suite not in _TRAINING_SUITES:
        raise RunError(
            "fusion is fitted for real_alerts and windows only: the log suites reuse the one of "
            "real_alerts"
        )
    if mode not in _MODES:
        raise RunError(f"unknown mode: {mode!r}")
    if manifest.suite != ctx.suite:
        raise RunError(f"the manifest is of suite {manifest.suite}, not {ctx.suite}")
    suite: TrainingSuite = "windows" if ctx.suite == "windows" else "real_alerts"
    parts: dict[SplitV2, list[AlertSignals]] = {}
    version = ""
    for split in ("dev", "calibration"):
        items = _select(manifest, split, None, 0)
        agents = _agent_results(ctx, mode, split)
        if not set(agents) <= {item.alert_id for item in items}:
            raise RunError(f"an agents result is for an alert outside {split}: nothing is fitted")
        ml = _ml_probabilities(ctx, items)
        risks = _risk_values(ctx, items)
        version = ml.model_version
        parts[split] = []
        for item in items:
            if item.label == "unlabelled":
                raise RunError(f"an unlabelled alert in the {split} split")
            agent = agents.get(item.alert_id)
            parts[split].append(
                AlertSignals(
                    alert_id=item.alert_id,
                    label=item.label,
                    group=item.group,
                    risk=risks.get(item.alert_id),
                    ml_probability=ml.probabilities[item.alert_id],
                    opinion=None if agent is None else agent.opinion,
                )
            )
    try:
        artifact = fr.fit(
            suite,
            parts["dev"],
            parts["calibration"],
            mode="blind" if mode == "blind" else "informed",
            ml_model_version=version,
            manifest_sha256=fr.manifest_sha256(manifest),
            uses_risk=ctx.suite != "real_alerts",
        )
    except fr.FusionError as exc:
        raise RunError(str(exc)) from exc
    path = ctx.paths.data / "ml" / fr.FUSION_NAME
    assert_inside_bench(path, ctx)
    fr.save(artifact, path)
    return artifact


def _triage_results(ctx: BenchContext, split: SplitV2) -> dict[str, MethodResult]:
    path = results_path(ctx, method="triage", mode=None, split=split)
    return _read_results(path, (ctx.suite, split, "triage", None))


METHODS: dict[Method, MethodFn] = {
    "rule": _rule,
    "novelty": _novelty,
    "ml": _ml,
    "agents": AgentsMethod(_informed_scores),
    "hybrid": fr.HybridMethod(_ml_probabilities, _risk_values, _agent_results),
    "triage": TriageMethod(),
    "combined": CombinedMethod(lambda ctx, items: _ml(ctx, items, None), _triage_results),
}


def results_path(ctx: BenchContext, *, method: Method, mode: str | None, split: SplitV2) -> Path:
    name = method if mode is None else f"{method}-{mode}"
    return ctx.paths.runs_dir / "bench_v2" / ctx.suite / name / split / RESULTS_NAME


def _read_results(path: Path, key: tuple[object, ...]) -> dict[str, MethodResult]:
    if not path.exists():
        return {}
    found: dict[str, MethodResult] = {}
    try:
        for row in pd.read_parquet(path).to_dict(orient="records"):
            values = {
                str(name): None if isinstance(value, float) and math.isnan(value) else value
                for name, value in row.items()
            }
            values["errors"] = list(row["errors"])
            result = MethodResult.model_validate(values)
            if (result.suite, result.split, result.method, result.mode) != key:
                raise ValueError("a row of another run")
            if result.alert_id in found:
                raise ValueError("an alert appears twice")
            found[result.alert_id] = result
    except (OSError, ValueError, TypeError, KeyError) as exc:
        raise RunError(f"cannot trust the results file {path}: {type(exc).__name__}") from exc
    return found


def _write_results(path: Path, results: dict[str, MethodResult]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    partial = path.with_name(path.name + ".partial")
    rows = [results[alert_id].model_dump() for alert_id in sorted(results)]
    pd.DataFrame(rows).to_parquet(partial, index=False)
    os.replace(partial, path)


def _kept(item: BenchV2Item, intrusion_only: bool) -> bool:
    """Whether a sample always holds this alert: a labelled attack, or with ``intrusion_only`` an
    alert on a step of the documented break-in (`real_web` has 26,343 attack alerts, most of them
    password guessing)."""
    if intrusion_only:
        return item.on_intrusion_step
    return item.label == "attack" or bool(item.attack_steps)


def _select(
    manifest: BenchV2Manifest,
    split: SplitV2,
    limit: int | None,
    seed: int,
    *,
    others: int | None = None,
    intrusion_only: bool = False,
) -> list[BenchV2Item]:
    items = sorted((i for i in manifest.items if i.split == split), key=lambda i: i.alert_id)
    if not items:
        raise RunError(f"no alerts in split {split!r} of suite {manifest.suite}: nothing to run")
    if len({item.alert_id for item in items}) != len(items):
        raise RunError("the manifest lists an alert twice")
    if limit is not None and limit < len(items):
        picked = random.Random(seed).sample(items, limit)  # noqa: S311
        items = sorted(picked, key=lambda i: i.alert_id)
    if others is not None:
        kept = [item for item in items if _kept(item, intrusion_only)]
        rest = [item for item in items if not _kept(item, intrusion_only)]
        picked = random.Random(seed).sample(rest, min(others, len(rest)))  # noqa: S311
        items = sorted([*kept, *picked], key=lambda i: i.alert_id)
    return items


def _sample_line(
    manifest: BenchV2Manifest,
    split: SplitV2,
    items: Sequence[BenchV2Item],
    limit: int | None,
    seed: int,
    others: int | None,
    intrusion_only: bool,
) -> str | None:
    total = sum(item.split == split for item in manifest.items)
    if others is not None:
        kept = sum(_kept(item, intrusion_only) for item in items)
        step = " on an intrusion step" if intrusion_only else ""
        return (
            f"sample: every attack alert{step} ({kept}) and {len(items) - kept} of the "
            f"{total - kept} others, seed {seed}"
        )
    if limit is not None and len(items) < total:
        return f"sample: {len(items)} of {total} alerts, seed {seed}"
    return None


def _check_arguments(
    ctx: BenchContext,
    manifest: BenchV2Manifest,
    method: Method,
    split: SplitV2,
    mode: str | None,
    limit: int | None,
) -> None:
    if method not in METHODS:
        raise RunError(f"method {method!r} is not available; choose from: {', '.join(METHODS)}")
    if split not in get_args(SplitV2):
        raise RunError(f"unknown split: {split!r}")
    if mode is not None and (mode not in _MODES or method in _NO_MODE):
        raise RunError(f"method {method!r} does not take mode {mode!r}")
    if limit is not None and limit < 1:
        raise RunError("limit must be at least 1")
    if manifest.suite != ctx.suite:
        raise RunError(f"the manifest is of suite {manifest.suite}, not {ctx.suite}")
    if method == "rule" and ctx.suite == "real_alerts":
        raise RunError("the rule method does not apply to real_alerts: no rule of ours raised them")


def _duration(seconds: float) -> str:
    minutes = math.ceil(seconds / 60)
    hours, minutes = divmod(minutes, 60)
    return f"{hours} h {minutes} min" if hours else f"{minutes} min"


def _estimate(
    ctx: BenchContext,
    method: Method,
    mode: str | None,
    results: dict[str, MethodResult],
    pending: int,
) -> str:
    """The expected wall-clock time of ``pending`` alerts, from the alerts that called a model:
    those of this run's file, else those of the suite's `dev` runs. No measurement, no number."""
    rows = [result.latency_s for result in results.values() if result.calls]
    for other in () if rows else _MODES:
        path = results_path(ctx, method=method, mode=other, split="dev")
        try:
            found = _read_results(path, (ctx.suite, "dev", method, other))
        except RunError:
            continue  # an estimate only: that run reports its own file
        rows.extend(result.latency_s for result in found.values() if result.calls)
    head = f"{pending} alerts to run"
    if not rows:
        return f"{head}: no measured time per alert yet, so no estimate"
    each = sum(rows) / len(rows)
    return (
        f"{head}: about {_duration(each * pending)} "
        f"({each:.1f} s per alert, measured on {len(rows)})"
    )


def run_method(
    ctx: BenchContext,
    manifest: BenchV2Manifest,
    *,
    method: Method,
    split: SplitV2,
    mode: str | None = None,
    limit: int | None = None,
    sample_seed: int = 0,
    force_rerun: bool = False,
    others: int | None = None,
    intrusion_only: bool = False,
) -> RunReport:
    """Run ``method`` over the split's alerts, or a seeded sample of ``limit`` of them, or every
    attack alert (on an intrusion step only, if asked) and ``others`` seeded ones of the rest.

    Alerts already in the results file are skipped. ``force_rerun`` opens the test lock; on a
    split that is never locked it computes every selected alert again instead.
    """
    _check_arguments(ctx, manifest, method, split, mode, limit)
    if others is not None and (limit is not None or others < 0):
        raise RunError("give a limit or a number of other alerts (0 or more), not both")
    if intrusion_only and (others is None or manifest.suite != "real_web"):
        raise RunError("intrusion steps are kept only in a sample of others, on real_web")
    items = _select(
        manifest, split, limit, sample_seed, others=others, intrusion_only=intrusion_only
    )
    path = results_path(ctx, method=method, mode=mode, split=split)
    recompute = force_rerun and not split.startswith("test")
    results = {} if recompute else _read_results(path, (ctx.suite, split, method, mode))
    pending = [item for item in items if item.alert_id not in results]
    run = METHODS[method]
    prepare = getattr(run, "prepare", None)
    if prepare is not None and pending:
        try:
            prepare(ctx, mode)  # before the lock: a run that cannot start uses nothing up
        except AgentRunError as exc:
            raise RunError(str(exc)) from exc
    check = getattr(run, "check_inputs", None)
    if check is not None and pending:
        try:
            check(ctx, mode, split, pending)  # before the lock, as `prepare`
        except (AgentRunError, fr.FusionError) as exc:
            raise RunError(str(exc)) from exc
    if pending and getattr(run, "slow", False):
        print(_estimate(ctx, method, mode, results, len(pending)), flush=True)
    # Before the method starts, so that a crashed test run still counts.
    check_and_log_test_run(ctx, method=method, mode=mode, split=split, force=force_rerun)

    wanted = {item.alert_id for item in pending}
    checkpoint = getattr(run, "checkpoint", _CHECKPOINT)
    done = 0
    if pending:
        try:
            for result in run(ctx, pending, mode):
                expected = (ctx.suite, split, method, mode)
                if (
                    result.alert_id not in wanted
                    or (result.suite, result.split, result.method, result.mode) != expected
                ):
                    raise RunError(f"method {method!r} returned a result nobody asked for")
                wanted.remove(result.alert_id)
                results[result.alert_id] = result
                done += 1
                if done % checkpoint == 0:
                    _write_results(path, results)
        except (AgentRunError, fr.FusionError) as exc:
            raise RunError(str(exc)) from exc
        finally:
            if done:
                _write_results(path, results)
    if wanted:
        raise RunError(f"method {method!r} gave no result for {len(wanted)} alert(s)")
    notes = getattr(run, "notes", None)
    try:
        said = () if notes is None else tuple(notes(ctx, mode, split))
    except fr.FusionError as exc:
        raise RunError(str(exc)) from exc
    return RunReport(
        suite=ctx.suite,
        method=method,
        mode=mode,
        split=split,
        items=tuple(items),
        results=tuple(results[item.alert_id] for item in items),
        computed=done,
        skipped=len(items) - done,
        results_path=path,
        sample=_sample_line(manifest, split, items, limit, sample_seed, others, intrusion_only),
        notes=said,
    )


# --- printing -------------------------------------------------------------------------------


def _clean(name: str) -> str:
    """A dataset's step name as printable, short ASCII."""
    short = name[:_NAME_WIDTH]
    return "".join(c if c.isascii() and c.isprintable() else "?" for c in short)


def _cell(value: float | None, interval: tuple[float, float] | None) -> str:
    text = "n/a" if value is None else f"{value:.3f}"
    if interval is not None:
        text += f" [{interval[0]:.3f}, {interval[1]:.3f}]"
    return f"{text:<24}"


def _metric_lines(report: RunReport, answers: Sequence[BinaryLabel | None]) -> list[str]:
    scored = [
        (item.label, answer, item.group)
        for item, answer in zip(report.items, answers, strict=True)
        if item.label != "unlabelled"
    ]
    if not scored:
        return ["no labelled alerts in this split"]
    labels: list[BinaryLabel] = [label for label, _, _ in scored]
    predictions = [prediction for _, prediction, _ in scored]
    groups = [group for _, _, group in scored]
    views = [binary_report(labels, predictions, strict=strict) for strict in (False, True)]
    first = views[0]
    lines = [
        f"coverage {first.coverage:.3f} ({first.decided} of {first.n} decided)",
        f"attack {labels.count('attack')}  benign {labels.count('benign')}  "
        f"groups {len(set(groups))}",
    ]
    for name, view in zip(("decided", "strict "), views, strict=True):
        lines.append(f"{name}: tp {view.tp}  fp {view.fp}  fn {view.fn}  tn {view.tn}")
    lines.append(f"{'metric [95% interval]':<22}{'decided':<24}strict")
    for metric in _METRICS:
        cells = []
        for strict, view in zip((False, True), views, strict=True):

            def value(
                a: Sequence[BinaryLabel],
                b: Sequence[BinaryLabel | None],
                *,
                strict: bool = strict,
                metric: str = metric,
            ) -> float | None:
                found: float | None = getattr(binary_report(a, b, strict=strict), metric)
                return found

            interval = cluster_bootstrap_ci(labels, predictions, groups, value)
            cells.append(_cell(getattr(view, metric), interval))
        lines.append(f"{metric:<22}{''.join(cells)}".rstrip())
    return lines


def _count_lines(report: RunReport, answers: Sequence[BinaryLabel | None]) -> list[str]:
    """Counts for the suites whose labels do not support percentages."""
    columns: tuple[BinaryLabel | None, ...] = ("attack", "benign", None)

    def row(name: str, counts: Counter[BinaryLabel | None]) -> str:
        cells = "".join(f"{counts[column]:>10}" for column in columns)
        return f"{name:<{_NAME_WIDTH}}{sum(counts.values()):>8}{cells}"

    by_label: defaultdict[str, Counter[BinaryLabel | None]] = defaultdict(Counter)
    by_step: defaultdict[str, Counter[BinaryLabel | None]] = defaultdict(Counter)
    for item, answer in zip(report.items, answers, strict=True):
        by_label[item.label][answer] += 1
        for step in item.attack_steps:
            by_step[_clean(step)][answer] += 1
    head = f"{'alerts':>8}{'->attack':>10}{'->benign':>10}{'abstained':>10}"
    lines = [
        "counts only for this suite (ARCHITECTURE 17.8)",
        f"{'label':<{_NAME_WIDTH}}{head}",
        *(row(name, by_label[name]) for name in sorted(by_label)),
    ]
    if by_step:
        lines.append(f"{'attack step (alerts that hold it)':<{_NAME_WIDTH}}{head}")
        lines.extend(row(name, by_step[name]) for name in sorted(by_step))
    return lines


def _note_lines(report: RunReport) -> list[str]:
    """How the answers came about, so that no table reads as more than it is."""
    own = report.suite in _TRAINING_SUITES
    out_of_fold = own and report.split == "dev"
    if report.notes:
        return list(report.notes)
    if report.method == "agents":
        lines = []
        if report.mode == "informed":
            kind = "out-of-fold " if out_of_fold else ""
            lines.append(f"informed: the agents saw the {kind}ML score and the rule risk score")
            if report.suite not in _TRAINING_SUITES:
                lines.append(f"no ML score, so it goes to a person: {td.NO_WEB_REQUEST}")
        if report.suite == "real_alerts":
            lines.append(
                "no asset record or history exists here, so there is no trusted benign anchor: "
                "the closing rule turns every benign judgement into insufficient_evidence"
            )
        return lines
    if report.method == "ml":
        if not own:
            return [
                "model: the chosen portable model of real_alerts, trained on single-request "
                "alerts: a transfer test",
                f"abstained, never called benign: {td.NO_WEB_REQUEST}",
            ]
        if out_of_fold:
            return [
                "scores are out-of-fold: the stored grouped cross-validation, calibrated; no "
                "alert is scored by a model that trained on it",
                "the decision threshold was chosen on these same scores, so dev is optimistic",
            ]
        if report.split == "calibration":
            return ["the probability map was fitted on this split: not an independent check"]
    if report.method == "novelty":
        if out_of_fold:
            return [
                "scores are out-of-fold: novelty_max from a model of the other folds' benign "
                "alerts",
                "threshold: the highest F1 on these same scores, so dev is optimistic",
            ]
        if not own:
            return [
                "model: the portable novelty of real_alerts, threshold from its dev: a transfer "
                "test"
            ]
        return ["threshold: fixed on the out-of-fold dev scores"]
    return []


def format_report(report: RunReport) -> str:
    mode = "" if report.mode is None else f"  mode {report.mode}"
    lines = [
        f"suite {report.suite}  split {report.split}  method {report.method}{mode}",
        f"alerts {len(report.items)} (computed {report.computed}, "
        f"already in the results file {report.skipped})",
        *([] if report.sample is None else [report.sample]),
        *_note_lines(report),
    ]
    errors = sum(1 for result in report.results if result.errors)
    if errors:
        lines.append(f"alerts with errors: {errors}")
    body = _metric_lines if report.suite in _PERCENT_SUITES else _count_lines
    outcome = [result.prediction for result in report.results]
    if report.method != "agents":
        return "\n".join([*lines, *body(report, outcome)])
    lines += ["", "final outcome: after the closing rule and gate", *body(report, outcome), ""]
    lines.append(
        "agents' own opinion: before the closing rule and gate, never used to close an alert"
    )
    return "\n".join([*lines, *body(report, [result.opinion for result in report.results])])
