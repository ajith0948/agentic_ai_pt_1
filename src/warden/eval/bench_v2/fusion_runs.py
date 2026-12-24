"""Fitting the fusion layer and the ``hybrid`` method (ARCHITECTURE §17.7, §17.8, TASKS V5.2, V5.4).

The stacker learns from `dev`, the thresholds from the `calibration` scores of that stacker, which
never saw them. No `test*` alert or result is read while fitting.

``hybrid`` closes an alert only when the deferral says ``auto_close``, the agents' run ended without
an error, its gate said ``auto_close`` and they judged it benign. An alert the agents did not run on
is never closed, and one that ``ml`` cannot score goes to a person. When the deferral says
``escalate``, that stands, whatever the agents did. It calls no model: it reads the
stored results and case files of an ``agents`` run.
"""

from __future__ import annotations

import json
import re
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from pathlib import Path
from typing import Literal

from warden.canonical import canonical_json, sha256_hex
from warden.eval.bench_v2.context import BenchContext, assert_inside_bench
from warden.eval.bench_v2.freeze import load_manifest
from warden.fusion.conformal import decide, fit_thresholds
from warden.fusion.stacker import attack_score, cross_fit_scores, fit_stacker, signal_row
from warden.ml import alert_model as am
from warden.ml import training_data as td
from warden.models.bench_v2 import (
    BenchV2Item,
    BenchV2Manifest,
    BinaryLabel,
    MethodResult,
    SplitV2,
)
from warden.models.fusion import (
    AgentCoverage,
    AlertSignals,
    DecisionCounts,
    DeferralDecision,
    DeferralThresholds,
    FusionArtifact,
    FusionRow,
    MLProbabilities,
)
from warden.models.ml import ModelVariant, TrainingSuite

FUSION_NAME = "fusion.json"
_LABELS: tuple[BinaryLabel, ...] = ("attack", "benign")
_SAFE_NAME = re.compile(r"[A-Za-z0-9_-]{1,128}")  # an alert id names its case file

MLScores = Callable[[BenchContext, Sequence[BenchV2Item]], MLProbabilities]
RiskScores = Callable[[BenchContext, Sequence[BenchV2Item]], Mapping[str, float]]
AgentResults = Callable[[BenchContext, str, SplitV2], Mapping[str, MethodResult]]
ModelVersion = Callable[[BenchContext], str]


class FusionError(RuntimeError):
    """The fusion layer cannot be fitted or used. The message holds no alert or log text."""


def manifest_sha256(manifest: BenchV2Manifest) -> str:
    return sha256_hex(canonical_json(manifest.model_dump(mode="json")))


def chosen_model_version(ctx: BenchContext) -> str:
    """The version of the chosen model of the suite the fusion layer was fitted on."""
    source = td.model_source(ctx)
    variant: ModelVariant | None = "full" if source.suite == "real_alerts" else None
    model, _ = am.load_chosen_model(source.root, variant=variant)
    return model.model_version


# --- fitting ---------------------------------------------------------------------------------


def _row(signals: AlertSignals, probability: float) -> FusionRow:
    return signal_row(
        signals.alert_id, risk=signals.risk, ml_probability=probability, opinion=signals.opinion
    )


def _scored(
    found: Sequence[AlertSignals],
) -> tuple[list[AlertSignals], list[FusionRow], list[float]]:
    """The alerts ``ml`` scored, their rows and their probabilities."""
    kept = [s for s in found if s.ml_probability is not None]
    probabilities = [s.ml_probability for s in kept if s.ml_probability is not None]
    return kept, [_row(s, p) for s, p in zip(kept, probabilities, strict=True)], probabilities


def _counts(
    found: Sequence[AlertSignals],
    scores: Mapping[str, float],
    thresholds: DeferralThresholds,
) -> dict[BinaryLabel, DecisionCounts]:
    tallies: dict[BinaryLabel, dict[str, int]] = {
        label: {"auto_close": 0, "escalate": 0, "human": 0} for label in _LABELS
    }
    for signals in found:
        score = scores.get(signals.alert_id)
        decision = "human" if score is None else decide(score, thresholds)
        tallies[signals.label][decision] += 1
    return {label: DecisionCounts(**tallies[label]) for label in _LABELS}


def fit(
    suite: TrainingSuite,
    dev: Sequence[AlertSignals],
    calibration: Sequence[AlertSignals],
    *,
    mode: Literal["blind", "informed"],
    ml_model_version: str,
    manifest_sha256: str,
    uses_risk: bool,
) -> FusionArtifact:
    """Stacker on `dev`, thresholds on its scores of `calibration`. ``mode`` names the agents
    run the opinions come from; with no opinion at all the fit is agent-free and says so."""
    opinions = [sum(s.opinion is not None for s in part) for part in (dev, calibration)]
    total = len(dev) + len(calibration)
    coverage: Literal["none", "partial", "all"] = "partial"
    if sum(opinions) == 0:
        coverage = "none"
    elif sum(opinions) == total:
        coverage = "all"
    try:
        dev_kept, dev_rows, _ = _scored(dev)
        cal_kept, cal_rows, cal_probabilities = _scored(calibration)
        labels = [s.label for s in dev_kept]
        groups = [s.group for s in dev_kept]
        crossed = cross_fit_scores(dev_rows, labels, groups)
        stacker = fit_stacker(dev_rows, labels, groups)
        cal_labels = [s.label for s in cal_kept]
        cal_scores = [attack_score(stacker, row) for row in cal_rows]
        thresholds = fit_thresholds(cal_scores, cal_labels)
        ml_thresholds = fit_thresholds(cal_probabilities, cal_labels)
        ids = [s.alert_id for s in cal_kept]
        return FusionArtifact(
            version=1,
            suite=suite,
            manifest_sha256=manifest_sha256,
            ml_model_version=ml_model_version,
            uses_risk=uses_risk,
            agents=AgentCoverage(
                mode=None if coverage == "none" else mode,
                coverage=coverage,
                dev_opinions=opinions[0],
                dev_alerts=len(dev),
                calibration_opinions=opinions[1],
                calibration_alerts=len(calibration),
            ),
            stacker=stacker,
            thresholds=thresholds,
            ml_thresholds=ml_thresholds,
            dev_scores={s.alert_id: score for s, score in zip(dev_kept, crossed, strict=True)},
            n_dev_without_ml=len(dev) - len(dev_kept),
            n_calibration_without_ml=len(calibration) - len(cal_kept),
            calibration_counts=_counts(
                calibration, dict(zip(ids, cal_scores, strict=True)), thresholds
            ),
            ml_calibration_counts=_counts(
                calibration, dict(zip(ids, cal_probabilities, strict=True)), ml_thresholds
            ),
        )
    except ValueError as exc:
        raise FusionError(f"cannot fit the fusion layer of {suite}: {exc}") from exc


def save(artifact: FusionArtifact, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    partial = path.with_name(path.name + ".partial")
    partial.write_text(artifact.model_dump_json(indent=2), encoding="utf-8", newline="\n")
    partial.replace(path)


def load(path: Path) -> FusionArtifact:
    try:
        return FusionArtifact.model_validate_json(path.read_bytes())
    except (OSError, ValueError) as exc:
        raise FusionError(
            f"no usable {path.name} ({type(exc).__name__}): run `bench fit-fusion` first"
        ) from exc


def _threshold(value: float | None, disabled: str) -> str:
    return disabled if value is None else f"{value:.4f}"


def threshold_line(name: str, thresholds: DeferralThresholds) -> str:
    return (
        f"{name}: close below {_threshold(thresholds.lower, 'disabled (nothing is auto-closed)')}, "
        f"escalate above {_threshold(thresholds.upper, 'disabled')} "
        f"(calibration attack {thresholds.n_cal_attack}, benign {thresholds.n_cal_benign})"
    )


def format_fit(artifact: FusionArtifact) -> list[str]:
    agents = artifact.agents
    used = "no agent results (agent-free fit)"
    if agents.mode is not None:
        used = f"{agents.mode} agent results"
    lines = [
        f"fusion layer of {artifact.suite}: {used}, coverage {agents.coverage} "
        f"(dev {agents.dev_opinions} of {agents.dev_alerts}, "
        f"calibration {agents.calibration_opinions} of {agents.calibration_alerts})",
        f"left out without an ML score: dev {artifact.n_dev_without_ml}, "
        f"calibration {artifact.n_calibration_without_ml}",
        threshold_line("stacker score", artifact.thresholds),
        threshold_line("ML probability (cascade band)", artifact.ml_thresholds),
        "deferral decisions on calibration, before the gate (the thresholds were fitted here):",
        f"{'':<16}{'label':<8}{'auto_close':>12}{'escalate':>10}{'human':>8}",
    ]
    for name, counts in (
        ("stacker", artifact.calibration_counts),
        ("ML alone", artifact.ml_calibration_counts),
    ):
        for label in _LABELS:
            row = counts[label]
            lines.append(
                f"{name:<16}{label:<8}{row.auto_close:>12}{row.escalate:>10}{row.human:>8}"
            )
    return lines


# --- the hybrid method -----------------------------------------------------------------------


def _gate_outcome(ctx: BenchContext, mode: str, split: SplitV2, alert_id: str) -> str | None:
    """The gate's outcome in the case file of an agents run, or None if it cannot be read. None
    never closes an alert."""
    if not _SAFE_NAME.fullmatch(alert_id):
        return None
    path = ctx.paths.data / "agent_runs" / mode / split / "cases" / f"{alert_id}.json"
    try:
        assert_inside_bench(path, ctx)
        case = json.loads(path.read_bytes())
        if case["case_id"] != alert_id:
            return None
        outcome = case["gate"]["outcome"]
    except (OSError, ValueError, TypeError, KeyError, RecursionError, RuntimeError):
        return None
    return outcome if isinstance(outcome, str) else None


def hybrid_prediction(
    deferral: DeferralDecision, gate: str | None, agent: MethodResult | None
) -> BinaryLabel | None:
    """``auto_close`` is benign, ``escalate`` attack, a person abstained (ARCHITECTURE §17.8).

    An ``escalate`` stands whatever the agents did, as in the cascade, where they are not asked:
    agents that failed or could not decide say nothing against it. ``agent`` is None when they did
    not run: then nothing is closed, because no citation was checked. Nor is anything closed after
    a run that failed or ended at ``needs_human``. Where the scores would close an alert and the
    agents' gate escalated, the gate stands.
    """
    if deferral == "escalate":
        return "attack"
    if deferral != "auto_close" or agent is None:
        return None
    if agent.errors or gate == "needs_human":
        return None
    if gate == "auto_close" and agent.prediction == "benign":
        return "benign"
    if gate in ("escalate", "request_approval", "auto_execute"):
        return "attack"
    return None


class HybridMethod:
    """A ``METHODS`` entry. Its signals come from the functions given, so it imports no runner."""

    def __init__(
        self,
        ml: MLScores,
        risks: RiskScores,
        agent_results: AgentResults,
        model_version: ModelVersion = chosen_model_version,
    ) -> None:
        self.ml = ml
        self.risks = risks
        self.agent_results = agent_results
        self.model_version = model_version

    def _artifact(self, ctx: BenchContext) -> tuple[FusionArtifact, TrainingSuite]:
        """The fusion layer this suite is judged with, checked against what it was fitted on.
        The log suites take the one of ``real_alerts`` unchanged."""
        try:
            source = td.model_source(ctx)
            artifact = load(source.root / "ml" / FUSION_NAME)
            again = f"run `bench fit-fusion --suite {source.suite}` again"
            if artifact.suite != source.suite:
                raise FusionError(f"{FUSION_NAME} is of suite {artifact.suite}: {again}")
            if artifact.ml_model_version != self.model_version(ctx):
                raise FusionError(f"the model was trained after the fit: {again}")
            if ctx.suite == source.suite:
                manifest = load_manifest(ctx.paths.bench_manifest_file)
                if artifact.manifest_sha256 != manifest_sha256(manifest):
                    raise FusionError(f"the manifest changed after the fit: {again}")
        except (td.TrainingDataError, am.AlertModelError) as exc:
            raise FusionError(str(exc)) from exc
        return artifact, source.suite

    def check_inputs(
        self, ctx: BenchContext, mode: str | None, split: SplitV2, items: Sequence[BenchV2Item]
    ) -> None:
        """Every check that needs no score, before the test lock is taken."""
        artifact, _ = self._artifact(ctx)
        fitted_on = artifact.agents.mode
        if fitted_on is not None and mode != fitted_on:
            raise FusionError(
                f"{FUSION_NAME} was fitted with {fitted_on} agent results: give --mode {fitted_on}"
            )
        if mode is None or not split.startswith("test"):
            return
        found = self.agent_results(ctx, mode, split)
        missing = sum(item.alert_id not in found for item in items)
        if missing:
            raise FusionError(
                f"{missing} selected alert(s) have no {mode} agents result: run the agents on the "
                "same sample first"
            )

    def notes(self, ctx: BenchContext, mode: str | None, split: SplitV2) -> list[str]:
        artifact, suite = self._artifact(ctx)
        agents = "no agent results, so nothing is auto-closed"
        if mode is not None:
            agents = f"{mode} agent results; closing needs the deferral and the agents' gate"
        lines = [
            f"hybrid: {agents}",
            f"fitted on {suite} with agent coverage {artifact.agents.coverage}",
            threshold_line("thresholds", artifact.thresholds),
        ]
        if ctx.suite != suite:
            lines.append(
                f"the {suite} stacker and thresholds unchanged, on the scores of the portable "
                "model: the guarantee may not hold"
            )
        elif split == "dev":
            lines.append("dev scores are cross-fitted: no alert is scored by a stacker that saw it")
        elif split == "calibration":
            lines.append("the thresholds were fitted on this split: not an independent check")
        return lines

    def __call__(
        self, ctx: BenchContext, items: Sequence[BenchV2Item], mode: str | None
    ) -> Iterator[MethodResult]:
        split = items[0].split
        self.check_inputs(ctx, mode, split, items)
        artifact, suite = self._artifact(ctx)
        started = time.perf_counter()
        scores = self.ml(ctx, items)
        risks = self.risks(ctx, items)
        stored = {} if mode is None else self.agent_results(ctx, mode, split)
        own_dev = ctx.suite == suite and split == "dev"
        each = (time.perf_counter() - started) / len(items)

        for item in items:
            alert_id = item.alert_id
            agent = stored.get(alert_id)
            probability = scores.probabilities.get(alert_id)
            risk = risks.get(alert_id)
            score: float | None = None
            prediction: BinaryLabel | None = None
            errors: list[str] = []
            if probability is None:
                errors = [scores.reasons.get(alert_id, scores.missing)]
            elif artifact.uses_risk and risk is None:
                errors = ["no rule risk score"]
            else:
                if own_dev:
                    score = artifact.dev_scores.get(alert_id)
                else:
                    row = signal_row(
                        alert_id,
                        risk=risk,
                        ml_probability=probability,
                        opinion=None if agent is None else agent.opinion,
                    )
                    score = attack_score(artifact.stacker, row)
                if score is None:
                    errors = ["no cross-fitted score: the alert was not in the fit"]
                else:
                    gate = None
                    if agent is not None and mode is not None and not agent.errors:
                        gate = _gate_outcome(ctx, mode, split, alert_id)
                    deferral = decide(score, artifact.thresholds)
                    prediction = hybrid_prediction(deferral, gate, agent)
                    errors = [] if agent is None else list(agent.errors)
            yield MethodResult(
                alert_id=alert_id,
                suite=ctx.suite,
                split=item.split,
                method="hybrid",
                mode=None if mode is None else ("blind" if mode == "blind" else "informed"),
                prediction=prediction,
                score=score,
                latency_s=each + (0.0 if agent is None else agent.latency_s),
                calls=0 if agent is None else agent.calls,
                tokens=0 if agent is None else agent.tokens,
                errors=errors,
            )
