"""Fitting the fusion layer and the hybrid method (ARCHITECTURE §17.7, §17.8, TASKS V5.2, V5.4).

This decides what may be closed without a person: a benign answer needs the deferral and the
agents' own gate, and every doubt ends with a person.
"""

from __future__ import annotations

import itertools
import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest
from test_bench_runner import Row, make

from warden.agents.calibration_gate import apply_deferral
from warden.eval.bench_v2 import fusion_runs as fr
from warden.eval.bench_v2 import runner
from warden.eval.bench_v2.context import BenchContext
from warden.eval.bench_v2.runner import METHODS, RunError, format_report, run_method
from warden.fusion.conformal import decide, fit_thresholds
from warden.fusion.stacker import (
    attack_score,
    cross_fit_scores,
    fit_stacker,
    signal_row,
)
from warden.governance.policy_engine import load_policy
from warden.models.bench_v2 import BenchV2Item, BenchV2Manifest, BinaryLabel, MethodResult
from warden.models.fusion import (
    AgentCoverage,
    AlertSignals,
    DecisionCounts,
    DeferralThresholds,
    FusionArtifact,
    MLProbabilities,
)
from warden.models.gate import GateDecision
from warden.paths import get_paths

VERSION = "alert-test-1"


def signals(
    prefix: str,
    n: int = 60,
    *,
    every: int = 3,
    opinions: str = "agree",
    risk: float | None = None,
) -> list[AlertSignals]:
    """Every ``every``-th alert is an attack. ``opinions``: agree, none or half (every second)."""
    found = []
    for i in range(n):
        attack = i % every == 0
        opinion: BinaryLabel | None = "attack" if attack else "benign"
        if opinions == "none" or (opinions == "half" and i % 2):
            opinion = None
        found.append(
            AlertSignals(
                alert_id=f"{prefix}{i:03d}",
                label="attack" if attack else "benign",
                group=f"g{i % 8}",
                risk=risk,
                ml_probability=(0.95 - (i % 7) * 0.03) if attack else (0.05 + (i % 11) * 0.02),
                opinion=opinion,
            )
        )
    return found


def fitted(dev: Sequence[AlertSignals], cal: Sequence[AlertSignals], **more: Any) -> FusionArtifact:
    arguments: dict[str, Any] = {
        "mode": "informed",
        "ml_model_version": VERSION,
        "manifest_sha256": "m",
        "uses_risk": False,
    } | more
    return fr.fit("windows", dev, cal, **arguments)


def rows_of(found: Sequence[AlertSignals]) -> list[Any]:
    return [
        signal_row(s.alert_id, risk=s.risk, ml_probability=s.ml_probability, opinion=s.opinion)
        for s in found
        if s.ml_probability is not None
    ]


def artifact(
    *,
    lower: float | None = 0.3,
    upper: float | None = 0.7,
    mode: str | None = None,
    suite: str = "windows",
    manifest_sha256: str = "m",
    version: str = VERSION,
    uses_risk: bool = False,
    dev_scores: dict[str, float] | None = None,
    ml_lower: float | None = 0.3,
    ml_upper: float | None = 0.7,
) -> FusionArtifact:
    """A hand-made artifact: the score rises with the ML probability; thresholds as asked."""
    dev = signals("d", opinions="none")
    stacker = fit_stacker(rows_of(dev), [s.label for s in dev], [s.group for s in dev])

    def thresholds(low: float | None, high: float | None) -> DeferralThresholds:
        return DeferralThresholds(
            lower=low,
            upper=high,
            alpha_miss=0.02,
            alpha_false_escalation=0.1,
            n_cal_attack=60,
            n_cal_benign=60,
        )

    coverage = "none" if mode is None else "all"
    none = {"attack": DecisionCounts(), "benign": DecisionCounts()}
    return FusionArtifact(
        version=1,
        suite=suite,  # type: ignore[arg-type]
        manifest_sha256=manifest_sha256,
        ml_model_version=version,
        uses_risk=uses_risk,
        agents=AgentCoverage(
            mode=mode,  # type: ignore[arg-type]
            coverage=coverage,  # type: ignore[arg-type]
            dev_opinions=0 if mode is None else 1,
            dev_alerts=1,
            calibration_opinions=0 if mode is None else 1,
            calibration_alerts=1,
        ),
        stacker=stacker,
        thresholds=thresholds(lower, upper),
        ml_thresholds=thresholds(ml_lower, ml_upper),
        dev_scores=dev_scores or {},
        n_dev_without_ml=0,
        n_calibration_without_ml=0,
        calibration_counts=none,
        ml_calibration_counts=none,
    )


# --- fitting ---------------------------------------------------------------------------------


def test_the_stacker_learns_from_dev_only_and_the_thresholds_from_calibration_only() -> None:
    dev, cal = signals("d", 90), signals("c", 300)
    found = fitted(dev, cal)
    expected = fit_stacker(rows_of(dev), [s.label for s in dev], [s.group for s in dev])
    assert found.stacker == expected
    scores = [attack_score(expected, row) for row in rows_of(cal)]
    assert found.thresholds == fit_thresholds(scores, [s.label for s in cal])
    ml = [s.ml_probability for s in cal if s.ml_probability is not None]
    assert found.ml_thresholds == fit_thresholds(ml, [s.label for s in cal])
    turned = [
        s.model_copy(update={"label": "attack" if s.label == "benign" else "benign"}) for s in cal
    ]
    assert fitted(dev, turned).stacker == expected  # calibration never reaches the stacker


def test_dev_scores_are_cross_fitted() -> None:
    dev = signals("d", 90)
    found = fitted(dev, signals("c"))
    expected = cross_fit_scores(rows_of(dev), [s.label for s in dev], [s.group for s in dev])
    assert found.dev_scores == dict(zip([s.alert_id for s in dev], expected, strict=True))


@pytest.mark.parametrize(
    ("opinions", "coverage", "mode"),
    [("agree", "all", "informed"), ("half", "partial", "informed"), ("none", "none", None)],
)
def test_missing_agent_results_are_allowed_and_marked(
    opinions: str, coverage: str, mode: str | None
) -> None:
    found = fitted(signals("d", opinions=opinions), signals("c", opinions=opinions))
    assert (found.agents.coverage, found.agents.mode) == (coverage, mode)
    assert found.agents.dev_alerts == found.agents.calibration_alerts == 60
    expected = {"all": 60, "partial": 30, "none": 0}[coverage]
    assert found.agents.dev_opinions == found.agents.calibration_opinions == expected
    assert coverage in "\n".join(fr.format_fit(found))


def test_alerts_without_an_ml_probability_are_left_out_and_counted() -> None:
    dev, cal = signals("d"), signals("c")
    blank = {"ml_probability": None}
    dev = [dev[0].model_copy(update=blank), *dev[1:]]
    cal = [cal[0].model_copy(update=blank), cal[1].model_copy(update=blank), *cal[2:]]
    found = fitted(dev, cal)
    assert (found.n_dev_without_ml, found.n_calibration_without_ml) == (1, 2)
    assert dev[0].alert_id not in found.dev_scores
    assert found.thresholds.n_cal_attack + found.thresholds.n_cal_benign == 58
    counted = found.calibration_counts
    assert sum(c.auto_close + c.escalate + c.human for c in counted.values()) == 60
    assert counted["attack"].human >= 1  # the unscored attack goes to a person


def test_fifteen_calibration_attacks_disable_auto_close() -> None:
    """The `windows` case: floor(0.02 * 16) = 0, so there is no lower threshold."""
    cal = signals("c", 45)
    assert sum(s.label == "attack" for s in cal) == 15
    found = fitted(signals("d"), cal)
    assert found.thresholds.lower is None
    assert found.ml_thresholds.lower is None
    assert all(c.auto_close == 0 for c in found.calibration_counts.values())
    assert "nothing is auto-closed" in "\n".join(fr.format_fit(found))


def test_enough_calibration_attacks_give_a_lower_threshold() -> None:
    found = fitted(signals("d"), signals("c", 300))
    assert found.thresholds.lower is not None
    assert found.calibration_counts["benign"].auto_close > 0


def test_a_training_set_of_one_class_is_an_error() -> None:
    one = [s.model_copy(update={"label": "benign"}) for s in signals("d")]
    with pytest.raises(fr.FusionError):
        fitted(one, signals("c"))


def test_the_artifact_round_trips_and_a_broken_one_is_refused(tmp_path: Path) -> None:
    found = fitted(signals("d"), signals("c"))
    path = tmp_path / "ml" / fr.FUSION_NAME
    fr.save(found, path)
    assert fr.load(path) == found
    data = json.loads(path.read_text(encoding="utf-8"))
    data["thresholds"]["lower"] = 7
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(fr.FusionError):
        fr.load(path)
    path.write_text("{", encoding="utf-8")
    with pytest.raises(fr.FusionError):
        fr.load(path)
    with pytest.raises(fr.FusionError):
        fr.load(tmp_path / "absent.json")


# --- what the hybrid method answers ----------------------------------------------------------

GATES = [None, "auto_close", "escalate", "request_approval", "auto_execute", "needs_human"]
DEFERRALS = ["auto_close", "escalate", "human"]


def agent_row(
    prediction: str | None = "benign",
    errors: list[str] | None = None,
    *,
    alert_id: str = "a",
    **more: Any,
) -> MethodResult:
    values: dict[str, Any] = {
        "alert_id": alert_id,
        "suite": "windows",
        "split": "calibration",
        "method": "agents",
        "mode": "informed",
        "prediction": prediction,
        "score": None,
        "latency_s": 2.0,
        "calls": 3,
        "tokens": 30,
        "errors": errors or [],
        "opinion": prediction,
    } | more
    return MethodResult(**values)


@pytest.mark.parametrize(
    ("deferral", "gate", "agent", "expected"),
    [
        ("auto_close", "auto_close", agent_row("benign"), "benign"),
        ("auto_close", "auto_close", agent_row("attack"), None),
        ("auto_close", "auto_close", agent_row("benign", ["x: Y"]), None),
        ("auto_close", "escalate", agent_row("benign"), "attack"),
        ("auto_close", "request_approval", agent_row("attack"), "attack"),
        ("auto_close", "needs_human", agent_row(None), None),
        ("auto_close", None, agent_row("benign"), None),
        ("auto_close", "auto_close", None, None),  # no agents, so no citation check
        ("escalate", None, None, "attack"),
        ("escalate", "auto_close", agent_row("benign"), "attack"),
        # Agents that could not decide do not take back what the scores escalated.
        ("escalate", "needs_human", agent_row(None), "attack"),
        ("escalate", None, agent_row(None, ["x: Y"]), "attack"),
        ("auto_close", None, agent_row(None, ["x: Y"]), None),
        ("human", None, agent_row(None, ["x: Y"]), None),
        ("human", "auto_close", agent_row("benign"), None),
        ("human", "escalate", agent_row("attack"), None),
        ("human", None, None, None),
    ],
)
def test_hybrid_prediction(
    deferral: Any, gate: str | None, agent: MethodResult | None, expected: str | None
) -> None:
    assert fr.hybrid_prediction(deferral, gate, agent) == expected


def test_nothing_the_agents_return_lowers_an_escalation() -> None:
    agents = [None, agent_row("benign"), agent_row("attack"), agent_row(None, ["x: Y"])]
    for gate, agent in itertools.product(GATES, agents):
        assert fr.hybrid_prediction("escalate", gate, agent) == "attack"


def test_hybrid_never_closes_what_the_gate_would_not() -> None:
    policy = load_policy(get_paths().config / "policy.yaml")
    agents = [None, agent_row("benign"), agent_row("attack"), agent_row(None, ["x: Y"])]
    for deferral, gate, agent in itertools.product(DEFERRALS, GATES, agents):
        if fr.hybrid_prediction(deferral, gate, agent) != "benign":
            continue
        assert gate is not None
        assert agent is not None
        assert not agent.errors
        decision = GateDecision(
            outcome=gate,  # type: ignore[arg-type]
            evidence_score=0.0,
            slots=[],
            actions=[],
            policy_version=policy.sha256,
            explanation=[],
        )
        assert apply_deferral(decision, deferral, policy).outcome == "auto_close"  # type: ignore[arg-type]


# --- the hybrid method in the runner ---------------------------------------------------------


def alert_rows(split: str) -> list[Row]:
    """h1 low (clearly benign), h2 high (clearly attack), h3 in between, h4 never scored."""
    return [
        ("h1", "low", "r1", "x1", 0, split, "benign"),
        ("h2", "high", "r2", "x2", 0, split, "attack"),
        ("h3", "medium", "r3", "x3", 0, split, "benign"),
        ("h4", "low", "r4", "x4", 0, split, "attack"),
    ]


ML = {"h1": 0.02, "h2": 0.98, "h3": 0.5, "h4": None}


def use_hybrid(
    monkeypatch: pytest.MonkeyPatch,
    found: dict[str, float | None] = ML,
    *,
    version: str = VERSION,
    scored_by: str | None = None,
) -> None:
    """A hybrid method with given ML probabilities: ``version`` is the model of the suite the
    fit belongs to, ``scored_by`` the one that gives the probabilities if it is another."""

    def ml(ctx: BenchContext, items: Sequence[BenchV2Item]) -> MLProbabilities:
        return MLProbabilities(
            probabilities={i.alert_id: found[i.alert_id] for i in items},
            reasons={},
            missing="no trigger event to score",
            model_version=scored_by or version,
        )

    real = METHODS["hybrid"]
    assert isinstance(real, fr.HybridMethod)
    monkeypatch.setitem(
        METHODS,
        "hybrid",
        fr.HybridMethod(ml, real.risks, real.agent_results, lambda ctx: version),
    )


def put_artifact(ctx: BenchContext, manifest: BenchV2Manifest, **more: Any) -> None:
    arguments: dict[str, Any] = {"manifest_sha256": fr.manifest_sha256(manifest)} | more
    fr.save(artifact(**arguments), ctx.paths.data / "ml" / fr.FUSION_NAME)


def put_agents(
    ctx: BenchContext,
    split: str,
    gates: dict[str, str | None],
    predictions: dict[str, str | None] | None = None,
) -> None:
    """Stored results and case files of an informed agents run."""
    rows = {}
    cases = ctx.paths.data / "agent_runs" / "informed" / split / "cases"
    cases.mkdir(parents=True, exist_ok=True)
    for alert_id, gate in gates.items():
        prediction = (predictions or {}).get(alert_id, "benign")
        rows[alert_id] = agent_row(prediction, alert_id=alert_id, suite=ctx.suite, split=split)
        case = {"case_id": alert_id, "gate": None if gate is None else {"outcome": gate}}
        (cases / f"{alert_id}.json").write_text(json.dumps(case), encoding="utf-8")
    path = runner.results_path(ctx, method="agents", mode="informed", split=split)  # type: ignore[arg-type]
    runner._write_results(path, rows)


def answers(report: Any) -> dict[str, str | None]:
    return {r.alert_id: r.prediction for r in report.results}


def all_close() -> dict[str, str | None]:
    return dict.fromkeys(["h1", "h2", "h3", "h4"], "auto_close")


def test_hybrid_is_registered() -> None:
    assert isinstance(METHODS["hybrid"], fr.HybridMethod)


def test_hybrid_closes_only_with_the_deferral_and_the_agents_gate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx, manifest = make(tmp_path, "windows", alert_rows("calibration"))
    use_hybrid(monkeypatch)
    put_artifact(ctx, manifest, mode="informed")
    put_agents(ctx, "calibration", all_close())
    report = run_method(ctx, manifest, method="hybrid", split="calibration", mode="informed")
    # h4 has no ML probability: it abstains although the agents would close it.
    assert answers(report) == {"h1": "benign", "h2": "attack", "h3": None, "h4": None}
    by_id = {r.alert_id: r for r in report.results}
    assert by_id["h4"].score is None
    assert by_id["h4"].errors == ["no trigger event to score"]
    assert by_id["h1"].score is not None
    assert by_id["h1"].score < 0.3
    assert (by_id["h1"].calls, by_id["h1"].tokens) == (3, 30)
    assert report.results_path.parent.parent.name == "hybrid-informed"
    text = format_report(report)
    assert "informed agent results" in text
    assert "fitted on this split" in text


def test_a_failed_agents_run_closes_nothing_and_keeps_the_escalation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx, manifest = make(tmp_path, "windows", alert_rows("calibration"))
    use_hybrid(monkeypatch)
    put_artifact(ctx, manifest, mode="informed")
    put_agents(ctx, "calibration", all_close())
    path = runner.results_path(ctx, method="agents", mode="informed", split="calibration")
    rows = {
        alert_id: agent_row(None, ["judge: NeedsHuman"], alert_id=alert_id)
        for alert_id in ("h1", "h2", "h3", "h4")
    }
    runner._write_results(path, rows)
    report = run_method(ctx, manifest, method="hybrid", split="calibration", mode="informed")
    assert answers(report) == {"h1": None, "h2": "attack", "h3": None, "h4": None}
    assert {r.alert_id for r in report.results if r.errors} == {"h1", "h2", "h3", "h4"}


@pytest.mark.parametrize("gate", ["escalate", "needs_human", None])
def test_hybrid_does_not_close_past_the_agents_gate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, gate: str | None
) -> None:
    ctx, manifest = make(tmp_path, "windows", alert_rows("calibration"))
    use_hybrid(monkeypatch)
    put_artifact(ctx, manifest, mode="informed")
    put_agents(ctx, "calibration", dict.fromkeys(["h1", "h2", "h3", "h4"], gate))
    report = run_method(ctx, manifest, method="hybrid", split="calibration", mode="informed")
    assert answers(report)["h1"] == ("attack" if gate == "escalate" else None)


def test_hybrid_does_not_close_on_an_unreadable_case_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx, manifest = make(tmp_path, "windows", alert_rows("calibration"))
    use_hybrid(monkeypatch)
    put_artifact(ctx, manifest, mode="informed")
    put_agents(ctx, "calibration", all_close())
    cases = ctx.paths.data / "agent_runs" / "informed" / "calibration" / "cases"
    for content in ("{", "[]", '{"case_id": "h2", "gate": {"outcome": "auto_close"}}'):
        (cases / "h1.json").write_text(content, encoding="utf-8")
        report = run_method(
            ctx, manifest, method="hybrid", split="calibration", mode="informed", force_rerun=True
        )
        assert answers(report)["h1"] is None, content
    (cases / "h1.json").unlink()
    report = run_method(
        ctx, manifest, method="hybrid", split="calibration", mode="informed", force_rerun=True
    )
    assert answers(report)["h1"] is None


def test_hybrid_without_agents_never_closes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx, manifest = make(tmp_path, "windows", alert_rows("calibration"))
    use_hybrid(monkeypatch)
    put_artifact(ctx, manifest)
    report = run_method(ctx, manifest, method="hybrid", split="calibration")
    assert answers(report) == {"h1": None, "h2": "attack", "h3": None, "h4": None}
    assert "nothing is auto-closed" in format_report(report)


def test_hybrid_with_no_lower_threshold_closes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx, manifest = make(tmp_path, "windows", alert_rows("calibration"))
    use_hybrid(monkeypatch)
    put_artifact(ctx, manifest, mode="informed", lower=None)
    put_agents(ctx, "calibration", all_close())
    report = run_method(ctx, manifest, method="hybrid", split="calibration", mode="informed")
    assert "benign" not in answers(report).values()
    assert "nothing is auto-closed" in format_report(report)


def test_hybrid_on_dev_uses_the_cross_fitted_scores(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx, manifest = make(tmp_path, "windows", alert_rows("dev"))
    use_hybrid(monkeypatch)
    put_artifact(ctx, manifest, dev_scores={"h1": 0.99, "h2": 0.5})
    report = run_method(ctx, manifest, method="hybrid", split="dev")
    scores = {r.alert_id: r.score for r in report.results}
    assert (scores["h1"], scores["h2"], scores["h3"]) == (0.99, 0.5, None)
    assert answers(report) == {"h1": "attack", "h2": None, "h3": None, "h4": None}
    assert "cross-fitted" in format_report(report)


@pytest.mark.parametrize(
    ("changes", "mode", "message"),
    [
        ({"mode": "informed"}, None, "--mode informed"),
        ({"mode": "informed"}, "blind", "--mode informed"),
        ({"version": "alert-other"}, None, "fit-fusion"),
        ({"manifest_sha256": "other"}, None, "fit-fusion"),
        ({"suite": "real_alerts"}, None, "fit-fusion"),
        (None, None, "fit-fusion"),
        ({}, "informed", "agents"),  # a test split without the agent results
    ],
)
def test_hybrid_refuses_before_the_test_lock(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    changes: dict[str, Any] | None,
    mode: str | None,
    message: str,
) -> None:
    ctx, manifest = make(tmp_path, "windows", alert_rows("test"))
    use_hybrid(monkeypatch)
    (ctx.paths.data / "ml").mkdir(parents=True)
    if changes is not None:
        put_artifact(ctx, manifest, **changes)
    with pytest.raises(RunError, match=message):
        run_method(ctx, manifest, method="hybrid", split="test", mode=mode)
    assert not (ctx.paths.bench_dir / "test_runs.jsonl").exists()


def test_a_log_suite_takes_the_real_alerts_artifact(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx, manifest = make(tmp_path, "ait_rm", alert_rows("dev"))
    use_hybrid(monkeypatch, scored_by="alert-portable")
    source = ctx.paths.data.parent / "real_alerts" / "ml"
    fr.save(artifact(suite="real_alerts", manifest_sha256="elsewhere"), source / fr.FUSION_NAME)
    report = run_method(ctx, manifest, method="hybrid", split="dev")
    assert answers(report) == {"h1": None, "h2": "attack", "h3": None, "h4": None}
    assert "may not hold" in format_report(report)


def test_the_deferral_of_the_artifact_is_what_hybrid_applies(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx, manifest = make(tmp_path, "windows", alert_rows("calibration"))
    use_hybrid(monkeypatch)
    put_artifact(ctx, manifest)
    report = run_method(ctx, manifest, method="hybrid", split="calibration")
    found = fr.load(ctx.paths.data / "ml" / fr.FUSION_NAME)
    for row in report.results:
        if row.score is None:
            continue
        expected = attack_score(
            found.stacker,
            signal_row(row.alert_id, risk=None, ml_probability=ML[row.alert_id], opinion=None),  # type: ignore[arg-type]
        )
        assert row.score == expected
        assert (row.prediction == "attack") == (decide(expected, found.thresholds) == "escalate")
