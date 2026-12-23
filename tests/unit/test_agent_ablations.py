"""The agents' ``dev`` ablations (FR-EV2-04): no challenger, and no ML evidence. Scripted model."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from test_agents_v2 import BENIGN, MALICIOUS, challenge
from test_bench_runner import agent_suite, run_agents, use_agents

from warden.agents.challenger import challenger
from warden.eval.bench_v2.ablation_runs import (
    AblationError,
    ablate_challenger,
    ablate_ml_evidence,
    read_ablations,
    run_agent_ablation,
)
from warden.eval.bench_v2.agent_runs import AgentRunError, AgentsMethod
from warden.eval.bench_v2.context import BenchContext
from warden.eval.bench_v2.runner import METHODS, _write_results, results_path
from warden.graph.build import DEFAULT_STAGES
from warden.models.agents_v2 import Challenge, Judgement, Proposal
from warden.models.bench_v2 import BenchV2Manifest, MethodResult
from warden.paths import WardenPaths


def _outer(ctx: BenchContext) -> WardenPaths:
    """The project's own paths, outside the suite root."""
    root = ctx.paths.root
    return WardenPaths(root=root, data=root / "data", approver_key_dir=root / "keys")


def _snapshot(folder: Path) -> dict[str, bytes]:
    return {p.relative_to(folder).as_posix(): p.read_bytes() for p in folder.rglob("*.json*")}


def _stored(
    ctx: BenchContext, manifest: BenchV2Manifest, mode: str, answers: dict[str, Any]
) -> None:
    rows = {
        item.alert_id: MethodResult(
            alert_id=item.alert_id,
            suite=ctx.suite,
            split="dev",
            method="agents",
            mode=mode,
            prediction=answers[item.alert_id],
            score=None,
            latency_s=1.0,
            calls=3,
            tokens=30,
            errors=[],
        )
        for item in manifest.items
        if item.alert_id in answers
    }
    _write_results(results_path(ctx, method="agents", mode=mode, split="dev"), rows)


def test_a_threat_stands_on_the_proposal_alone_and_saved_replies_are_reused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx, manifest = agent_suite(tmp_path)
    invoker, _ = use_agents(monkeypatch, MALICIOUS)
    run_agents(ctx, manifest, limit=2)
    full_run = ctx.paths.data / "agent_runs" / "blind"
    before = _snapshot(full_run)
    invoker.calls.clear()

    ablate_challenger(ctx, manifest, _outer(ctx), mode="blind")

    assert invoker.calls == []  # the proposer's reply is the saved one, and nobody else is asked
    assert _snapshot(full_run) == before
    [run] = read_ablations(_outer(ctx))
    assert (run.name, run.suite, run.method, run.mode) == (
        "no challenger",
        "windows",
        "agents",
        "blind",
    )
    assert len(run.rows) == 2  # only the alerts the full agents answered
    assert {(row.full, row.ablated) for row in run.rows} == {("attack", "attack")}


def test_a_benign_proposal_still_goes_to_the_judge(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx, manifest = agent_suite(tmp_path)
    # The real challenger disagreed, so the judge's request without it is a new one.
    disputed = {**BENIGN, Challenge: challenge("suspicious", agrees=False)}
    invoker, _ = use_agents(monkeypatch, disputed)
    run_agents(ctx, manifest, limit=1)
    invoker.calls.clear()

    ablate_challenger(ctx, manifest, _outer(ctx), mode="blind")

    assert invoker.prompts(Proposal) == []
    assert invoker.prompts(Challenge) == []
    assert len(invoker.prompts(Judgement)) == 1


def test_a_stopped_ablation_resumes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ctx, manifest = agent_suite(tmp_path)
    invoker, _ = use_agents(monkeypatch, BENIGN)
    run_agents(ctx, manifest)
    ablate_challenger(ctx, manifest, _outer(ctx), mode="blind")
    [first] = read_ablations(_outer(ctx))
    invoker.calls.clear()

    ablate_challenger(ctx, manifest, _outer(ctx), mode="blind")

    assert invoker.calls == []
    assert read_ablations(_outer(ctx)) == [first]


def test_without_a_full_run_there_is_nothing_to_compare(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx, manifest = agent_suite(tmp_path)
    invoker, _ = use_agents(monkeypatch)
    with pytest.raises(AblationError, match="blind"):
        ablate_challenger(ctx, manifest, _outer(ctx), mode="blind")
    with pytest.raises(AblationError, match="alert"):
        ablate_ml_evidence(ctx, manifest, _outer(ctx))
    assert invoker.calls == []


@pytest.mark.parametrize("split", ["calibration", "test"])
def test_the_variant_runs_on_dev_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, split: str
) -> None:
    ctx, manifest = agent_suite(tmp_path)
    invoker, _ = use_agents(monkeypatch)
    registered = METHODS["agents"]
    assert isinstance(registered, AgentsMethod)
    items = [
        item.model_copy(update={"split": split})
        for item in manifest.items
        if item.split == "calibration"
    ]
    with pytest.raises(AgentRunError, match="dev"):
        list(registered.without_challenger()(ctx, items, "blind"))
    assert invoker.calls == []


def test_no_ml_evidence_pairs_the_two_modes_on_the_alerts_both_answered(tmp_path: Path) -> None:
    ctx, manifest = agent_suite(tmp_path)
    _stored(ctx, manifest, "blind", {"a1": "attack", "a2": None, "a3": "benign"})
    _stored(ctx, manifest, "informed", {"a1": None, "a2": "attack"})

    ablate_ml_evidence(ctx, manifest, _outer(ctx))

    [run] = read_ablations(_outer(ctx))
    assert (run.name, run.mode) == ("no ML evidence", "informed")
    assert [(row.alert_id, row.full, row.ablated) for row in run.rows] == [
        ("a1", None, "attack"),
        ("a2", "attack", None),
    ]


def test_a_log_suite_has_no_agent_ablation(tmp_path: Path) -> None:
    ctx, manifest = agent_suite(tmp_path, "ait_rm")
    for ablate in (
        lambda: ablate_challenger(ctx, manifest, _outer(ctx), mode="blind"),
        lambda: ablate_ml_evidence(ctx, manifest, _outer(ctx)),
    ):
        with pytest.raises(AblationError, match="training suite"):
            ablate()


def test_the_live_graph_and_the_normal_runs_keep_their_challenger(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert DEFAULT_STAGES["challenger"] is challenger
    ctx, manifest = agent_suite(tmp_path)
    invoker, _ = use_agents(monkeypatch, MALICIOUS)
    run_agents(ctx, manifest, limit=1)
    assert len(invoker.prompts(Challenge)) == 1


@pytest.mark.parametrize(
    ("suite", "name"), [("real_web", "no challenger"), ("windows", "no judge")]
)
def test_an_unknown_ablation_is_refused(suite: str, name: str) -> None:
    with pytest.raises(AblationError):
        run_agent_ablation(suite, name)
