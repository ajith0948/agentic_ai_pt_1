"""The cascade in the graph (ARCHITECTURE §17.7, TASKS V5.4): agents run only when the ML
probability is between the two ML-only thresholds, and a case without agents is never closed.

Every stage but the gate is a stub, so these tests show the routing and the gate alone.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from langchain_core.runnables import RunnableConfig
from test_calibration_gate import CASE_ID, _auto_close_state, _ml
from test_fusion_runs import artifact

from warden.governance.audit_ledger import AuditLedger
from warden.graph.build import DEFAULT_STAGES, build_graph
from warden.graph.routing import route_fast_path
from warden.models.state import FastPathResult, RunConfig, TriageState

AGENTS = ["field_analyst", "plan", "gather", "retrieve_kb", "behavioral_analyst", "adjudicator"]


def run(
    tmp_path: Path,
    *,
    probability: float | None = 0.5,
    cascade: bool = True,
    suppressed: bool = False,
    real_report: bool = False,
    **configured: Any,
) -> tuple[dict[str, Any], list[str]]:
    """The graph on a case every agent calls benign: the final state and the stages that ran."""
    done: list[str] = []
    case = _auto_close_state()
    updates: dict[str, dict[str, Any]] = {
        "load_case": {k: case[k] for k in ("alert", "handles", "events", "kb_context")},  # type: ignore[literal-required]
        "sentinel": {"taint": case["taint"]},
        "fast_path": {"fast_path": FastPathResult(suppressed=suppressed, reason="test")},
        "field_analyst": {"field_analyses": []},
        "gather": {"evidence": case["evidence"]},
        "adjudicator": {"verdict": case["verdict"]},
        "citation_verifier": {"verification": case["verification"], "verify_attempts": 1},
    }

    def stub(name: str) -> Any:
        def body(state: Any, config: RunnableConfig) -> dict[str, Any]:
            done.append(name)
            return updates.get(name, {"timings": {}})

        return body

    names = ["load_case", "sentinel", "fast_path", "citation_verifier", "report", *AGENTS]
    if real_report:
        names.remove("report")
    assert set(names) <= set(DEFAULT_STAGES)
    settings: dict[str, Any] = {
        "ledger": AuditLedger(tmp_path / "ledger.jsonl"),
        "cases_dir": tmp_path / "cases",
    }
    if probability is not None:
        settings["fusion"] = artifact()
        settings["ml_score"] = _ml(probability, alert_id=case["alert"].alert_id)
    settings.update(configured)
    initial: TriageState = {
        "case_id": CASE_ID,
        "run_config": RunConfig(config_name="t", cascade=cascade),
    }
    graph = build_graph({name: stub(name) for name in names})
    final = graph.invoke(initial, {"configurable": settings})
    return final, done


@pytest.mark.parametrize(("probability", "outcome"), [(0.98, "escalate"), (0.02, "needs_human")])
def test_outside_the_band_the_agents_are_skipped_and_nothing_is_closed(
    tmp_path: Path, probability: float, outcome: str
) -> None:
    final, done = run(tmp_path, probability=probability)
    assert not set(done) & set(AGENTS)
    assert "citation_verifier" not in done
    assert final["gate"].outcome == outcome
    assert final.get("errors", []) == []


def test_inside_the_band_the_agents_run_and_the_deferral_applies(tmp_path: Path) -> None:
    final, done = run(tmp_path, probability=0.5)
    assert set(AGENTS) <= set(done)
    assert (final["gate"].outcome, final["gate"].reason) == ("needs_human", "uncertain_band")


def test_without_cascade_the_agents_always_run(tmp_path: Path) -> None:
    final, done = run(tmp_path, probability=0.02, cascade=False)
    assert set(AGENTS) <= set(done)
    assert final["gate"].outcome == "auto_close"  # the gate and the deferral agree


def test_without_cascade_and_without_fusion_the_graph_is_as_before(tmp_path: Path) -> None:
    final, done = run(tmp_path, probability=None, cascade=False)
    assert set(AGENTS) <= set(done)
    assert final["gate"].outcome == "auto_close"
    assert final["gate"].reason is None


def test_with_no_thresholds_the_agents_run_for_every_alert(tmp_path: Path) -> None:
    for probability in (0.0, 1.0):
        _, done = run(
            tmp_path,
            probability=probability,
            fusion=artifact(ml_lower=None, ml_upper=None),
        )
        assert set(AGENTS) <= set(done)


@pytest.mark.parametrize("broken", [{"fusion": None}, {"ml_score": None}, {"ml_score": "0.99"}])
def test_a_cascade_that_cannot_be_checked_ends_with_a_person(
    tmp_path: Path, broken: dict[str, Any]
) -> None:
    final, done = run(tmp_path, probability=0.02, **broken)
    assert not set(done) & set(AGENTS)
    assert final["gate"].outcome == "needs_human"
    assert [e.node for e in final["errors"]] == ["gate"]


def test_a_skipped_case_gets_a_case_file(tmp_path: Path) -> None:
    final, _ = run(tmp_path, probability=0.98, real_report=True)
    assert final.get("errors", []) == []
    assert (tmp_path / "cases" / f"{CASE_ID}.json").is_file()


def test_a_suppressed_alert_still_takes_the_fast_path(tmp_path: Path) -> None:
    final, done = run(tmp_path, probability=0.98, suppressed=True)
    assert "gate" not in final
    assert not set(done) & set(AGENTS)


def test_the_route_without_a_config_is_the_old_one() -> None:
    state: TriageState = {"run_config": RunConfig(config_name="t")}
    assert route_fast_path(state) == "field_analyst"
