"""``graph.runner._invoke_with_resume``: the two-phase drive ``replay`` uses to replicate a case's
original start-then-resume shape inside one call (TASKS T8.4, ARCHITECTURE §11.3). Also
``_configurable``'s ``cases_dir`` override, the fix for the real incident of 2026-10-19 where
``warden replay`` against a real case overwrote that case's real file (see the module docstring
of ``graph/runner.py``'s ``replay`` for the full fix).

A toy two-node graph (one node that calls ``interrupt()``, one that echoes the resumed value)
against a real ``InMemorySaver`` is enough to prove the branch logic -- no router, broker, or
settings needed, exactly like ``test_hitl_resume.py``'s own minimal ``_hitl_graph`` fixture proves
interrupt/resume without the full pipeline. ``_configurable`` itself needs no running graph at
all: it is a pure function from its arguments to a plain ``dict``, so a direct call with sentinel
placeholders for ``store``/``ledger``/``broker``/``router``/``playbooks``/``policy``/``kb_chunks``
(none of which ``_configurable`` ever calls a method on) is enough to prove the override wiring
without a real EventStore, ledger, broker subprocess, or router.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from langchain_core.runnables import RunnableConfig
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.graph import END, START, StateGraph
from langgraph.types import interrupt

from warden.graph.runner import _configurable, _invoke_with_resume
from warden.models.actions import Approval
from warden.models.state import TriageState
from warden.paths import WardenPaths


def _pause(state: TriageState, config: RunnableConfig) -> dict[str, Any]:
    resumed = interrupt({"case_id": state["case_id"]})
    return {"approvals": list(resumed)}


def _echo(state: TriageState, config: RunnableConfig) -> dict[str, Any]:
    return {"report_path": f"reported for {state['case_id']}"}


def _approval() -> Approval:
    return Approval(
        case_id="C-1",
        action="isolate_host",
        target="HOST-1",
        verdict_sha256="a" * 64,
        approver_id="alice",
        decision="approve",
        ts="2026-10-14T00:00:00+00:00",  # type: ignore[arg-type]
        nonce="n-1",
        signature_b64="sig",
    )


def test_a_case_that_never_pauses_finishes_on_the_first_invoke() -> None:
    builder = StateGraph(TriageState)
    builder.add_node("report", _echo)
    builder.add_edge(START, "report")
    builder.add_edge("report", END)
    with InMemorySaver() as saver:
        graph = builder.compile(checkpointer=saver)
        config: RunnableConfig = {"configurable": {"thread_id": "C-1"}}
        initial: TriageState = {"case_id": "C-1"}
        result = _invoke_with_resume(graph, config, initial, [])
    assert result["report_path"] == "reported for C-1"
    assert "__interrupt__" not in result


def test_a_paused_case_with_approvals_is_driven_straight_through_to_the_end() -> None:
    builder = StateGraph(TriageState)
    builder.add_node("human_review", _pause)
    builder.add_node("report", _echo)
    builder.add_edge(START, "human_review")
    builder.add_edge("human_review", "report")
    builder.add_edge("report", END)
    with InMemorySaver() as saver:
        graph = builder.compile(checkpointer=saver)
        config: RunnableConfig = {"configurable": {"thread_id": "C-1"}}
        initial: TriageState = {"case_id": "C-1"}
        approval = _approval()
        result = _invoke_with_resume(graph, config, initial, [approval])
    assert result["approvals"] == [approval]
    assert result["report_path"] == "reported for C-1"
    assert "__interrupt__" not in result


def test_a_paused_case_with_no_recorded_approvals_is_left_paused_not_force_resumed() -> None:
    """A case still genuinely awaiting a human decision (never resumed, so there is nothing
    recorded to replay with) must come back as still-interrupted, not be driven through with an
    empty approvals list -- that would silently approve nothing instead of leaving it paused."""
    builder = StateGraph(TriageState)
    builder.add_node("human_review", _pause)
    builder.add_node("report", _echo)
    builder.add_edge(START, "human_review")
    builder.add_edge("human_review", "report")
    builder.add_edge("report", END)
    with InMemorySaver() as saver:
        graph = builder.compile(checkpointer=saver)
        config: RunnableConfig = {"configurable": {"thread_id": "C-1"}}
        initial: TriageState = {"case_id": "C-1"}
        result = _invoke_with_resume(graph, config, initial, [])
    assert "__interrupt__" in result
    assert "report_path" not in result


def _fake_bundle_args() -> dict[str, Any]:
    """Sentinel placeholders for every ``_configurable`` keyword except ``cases_dir`` --
    ``_configurable`` only ever reads these into the returned dict, never calls a method on any
    of them, so a plain sentinel object is enough to tell "passed through unchanged" apart from
    "silently dropped or replaced"."""
    return {
        "store": object(),
        "ledger": object(),
        "broker": object(),
        "router": object(),
        "playbooks": object(),
        "policy": object(),
        "kb_chunks": object(),
    }


def test_configurable_defaults_cases_dir_to_the_real_paths_value_when_not_overridden(
    tmp_path: Path,
) -> None:
    paths = WardenPaths(root=tmp_path, data=tmp_path / "data", approver_key_dir=tmp_path / "k")
    config = _configurable(paths, "C-1", **_fake_bundle_args())
    assert config["configurable"]["cases_dir"] == paths.cases_dir


def test_configurable_uses_the_override_instead_of_paths_cases_dir_when_given(
    tmp_path: Path,
) -> None:
    """The exact fix for the 2026-10-19 incident: ``replay`` passes a throwaway directory here so
    the real ``paths.cases_dir`` (and therefore the real case file) is never touched."""
    paths = WardenPaths(root=tmp_path, data=tmp_path / "data", approver_key_dir=tmp_path / "k")
    throwaway = tmp_path / "throwaway-replay-cases"
    config = _configurable(paths, "C-1", cases_dir=throwaway, **_fake_bundle_args())
    assert config["configurable"]["cases_dir"] == throwaway
    assert config["configurable"]["cases_dir"] != paths.cases_dir
