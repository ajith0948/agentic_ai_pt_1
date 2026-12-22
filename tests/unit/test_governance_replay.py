"""``governance.replay.replay_case``: the ledger-diffing logic, independent of the real graph
re-run (TASKS T8.4, ARCHITECTURE §11.3). ``runner.replay`` is always monkeypatched here -- what
it actually does with the real graph/router/broker is a separate concern, proven instead by
``tests/unit/test_runner_replay.py`` (the new two-phase drive logic) and by manual, isolated-env
verification (the same bar T8.1-T8.3 already used for ``runner``'s other thin plumbing).

Each fake ``runner.replay`` appends its own new ``AuditLedger`` entries directly, exactly like the
real one would -- that is the whole contract ``replay_case`` relies on to find out what happened.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from warden.governance.audit_ledger import AuditLedger
from warden.governance.replay import replay_case
from warden.paths import WardenPaths

_NODE = "node"


@pytest.fixture
def temp_paths(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> WardenPaths:
    paths = WardenPaths(root=tmp_path, data=tmp_path / "data", approver_key_dir=tmp_path / "keys")
    monkeypatch.setattr("warden.governance.replay.get_paths", lambda: paths)
    return paths


def _entry(output: str, *, input_: str = "x") -> dict[str, object]:
    return {"input_sha256": input_, "output_sha256": output, "errors": 0}


def test_a_case_with_no_ledger_history_reports_a_clear_error_and_never_re_runs(
    temp_paths: WardenPaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    attempted = False

    def _must_not_be_called(case_id: str) -> None:
        nonlocal attempted
        attempted = True

    monkeypatch.setattr("warden.governance.replay.runner.replay", _must_not_be_called)
    report = replay_case("C-missing")
    assert report.ok is False
    assert report.steps == []
    assert report.error == "no recorded run for this case"
    assert attempted is False


def test_a_fully_matching_replay_reports_ok(
    temp_paths: WardenPaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    ledger = AuditLedger(temp_paths.ledger_file)
    ledger.append(case_id="C-1", node="load_case", kind=_NODE, data=_entry("h1"))
    ledger.append(case_id="C-1", node="report", kind=_NODE, data=_entry("h2", input_="h1"))

    def _fake_replay(case_id: str) -> dict[str, object]:
        ledger.append(case_id=case_id, node="load_case", kind=_NODE, data=_entry("h1"))
        ledger.append(case_id=case_id, node="report", kind=_NODE, data=_entry("h2", input_="h1"))
        return {}

    monkeypatch.setattr("warden.governance.replay.runner.replay", _fake_replay)
    report = replay_case("C-1")
    assert report.ok is True
    assert report.error is None
    assert [step.node for step in report.steps] == ["load_case", "report"]
    assert all(step.match for step in report.steps)


def test_a_mismatched_node_fails_but_every_step_is_still_reported(
    temp_paths: WardenPaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    ledger = AuditLedger(temp_paths.ledger_file)
    ledger.append(case_id="C-1", node="load_case", kind=_NODE, data=_entry("h1"))
    ledger.append(case_id="C-1", node="gate", kind=_NODE, data=_entry("h2", input_="h1"))
    ledger.append(case_id="C-1", node="report", kind=_NODE, data=_entry("h3", input_="h2"))

    def _fake_replay(case_id: str) -> dict[str, object]:
        ledger.append(case_id=case_id, node="load_case", kind=_NODE, data=_entry("h1"))
        ledger.append(
            case_id=case_id, node="gate", kind=_NODE, data=_entry("DIFFERENT", input_="h1")
        )
        ledger.append(
            case_id=case_id, node="report", kind=_NODE, data=_entry("h3-replay", input_="DIFFERENT")
        )
        return {}

    monkeypatch.setattr("warden.governance.replay.runner.replay", _fake_replay)
    report = replay_case("C-1")
    assert report.ok is False
    assert report.error is None
    # The gate diverges, and everything after it does too -- a cascading mismatch, not a bug.
    assert [step.match for step in report.steps] == [True, False, False]


def test_a_replay_that_raises_is_reported_not_raised_with_whatever_steps_it_reached(
    temp_paths: WardenPaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    ledger = AuditLedger(temp_paths.ledger_file)
    ledger.append(case_id="C-1", node="load_case", kind=_NODE, data=_entry("h1"))
    ledger.append(case_id="C-1", node="gate", kind=_NODE, data=_entry("h2", input_="h1"))
    ledger.append(case_id="C-1", node="report", kind=_NODE, data=_entry("h3", input_="h2"))

    def _fake_replay(case_id: str) -> dict[str, object]:
        ledger.append(case_id=case_id, node="load_case", kind=_NODE, data=_entry("h1"))
        raise RuntimeError("cassette miss: gemini/fixture-model")

    monkeypatch.setattr("warden.governance.replay.runner.replay", _fake_replay)
    report = replay_case("C-1")
    assert report.ok is False
    assert report.error == "RuntimeError: cassette miss: gemini/fixture-model"
    assert [step.match for step in report.steps] == [True, False, False]
    assert report.steps[1].replayed_output_sha256 is None
    assert report.steps[2].replayed_output_sha256 is None


def test_a_case_replayed_twice_is_compared_against_only_its_original_run(
    temp_paths: WardenPaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The ledger now holds the original run's entries *and* an earlier successful replay's own
    entries, back to back. ``_recorded_steps`` stops at the first ``report``, so a second replay
    compares against the original run alone, never a mixture of the two."""
    ledger = AuditLedger(temp_paths.ledger_file)
    ledger.append(case_id="C-1", node="load_case", kind=_NODE, data=_entry("h1"))
    ledger.append(case_id="C-1", node="report", kind=_NODE, data=_entry("h2", input_="h1"))
    ledger.append(case_id="C-1", node="load_case", kind=_NODE, data=_entry("h1"))  # earlier replay
    ledger.append(case_id="C-1", node="report", kind=_NODE, data=_entry("h2", input_="h1"))

    def _fake_replay(case_id: str) -> dict[str, object]:
        ledger.append(case_id=case_id, node="load_case", kind=_NODE, data=_entry("h1"))
        ledger.append(case_id=case_id, node="report", kind=_NODE, data=_entry("h2", input_="h1"))
        return {}

    monkeypatch.setattr("warden.governance.replay.runner.replay", _fake_replay)
    report = replay_case("C-1")
    assert report.ok is True
    assert len(report.steps) == 2


def test_a_case_still_paused_with_no_report_yet_compares_whatever_ran_so_far(
    temp_paths: WardenPaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A case paused at ``human_review`` has no ``report`` entry at all yet -- ``_recorded_steps``
    takes every node entry it has instead of waiting for one that will never come this run."""
    ledger = AuditLedger(temp_paths.ledger_file)
    ledger.append(case_id="C-1", node="load_case", kind=_NODE, data=_entry("h1"))
    ledger.append(case_id="C-1", node="gate", kind=_NODE, data=_entry("h2", input_="h1"))

    def _fake_replay(case_id: str) -> dict[str, object]:
        ledger.append(case_id=case_id, node="load_case", kind=_NODE, data=_entry("h1"))
        ledger.append(case_id=case_id, node="gate", kind=_NODE, data=_entry("h2", input_="h1"))
        return {"__interrupt__": [object()]}

    monkeypatch.setattr("warden.governance.replay.runner.replay", _fake_replay)
    report = replay_case("C-1")
    assert report.ok is True
    assert [step.node for step in report.steps] == ["load_case", "gate"]
