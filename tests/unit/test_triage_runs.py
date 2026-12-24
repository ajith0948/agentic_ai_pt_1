"""The ``triage`` and ``combined`` methods of the benchmark runner (ARCHITECTURE §17.11)."""

from __future__ import annotations

import hashlib
import shutil
from collections.abc import Iterator, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from pydantic import BaseModel

from warden.agents.case_memory import load_cases, save_cases
from warden.eval.bench_builder import alert_sha256
from warden.eval.bench_v2 import triage_runs as tr
from warden.eval.bench_v2.agent_runs import AgentRunError
from warden.eval.bench_v2.context import BenchContext
from warden.eval.bench_v2.freeze import freeze
from warden.eval.bench_v2.runner import METHODS, RunError, results_path, run_method
from warden.ingest.event_store import EventStore
from warden.llm.router import ProviderError
from warden.models.alerts import Alert
from warden.models.bench_v2 import BenchV2Item, BenchV2Manifest, MethodResult, Suite
from warden.models.events import FieldValue, NormalizedEvent, Tier
from warden.models.triage import HostAnswers, SolvedCase, TriageVerdict
from warden.paths import WardenPaths, get_paths

T0 = datetime(2024, 1, 1, tzinfo=UTC)
CALM = HostAnswers(
    program_kind="windows_component",
    action_kind="ordinary_operation",
    location="system_folder",
    tool_used_for_unusual_purpose="no",
    downloads_or_runs_remote_content="no",
    hides_or_disguises_itself="no",
    ordinary_explanation="likely",
    verdict="benign",
)
HOSTILE = CALM.model_copy(update={"action_kind": "credential_access"})
ROWS = [
    ("d1", "dev", "attack", "powershell.exe -w hidden -enc AAAA"),
    ("d2", "dev", "benign", "cmd.exe /c dir"),
    ("d3", "dev", "benign", ""),
    ("t1", "test", "attack", "cmd.exe LOOT"),
    ("t2", "test", "benign", "cmd.exe /c dir"),
]


def suite_root(tmp_path: Path, suite: Suite = "windows") -> tuple[BenchContext, BenchV2Manifest]:
    root = tmp_path.resolve()
    data = root / "data" / "bench_v2" / suite
    events, alerts, items = [], [], []
    for minute, (name, split, label, command) in enumerate(ROWS):
        at = T0 + timedelta(minutes=minute)
        fields = {"EventData.Image": "C:\\Windows\\a.exe", "EventData.CommandLine": command}
        events.append(
            NormalizedEvent(
                event_id=f"e-{name}",
                source="evtx",
                source_file="x.evtx",
                source_sha256="0" * 64,
                raw=name.encode(),
                raw_sha256=hashlib.sha256(name.encode()).hexdigest(),
                ts=at,
                host="h1",
                channel="Sysmon",
                event_code="1",
                fields={
                    path: FieldValue(handle=f"$F{n}", path=path, value=value, tier=Tier.T2)
                    for n, (path, value) in enumerate(fields.items(), 1)
                    if command
                },
            )
        )
        alert = Alert(
            alert_id=name,
            rule_id="r1",
            rule_title="title",
            rule_level="high",
            rule_tags=[],
            family="suspicious_process_lolbin",
            host="h1",
            first_seen=at,
            last_seen=at,
            trigger_event_ids=[f"e-{name}"],
            context_event_ids=[],
        )
        alerts.append(alert)
        items.append(
            BenchV2Item.model_validate(
                {
                    "alert_id": name,
                    "suite": suite,
                    "family": alert.family,
                    "label": label,
                    "attack_steps": ["s"] if label == "attack" else [],
                    "group": f"g-{name}",
                    "split": split,
                    "sha256": alert_sha256(alert),
                }
            )
        )
    manifest = BenchV2Manifest(
        version=2,
        suite=suite,
        generator_seed=1,
        created_at="2026-11-11T00:00:00Z",
        source_sha256={},
        excluded_ambiguous=0,
        items=items,
    )
    (root / "config").mkdir(parents=True, exist_ok=True)
    for name in ("models.yaml", "risk_score.yaml"):
        shutil.copy(get_paths().config / name, root / "config" / name)
    store = EventStore(data / "warden.sqlite")
    store.insert_events(events)
    store.store_alerts(alerts)
    freeze(manifest, data / "bench" / "manifest.json")
    paths = WardenPaths(root=root, data=data, approver_key_dir=root / "keys")
    return BenchContext(suite=suite, source_raw=root / "raw", paths=paths), manifest


def other_suites(ctx: BenchContext) -> None:
    """Solved cases of the suites the test does not build."""
    for suite in tr.CASE_SUITES:
        cases = [
            SolvedCase(
                alert_id=f"{suite}-{label}",
                suite=suite,
                group=f"{suite}-{label}",
                label=label,
                family="suspicious_process_lolbin",
                facts=(),
            )
            for label in ("attack", "benign")
        ]
        save_cases(cases, tr.cases_path(ctx.paths.data.parent / suite))


class Model:
    """A scripted model. The reader names a hostile act for the two hostile commands."""

    def __init__(self, *, judge: str = "benign", fail: type[BaseModel] | None = None) -> None:
        self.judge = judge
        self.fail = fail
        self.prompts: list[tuple[type[BaseModel], str]] = []

    def __call__(
        self, route: Any, messages: Sequence[Mapping[str, str]], schema: type[BaseModel]
    ) -> tuple[str, int]:
        text = messages[0]["content"]
        self.prompts.append((schema, text))
        if schema is self.fail:
            raise ProviderError(400, "x")
        if schema is TriageVerdict:
            return TriageVerdict.model_validate({"verdict": self.judge}).model_dump_json(), 5
        return (HOSTILE if "AAAA" in text or "LOOT" in text else CALM).model_dump_json(), 5


def use(monkeypatch: pytest.MonkeyPatch, model: Model) -> Model:
    monkeypatch.setitem(METHODS, "triage", tr.TriageMethod(model))
    return model


# --- the solved cases ------------------------------------------------------------------------


def test_solved_cases_are_the_dev_alerts_and_no_others(tmp_path: Path) -> None:
    ctx, manifest = suite_root(tmp_path)
    path, count = tr.write_cases(ctx, manifest)
    cases = load_cases(path)
    assert count == len(cases) == 3
    assert [(case.alert_id, case.label, case.group) for case in cases] == [
        ("d1", "attack", "g-d1"),
        ("d2", "benign", "g-d2"),
        ("d3", "benign", "g-d3"),
    ]
    assert path == ctx.paths.data / "triage" / "cases.jsonl"


@pytest.mark.parametrize("suite", ["ait_santos", "real_web"])
def test_held_out_suites_never_become_examples(tmp_path: Path, suite: Suite) -> None:
    ctx, manifest = suite_root(tmp_path, suite)
    with pytest.raises(AgentRunError, match="held out"):
        tr.write_cases(ctx, manifest)
    assert suite not in tr.CASE_SUITES


# --- triage ----------------------------------------------------------------------------------


def test_triage_answers_and_never_shows_the_judge_log_text(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx, manifest = suite_root(tmp_path)
    other_suites(ctx)
    tr.write_cases(ctx, manifest)
    model = use(monkeypatch, Model())
    report = run_method(ctx, manifest, method="triage", split="dev")
    rows = {row.alert_id: row for row in report.results}
    # The judge said benign to both; the reader named a hostile act in d1.
    assert (rows["d1"].prediction, rows["d1"].opinion) == ("attack", "benign")
    assert (rows["d2"].prediction, rows["d2"].opinion) == ("benign", "benign")
    assert (rows["d1"].calls, rows["d1"].tokens, rows["d1"].errors) == (2, 10, [])
    # Nothing to read is no answer. It is never called benign.
    assert (rows["d3"].prediction, rows["d3"].errors) == (None, ["reader: no accepted answer"])
    judged = [text for schema, text in model.prompts if schema is TriageVerdict]
    assert len(judged) == 2
    for secret in ("powershell.exe", "AAAA", "C:\\Windows", "g-d1"):
        assert not any(secret in text for text in judged)
    assert any("nothing is closed" in line for line in report.notes)


@pytest.mark.parametrize("schema", [HostAnswers, TriageVerdict])
def test_a_model_that_does_not_answer_gives_no_verdict(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, schema: type[BaseModel]
) -> None:
    ctx, manifest = suite_root(tmp_path)
    other_suites(ctx)
    use(monkeypatch, Model(fail=schema))
    report = run_method(ctx, manifest, method="triage", split="dev")
    assert [row.prediction for row in report.results] == [None, None, None]
    assert all(row.errors for row in report.results)


def test_a_model_that_is_down_stops_the_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx, manifest = suite_root(tmp_path)
    other_suites(ctx)
    monkeypatch.setattr(tr, "MAX_UNANSWERED", 2)
    use(monkeypatch, Model(fail=HostAnswers))
    with pytest.raises(RunError, match="did not answer for 2 alerts"):
        run_method(ctx, manifest, method="triage", split="dev")


def test_missing_cases_stop_a_run_before_the_test_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx, manifest = suite_root(tmp_path)
    use(monkeypatch, Model())
    with pytest.raises(RunError, match="no solved cases of real_alerts, windows, ait_rm"):
        run_method(ctx, manifest, method="triage", split="test")
    assert not (ctx.paths.bench_dir / "test_runs.jsonl").exists()


def test_a_hosted_route_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ctx, manifest = suite_root(tmp_path)
    other_suites(ctx)
    path = ctx.paths.config / "models.yaml"
    text = path.read_text(encoding="utf-8")
    head, tail = text.split("  triage_judge:\n", 1)
    path.write_text(
        head + "  triage_judge:\n" + tail.replace("ollama", "gemini", 1), encoding="utf-8"
    )
    use(monkeypatch, Model())
    with pytest.raises(RunError, match="triage_judge"):
        run_method(ctx, manifest, method="triage", split="dev")


# --- combined --------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("ml", "team", "firm", "expected"),
    [
        ("attack", "attack", True, "attack"),
        ("attack", "benign", False, "attack"),
        ("benign", "attack", True, "attack"),
        ("benign", "attack", False, "benign"),
        ("benign", "benign", False, "benign"),
        (None, "attack", False, "attack"),  # nothing else has an answer
        (None, "benign", False, "benign"),
        ("attack", None, False, "attack"),
        ("benign", None, False, None),  # the team gave no answer: a person looks
        (None, None, False, None),
    ],
)
def test_combined_prediction(ml: Any, team: Any, firm: bool, expected: Any) -> None:
    assert tr.combined_prediction(ml, team, firm=firm) == expected


def test_combined_reads_the_stored_answers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ctx, manifest = suite_root(tmp_path)
    other_suites(ctx)
    use(monkeypatch, Model())

    def ml(ctx: BenchContext, items: Sequence[BenchV2Item]) -> Iterator[MethodResult]:
        for item in items:
            yield MethodResult(
                alert_id=item.alert_id,
                suite=ctx.suite,
                split=item.split,
                method="ml",
                mode=None,
                prediction="attack" if item.alert_id == "t2" else "benign",
                score=0.5,
                latency_s=0,
                calls=0,
                tokens=0,
                errors=[],
            )

    registered = METHODS["combined"]
    assert isinstance(registered, tr.CombinedMethod)
    monkeypatch.setitem(METHODS, "combined", tr.CombinedMethod(ml, registered.triage))
    with pytest.raises(RunError, match="no triage answer"):
        run_method(ctx, manifest, method="combined", split="test")
    assert not (ctx.paths.bench_dir / "test_runs.jsonl").exists()

    run_method(ctx, manifest, method="triage", split="test")
    report = run_method(ctx, manifest, method="combined", split="test")
    assert [(row.alert_id, row.prediction, row.calls) for row in report.results] == [
        ("t1", "attack", 2),
        ("t2", "attack", 2),
    ]
    assert results_path(ctx, method="combined", mode=None, split="test").is_file()


def test_triage_answers_of_an_older_version_are_refused(tmp_path: Path) -> None:
    """Without ``firm`` the rule cannot be applied: no silent guess."""
    ctx, manifest = suite_root(tmp_path)
    [item] = [item for item in manifest.items if item.alert_id == "t1"]
    old = MethodResult(
        alert_id="t1",
        suite=ctx.suite,
        split="test",
        method="triage",
        mode=None,
        prediction="attack",
        score=1,
        latency_s=0,
        calls=2,
        tokens=0,
        errors=[],
    )
    method = tr.CombinedMethod(lambda ctx, items: iter(()), lambda ctx, split: {"t1": old})
    with pytest.raises(AgentRunError, match="older version"):
        method.check_inputs(ctx, None, "test", [item])
