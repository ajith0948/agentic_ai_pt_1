"""Own-environment shadow run (TASKS V1.8, FR-RWD-07)."""

from __future__ import annotations

import csv
import gzip
import json
import os
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from pydantic import BaseModel
from test_bench_train import _real_alerts, _train, _train_portable, _windows
from typer.testing import CliRunner

from warden.agents import web_team
from warden.agents.case_memory import save_cases
from warden.cli import app
from warden.detection.risk_score import RiskConfigError, load_weights
from warden.eval import shadow
from warden.eval.bench_v2.triage_runs import CASE_SUITES, cases_path
from warden.eval.shadow import (
    SHEET_COLUMNS,
    ShadowError,
    learn_shadow,
    neutralise,
    run_shadow,
    score_shadow,
    stratified_sample,
)
from warden.ingest.event_store import EventStore
from warden.llm.router import ProviderError
from warden.ml import alert_model as am
from warden.models.alerts import Alert
from warden.models.facts import AlertFacts
from warden.models.triage import HostAnswers, SolvedCase, TriageVerdict
from warden.models.web_reading import WebAnswers
from warden.models.web_request import WebRequest
from warden.paths import get_paths
from warden.web import value_model
from warden.web.hard_signs import HardSigns
from warden.web.installed import model_dir, signal_set

SECRET = "zz-raw-marker"


def _auth_log(path: Path, *, buckets: int = 4, host: str = "web01") -> None:
    """Per bucket: 12 failed logins and a success, which gives a medium and a high alert."""
    lines = []
    for bucket in range(buckets):
        start = datetime(2026, 3, 1, 10, 0, 1) + timedelta(minutes=20 * bucket)
        for i in range(12):
            ts = (start + timedelta(seconds=i)).strftime("%b %d %H:%M:%S")
            lines.append(
                f"{ts} {host} sshd[1]: Failed password for {SECRET} from 203.0.113.9 port 1 ssh2"
            )
        ts = (start + timedelta(seconds=30)).strftime("%b %d %H:%M:%S")
        lines.append(
            f"{ts} {host} sshd[1]: Accepted password for {SECRET} from 203.0.113.9 port 1 ssh2"
        )
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    stamp = datetime(2025, 6, 1, tzinfo=UTC).timestamp()
    os.utime(path, (stamp, stamp))


@pytest.fixture
def logs(tmp_path: Path) -> Path:
    root = tmp_path / "logs"
    _auth_log(root / "auth.log")
    return root


def _rows(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8-sig", newline="") as handle:
        return list(csv.DictReader(handle))


def _filled(source: Path, target: Path, labels: list[str]) -> Path:
    rows = _rows(source)
    assert len(rows) == len(labels)
    for row, label in zip(rows, labels, strict=True):
        row["reviewer_label"] = label
    with target.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=SHEET_COLUMNS)
        writer.writeheader()
        writer.writerows(rows)
    return target


def _files(root: Path) -> set[Path]:
    return {p for p in root.rglob("*") if p.is_file()}


# --- run ------------------------------------------------------------------------------------


def test_run_writes_a_stratified_sheet_inside_the_run_directory(
    tmp_data_dir: Path, tmp_path: Path, logs: Path
) -> None:
    before = _files(tmp_path)
    report = run_shadow(logs, sample=4, seed=0)

    run_dir = tmp_data_dir.resolve() / "shadow" / report.run_id
    assert report.run_dir == run_dir
    assert report.sheet_path == run_dir / "review_sheet.csv"
    assert all(path.is_relative_to(run_dir) for path in _files(tmp_path) - before)
    assert get_paths().data == tmp_data_dir.resolve()
    assert "WARDEN_DATA_DIR" in os.environ

    rows = _rows(report.sheet_path)
    assert list(rows[0]) == list(SHEET_COLUMNS)
    assert len(rows) == 4
    assert {row["level"] for row in rows} == set(report.alerts_by_level) >= {"medium", "high"}
    assert [row["alert_id"] for row in rows] == report.sampled_ids
    assert all(row["reviewer_label"] == "" and row["note"] == "" for row in rows)
    assert SECRET not in report.sheet_path.read_text(encoding="utf-8-sig")
    assert "203.0.113.9" not in report.sheet_path.read_text(encoding="utf-8-sig")
    assert "src_ip" in rows[0]["summary"]
    assert any("modification date" in note and "2025" in note for note in report.notes)
    assert rows[0]["first_seen"].startswith("2025-")


def test_run_is_deterministic_for_a_seed(tmp_data_dir: Path, logs: Path) -> None:
    first = run_shadow(logs, sample=3, seed=7)
    second = run_shadow(logs, sample=3, seed=7)
    assert first.run_id != second.run_id
    assert first.sampled_ids == second.sampled_ids


def test_unknown_and_unreadable_files_are_listed(tmp_data_dir: Path, logs: Path) -> None:
    (logs / "notes.txt").write_text("hello", encoding="utf-8")
    (logs / "broken.evtx").write_bytes(b"")
    (logs / "web").mkdir()
    line = '203.0.113.5 - - [03/Oct/2026:12:00:01 +0000] "GET / HTTP/1.1" 200 1 "-" "x"\n'
    (logs / "web" / "access.log.2.gz").write_bytes(gzip.compress(line.encode()))
    files = {f.name: f for f in run_shadow(logs).files}
    assert files["notes.txt"].status == "skipped"
    assert files["broken.evtx"].status == "failed"
    assert files["web/access.log.2.gz"].status == "loaded"
    assert files["web/access.log.2.gz"].records == 1
    assert files["auth.log"].records == 52


def test_links_leading_outside_the_logs_directory_are_not_followed(
    tmp_data_dir: Path, tmp_path: Path, logs: Path
) -> None:
    outside = tmp_path / "outside"
    _auth_log(outside / "auth.log", host="elsewhere")
    link = logs / "linked"
    if sys.platform == "win32":
        import _winapi

        _winapi.CreateJunction(str(outside), str(link))
    else:
        link.symlink_to(outside, target_is_directory=True)
    report = run_shadow(logs)
    files = {f.name: f for f in report.files}
    assert files["linked"].status == "skipped"
    assert "outside" in str(files["linked"].reason)
    assert report.events == 52


def test_run_refuses_a_bad_input(tmp_data_dir: Path, tmp_path: Path, logs: Path) -> None:
    with pytest.raises(ShadowError):
        run_shadow(tmp_path / "missing")
    with pytest.raises(ShadowError):
        run_shadow(logs, sample=0)
    tmp_data_dir.mkdir(exist_ok=True)
    with pytest.raises(ShadowError):
        run_shadow(tmp_path)  # holds the shadow root, so a run would read its own output


@pytest.mark.parametrize("value", ["=1+1", "+1", "-1", "@SUM(A1)", "\tx", "\rx"])
def test_formula_cells_are_neutralised(value: str) -> None:
    assert neutralise(value) == "'" + value
    assert neutralise("host-1") == "host-1"


def test_a_formula_host_name_is_neutralised_in_the_sheet(
    tmp_data_dir: Path, tmp_path: Path
) -> None:
    root = tmp_path / "logs"
    _auth_log(root / "auth.log", buckets=1, host="=cmd|calc")
    rows = _rows(run_shadow(root).sheet_path)
    assert {row["host"] for row in rows} == {"'=cmd|calc"}


def test_the_sheet_has_the_rule_risk_from_all_alerts_not_only_the_sample(
    tmp_data_dir: Path, tmp_path: Path
) -> None:
    root = tmp_path / "logs"
    _auth_log(root / "auth.log", buckets=1)  # four rules, two tactics, one host
    assert SHEET_COLUMNS[SHEET_COLUMNS.index("level") + 1] == "risk"
    full = {row["level"]: row["risk"] for row in _rows(run_shadow(root).sheet_path)}
    # level weight + 0.10 for each of three other rules + 0.10 for the second tactic, at most 1
    assert full == {"informational": "0.45", "low": "0.60", "medium": "0.85", "high": "1.00"}
    [row] = _rows(run_shadow(root, sample=1).sheet_path)
    assert row["risk"] == full[row["level"]]


def test_a_bad_risk_config_stops_the_run(
    tmp_data_dir: Path, logs: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(path: Path) -> None:
        raise RiskConfigError("cannot load risk_score.yaml")

    monkeypatch.setattr("warden.eval.shadow.load_weights", broken)
    with pytest.raises(RiskConfigError):
        run_shadow(logs)
    result = CliRunner().invoke(app, ["shadow", "run", "--logs", str(logs)])
    assert result.exit_code == 1
    assert "risk_score.yaml" in result.output


# --- sampling -------------------------------------------------------------------------------


def _alert(index: int, level: str) -> Alert:
    ts = datetime(2026, 1, 1, tzinfo=UTC) + timedelta(minutes=index)
    return Alert.model_validate(
        {
            "alert_id": f"{level}-{index:03d}",
            "rule_id": "r",
            "rule_title": "t",
            "rule_level": level,
            "rule_tags": [],
            "family": "f",
            "host": "h",
            "first_seen": ts,
            "last_seen": ts,
            "trigger_event_ids": [],
            "context_event_ids": [],
        }
    )


def test_a_rare_level_is_never_dropped() -> None:
    alerts = [_alert(i, "low") for i in range(500)]
    alerts += [_alert(1, "critical"), _alert(2, "high")]
    picked = stratified_sample(alerts, sample=10, seed=3)
    assert len(picked) == 10
    assert {a.rule_level for a in picked} == {"low", "high", "critical"}
    assert picked == stratified_sample(list(reversed(alerts)), sample=10, seed=3)
    assert picked != stratified_sample(alerts, sample=10, seed=4)
    assert len(stratified_sample(alerts, sample=1000, seed=0)) == 502
    assert [a.rule_level for a in stratified_sample(alerts, sample=1, seed=0)] == ["critical"]


# --- score ----------------------------------------------------------------------------------


def test_identical_sheets_give_kappa_one_and_unsure_rows_are_ignored(
    tmp_data_dir: Path, tmp_path: Path, logs: Path
) -> None:
    report = run_shadow(logs, sample=4)
    labels = ["attack", "benign", "attack", "unsure"]
    a = _filled(report.sheet_path, tmp_path / "a.csv", labels)
    score = score_shadow(report.run_id, a, a)
    assert (score.kappa, score.kappa_reason) == (1.0, None)
    assert (score.n_rows, score.n_unsure, score.n_compared, score.n_agreed) == (4, 1, 3, 3)
    [rules] = score.accuracy
    assert (rules.method, rules.n, rules.correct) == ("rules", 3, 2)

    b = _filled(report.sheet_path, tmp_path / "b.csv", ["benign", "benign", "unsure", "attack"])
    score = score_shadow(report.run_id, a, b)
    assert (score.n_unsure, score.n_compared, score.n_agreed) == (2, 2, 1)
    assert (score.accuracy[0].n, score.accuracy[0].accuracy) == (1, 0.0)


@pytest.mark.parametrize(
    ("first", "second"),
    [("attack", "attack"), ("attack", "benign"), ("unsure", "unsure")],
)
def test_kappa_is_undefined_with_one_label_each(
    tmp_data_dir: Path, tmp_path: Path, logs: Path, first: str, second: str
) -> None:
    report = run_shadow(logs, sample=3)
    a = _filled(report.sheet_path, tmp_path / "a.csv", [first] * 3)
    b = _filled(report.sheet_path, tmp_path / "b.csv", [second] * 3)
    score = score_shadow(report.run_id, a, b)
    assert score.kappa is None
    assert score.kappa_reason


def test_score_rejects_bad_sheets(tmp_data_dir: Path, tmp_path: Path, logs: Path) -> None:
    report = run_shadow(logs, sample=3)
    good = _filled(report.sheet_path, tmp_path / "good.csv", ["attack", "benign", "attack"])
    lines = good.read_text(encoding="utf-8").splitlines(keepends=True)
    bad = {
        "missing row": "".join(lines[:-1]),
        "duplicate row": "".join([*lines, lines[-1]]),
        "foreign id": "".join(lines).replace(report.sampled_ids[0], "f" * 32),
        "bad label": "".join(lines).replace("benign", "maybe"),
        "blank label": "".join(lines).replace("benign", ""),
        "no columns": "a,b\n1,2\n",
    }
    for name, text in bad.items():
        path = tmp_path / "bad.csv"
        path.write_text(text, encoding="utf-8")
        with pytest.raises(ShadowError) as caught:
            score_shadow(report.run_id, good, path)
        assert str(caught.value), name


@pytest.mark.parametrize(
    "run_id", ["", ".", "..", "../x", "a/b", "a\\b", "C:\\x", "/etc", "a..b", "x\n"]
)
def test_score_rejects_an_unsafe_run_id(tmp_data_dir: Path, tmp_path: Path, run_id: str) -> None:
    with pytest.raises(ShadowError, match="run id"):
        score_shadow(run_id, tmp_path / "a.csv", tmp_path / "b.csv")


def test_cli_run_and_score(tmp_data_dir: Path, tmp_path: Path, logs: Path) -> None:
    runner = CliRunner()
    result = runner.invoke(app, ["shadow", "run", "--logs", str(logs), "--sample", "3"])
    assert result.exit_code == 0, result.output
    [run_dir] = (tmp_data_dir / "shadow").iterdir()
    sheet = _filled(run_dir / "review_sheet.csv", tmp_path / "a.csv", ["attack"] * 3)
    result = runner.invoke(
        app, ["shadow", "score", "--run", run_dir.name, "--a", str(sheet), "--b", str(sheet)]
    )
    assert result.exit_code == 0, result.output
    assert "kappa: undefined" in result.output
    result = runner.invoke(
        app, ["shadow", "score", "--run", "../x", "--a", str(sheet), "--b", str(sheet)]
    )
    assert result.exit_code == 1


# --- the ml and facts columns ----------------------------------------------------------------

AGENT = "zz-agent-marker"


def _access_log(path: Path) -> None:
    lines = []
    for i, uri in enumerate(("/admin/x", "/shop?id=1+union+select+1,2", "/a/../../etc/passwd")):
        for agent in ("sqlmap/1.7", AGENT):
            lines.append(
                f"203.0.113.5 - - [03/Oct/2026:12:0{i}:01 +0000] "
                f'"GET {uri} HTTP/1.1" 500 1 "-" "{agent}"'
            )
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")


@pytest.fixture
def web_logs(tmp_path: Path) -> Path:
    root = tmp_path / "weblogs"
    _access_log(root / "access.log")
    _auth_log(root / "auth.log", buckets=1)
    return root


def _portable(data: Path) -> Path:
    root, _ = _real_alerts(data.resolve())
    _train_portable()
    return root


def _snapshot(root: Path) -> dict[str, tuple[int, int]]:
    return {
        p.relative_to(root).as_posix(): (p.stat().st_size, p.stat().st_mtime_ns)
        for p in _files(root)
    }


def test_the_sheet_has_ml_and_facts_columns(tmp_data_dir: Path, logs: Path) -> None:
    assert SHEET_COLUMNS.index("ml") == SHEET_COLUMNS.index("risk") + 1
    assert "facts" in SHEET_COLUMNS
    report = run_shadow(logs)  # nothing is trained: no probability, and no guess either
    rows = _rows(report.sheet_path)
    assert {row["ml"] for row in rows} == {"n/a"}
    assert all("auth.session=ssh" in row["facts"] for row in rows)
    assert report.ml == {}
    assert any("ML" in note for note in report.notes)


def test_web_alerts_get_a_probability_from_the_portable_model(
    tmp_data_dir: Path, web_logs: Path
) -> None:
    root = _portable(tmp_data_dir)
    before = _snapshot(root)
    report = run_shadow(web_logs)
    rows = _rows(report.sheet_path)
    web = [row for row in rows if "web." in row["facts"]]
    other = [row for row in rows if "web." not in row["facts"]]
    assert web
    assert other
    threshold = am.load_chosen_model(root, variant="portable")[1].decision_threshold
    for row in web:
        found = report.ml[row["alert_id"]]
        assert found.attack is (found.probability >= threshold)
        assert row["ml"] == f"{found.probability:.2f} {'attack' if found.attack else 'benign'}"
    # the portable model has nothing to read on a login alert, so it says nothing
    assert {row["ml"] for row in other} == {"n/a"}
    assert set(report.ml) == {row["alert_id"] for row in web}
    text = report.sheet_path.read_text(encoding="utf-8-sig")
    for marker in (AGENT, "passwd", SECRET):
        assert marker not in text
    assert _snapshot(root) == before
    assert get_paths().data == tmp_data_dir.resolve()


def test_an_evtx_alert_gets_the_windows_model(tmp_data_dir: Path) -> None:
    root, items = _windows(tmp_data_dir.resolve())
    for kind in ("logreg", "hgb"):
        code, output = _train("--suite", "windows", "--kind", kind)
        assert code == 0, output
    store = EventStore(root / "warden.sqlite")
    alerts = [a for i in items[:4] if (a := store.get_alert(i.alert_id)) is not None]
    weights = load_weights(get_paths().config / "risk_score.yaml")
    found = shadow.assess(alerts, alerts, store, weights, shadow.model_roots_of())
    assert set(found.ml) == {a.alert_id for a in alerts}
    model, _ = am.load_chosen_model(root)
    assert {m.model_version for m in found.ml.values()} == {model.model_version}
    assert all(found.facts[a.alert_id].startswith("process.") for a in alerts)


def test_a_damaged_model_leaves_the_column_empty(tmp_data_dir: Path, web_logs: Path) -> None:
    root = _portable(tmp_data_dir)
    for path in (root / "ml").glob("alert_model_*portable.joblib"):
        path.write_bytes(b"broken")
    report = run_shadow(web_logs)
    assert {row["ml"] for row in _rows(report.sheet_path)} == {"n/a"}
    assert report.ml == {}
    assert any("could not be used" in note for note in report.notes)


def test_facts_that_cannot_be_built_do_not_stop_the_run(
    tmp_data_dir: Path, logs: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*args: object, **kwargs: object) -> AlertFacts:
        raise ValueError(SECRET)

    monkeypatch.setattr("warden.ml.training_data.build_alert_facts", broken)
    report = run_shadow(logs)
    rows = _rows(report.sheet_path)
    assert {(row["ml"], row["facts"]) for row in rows} == {("n/a", "n/a")}
    assert SECRET not in "\n".join(report.notes)


def test_score_gives_ml_accuracy_on_the_rows_it_judged(
    tmp_data_dir: Path, tmp_path: Path, web_logs: Path
) -> None:
    _portable(tmp_data_dir)
    report = run_shadow(web_logs)
    labels = ["attack"] * len(report.sampled_ids)
    sheet = _filled(report.sheet_path, tmp_path / "a.csv", labels)
    score = score_shadow(report.run_id, sheet, sheet)
    by_method = {row.method: row for row in score.accuracy}
    assert set(by_method) == {"rules", "ml"}
    assert by_method["ml"].n == len(report.ml) < by_method["rules"].n
    assert by_method["ml"].correct == sum(m.attack for m in report.ml.values())


def test_a_report_without_ml_can_still_be_scored(
    tmp_data_dir: Path, tmp_path: Path, logs: Path
) -> None:
    report = run_shadow(logs, sample=3)
    path = report.run_dir / "shadow_report.json"
    old = json.loads(path.read_text(encoding="utf-8"))
    del old["ml"]
    path.write_text(json.dumps(old), encoding="utf-8")
    sheet = _filled(report.sheet_path, tmp_path / "a.csv", ["attack"] * 3)
    assert [r.method for r in score_shadow(report.run_id, sheet, sheet).accuracy] == ["rules"]


# --- the triage team on own logs (--agents) --------------------------------------------------


def _solved_cases(data: Path) -> None:
    for suite in CASE_SUITES:
        cases = [
            SolvedCase(
                alert_id=f"{suite}-{label}",
                suite=suite,
                group=label,
                label=label,
                family="web_attack",
                facts=(),
            )
            for label in ("attack", "benign")
        ]
        save_cases(cases, cases_path(data.resolve() / "bench_v2" / suite))


class _Model:
    """Calls nothing hostile and judges ``verdict``; or fails."""

    def __init__(self, verdict: str = "benign", *, fail: bool = False) -> None:
        self.verdict, self.fail = verdict, fail
        self.asked: list[str] = []

    def __call__(self, route: Any, messages: Any, schema: type[BaseModel]) -> tuple[str, int]:
        self.asked.append(schema.__name__)
        if self.fail:
            raise ProviderError(400, SECRET)
        if schema is TriageVerdict:
            return json.dumps({"verdict": self.verdict}), 1
        calm = {
            "request_kind": "ordinary_application_call",
            "suspicious_text_role": "none_present",
            "asks_for_file_or_path_it_should_not": "no",
            "runs_code_or_command": "no",
            "query_structure_is_altered": "no",
            "fits_the_detector_claim": "no",
            "response_effect": "normal_answer",
            "verdict": "benign",
        }
        login = {
            "program_kind": "windows_component",
            "action_kind": "ordinary_operation",
            "location": "not_shown",
            "tool_used_for_unusual_purpose": "no",
            "downloads_or_runs_remote_content": "no",
            "hides_or_disguises_itself": "no",
            "ordinary_explanation": "likely",
            "verdict": "benign",
        }
        return json.dumps(login if schema is HostAnswers else calm), 1


def test_agents_write_their_guesses_apart_from_the_review_sheet(
    tmp_data_dir: Path, tmp_path: Path, web_logs: Path
) -> None:
    _solved_cases(tmp_data_dir)
    model = _Model()
    report = run_shadow(web_logs, agents=True, invoke=model)
    rows = {row["alert_id"]: row for row in _rows(report.run_dir / "guesses.csv")}
    assert set(rows) == set(report.sampled_ids) == set(report.guesses)
    assert "guess" not in _rows(report.sheet_path)[0]
    text = (report.run_dir / "guesses.csv").read_text(encoding="utf-8-sig")
    assert SECRET not in text
    assert AGENT not in text
    # Twelve failed logins are password guessing: code says so and no model is asked.
    guessed = [row for row in rows.values() if "password guessing" in row["why"]]
    assert guessed
    assert all(row["guess"] == "attack" for row in guessed)
    calm = [row for row in rows.values() if "judge: benign" in row["why"]]
    assert calm
    assert all(row["guess"] == "benign" for row in calm)
    assert model.asked.count("TriageVerdict") == len(calm)
    assert any("best guesses, not verdicts" in note for note in report.notes)
    assert any("Only the local language model" in note for note in report.notes)

    labels = [report.guesses[i].guess or "attack" for i in report.sampled_ids]
    sheet = _filled(report.sheet_path, tmp_path / "a.csv", [str(label) for label in labels])
    found = {row.method: row for row in score_shadow(report.run_id, sheet, sheet).accuracy}
    assert found["best guess"].accuracy == found["agents"].accuracy == 1


def test_a_failing_model_leaves_the_alert_to_a_person(tmp_data_dir: Path, web_logs: Path) -> None:
    _solved_cases(tmp_data_dir)
    report = run_shadow(web_logs, agents=True, invoke=_Model(fail=True))
    failed = [found for found in report.guesses.values() if "no answer" in found.why]
    assert failed
    assert all(found.team is None and found.guess is None for found in failed)
    assert SECRET not in (report.run_dir / "guesses.csv").read_text(encoding="utf-8-sig")
    text = (report.run_dir / "guesses.csv").read_text(encoding="utf-8-sig")
    assert "a person must look" in text


def test_agents_without_solved_cases_stop_before_any_log_is_read(
    tmp_data_dir: Path, web_logs: Path
) -> None:
    with pytest.raises(ShadowError, match="no solved cases"):
        run_shadow(web_logs, agents=True, invoke=_Model())
    assert not (tmp_data_dir / "shadow").exists()


def test_without_agents_no_model_is_called(tmp_data_dir: Path, web_logs: Path) -> None:
    model = _Model()
    report = run_shadow(web_logs, invoke=model)
    assert (model.asked, report.guesses) == ([], {})
    assert not (report.run_dir / "guesses.csv").exists()


# --- the web team on own logs (§17.13) --------------------------------------------------------


def _install_web_model() -> None:
    signals = signal_set()
    rows = []
    for i in range(60):
        for source in ("one", "two"):
            good = WebRequest(method="GET", url=f"/{source}/item?id={i}&note=hello+there")
            bad = WebRequest(method="GET", url=f"/{source}/item?id={i}'+or+{i}={i}--")
            rows.append(value_model.TrainingRequest(good, False, source, "a"))
            rows.append(value_model.TrainingRequest(bad, True, source, "b"))
    value_model.save(value_model.fit(value_model.prepare(signals, rows)), model_dir())


class _WebModel(_Model):
    """The web reader says ``word``; anything else answers as before."""

    def __init__(self, word: str) -> None:
        super().__init__()
        self.word = word

    def __call__(self, route: Any, messages: Any, schema: type[BaseModel]) -> tuple[str, int]:
        if schema is WebAnswers:
            self.asked.append(schema.__name__)
            words = {"payload": "normal_app_data", "kind": "none", "verdict": self.word}
            return json.dumps(words), 1
        return super().__call__(route, messages, schema)


def test_with_a_web_model_the_web_team_reads_web_alerts_and_learns_from_people(
    tmp_data_dir: Path, tmp_path: Path, web_logs: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _solved_cases(tmp_data_dir)
    _install_web_model()
    monkeypatch.setattr(web_team, "SURE_ATTACK", 99.0)  # the reader is asked about every request
    monkeypatch.setattr(web_team, "SURE_HARMLESS", -99.0)
    none = HardSigns(real_requests=1, real_sites=1, unusual_methods_seen=0, signs=())
    monkeypatch.setattr("warden.eval.shadow.hard_signs", lambda: none)
    first = _WebModel("attack")
    report = run_shadow(web_logs, agents=True, invoke=first)
    read = {i: found for i, found in report.guesses.items() if "worst value" in found.why}
    assert read
    assert "WebAnswers" in first.asked
    assert all(found.guess == "attack" for found in read.values())
    assert any("password guessing" in found.why for found in report.guesses.values())
    assert SECRET not in (report.run_dir / "guesses.csv").read_text(encoding="utf-8-sig")

    # A person says twice that this is harmless here: it is known from then on.
    sheet = _filled(report.sheet_path, tmp_path / "a.csv", ["benign"] * len(report.sampled_ids))
    kept, others = learn_shadow(report.run_id, sheet)
    assert kept >= len(read)
    assert kept + others == len(report.sampled_ids)
    with pytest.raises(ShadowError, match="kept before"):
        learn_shadow(report.run_id, sheet)
    again = run_shadow(web_logs, agents=True, invoke=first)
    learn_shadow(
        again.run_id,
        _filled(again.sheet_path, tmp_path / "b.csv", ["benign"] * len(again.sampled_ids)),
    )
    first.asked.clear()
    last = run_shadow(web_logs, agents=True, invoke=first)
    known = [found for found in last.guesses.values() if found.pattern is not None]
    assert first.asked == []
    assert all(found.guess == "benign" and "answered this pattern" in found.why for found in known)


def test_answers_on_any_alert_are_learned_but_never_on_password_guessing(
    tmp_data_dir: Path, tmp_path: Path, web_logs: Path
) -> None:
    _solved_cases(tmp_data_dir)  # no web model here: the triage team reads everything
    model = _Model("attack")
    for name in ("a.csv", "b.csv"):
        report = run_shadow(web_logs, agents=True, invoke=model)
        sheet = _filled(report.sheet_path, tmp_path / name, ["benign"] * len(report.sampled_ids))
        kept, others = learn_shadow(report.run_id, sheet)
        assert kept
        assert others
    model.asked.clear()
    last = run_shadow(web_logs, agents=True, invoke=model)
    assert model.asked == []
    counted = [found for found in last.guesses.values() if "password guessing" in found.why]
    assert counted
    assert all(found.guess == "attack" and found.pattern is None for found in counted)
    rest = [found for found in last.guesses.values() if found not in counted]
    assert all(found.guess == "benign" and "answered this pattern" in found.why for found in rest)


def test_a_damaged_web_model_stops_before_any_log_is_read(
    tmp_data_dir: Path, web_logs: Path
) -> None:
    _solved_cases(tmp_data_dir)
    _install_web_model()
    for path in model_dir().iterdir():
        path.write_bytes(path.read_bytes() + b"x")
    with pytest.raises(ShadowError, match="web layer"):
        run_shadow(web_logs, agents=True, invoke=_Model())
    assert not list((tmp_data_dir / "shadow").glob("*T*"))
