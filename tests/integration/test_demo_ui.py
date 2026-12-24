"""The results dashboard through the real console (ARCHITECTURE §12.8).

Runs ``src/warden/ui/app.py`` and the five page functions under Streamlit's ``AppTest`` over a small
``summary.json`` built here in ``tmp_path``; the real ``reports/`` and ``data/`` folders are never
read.
"""

from __future__ import annotations

import os
import re
import socket
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from streamlit.testing.v1 import AppTest

from warden.governance import triage_worker
from warden.ingest.event_store import EventStore
from warden.models.alerts import Alert
from warden.models.measured import (
    BenignLoad,
    Decisions,
    MeasuredResults,
    MethodEntry,
    ReferenceRow,
    ReviewResult,
    ScoreView,
    SplitResults,
    StepCoverage,
    SuiteResults,
)
from warden.models.metrics_v2 import BinaryReport
from warden.paths import WardenPaths, get_paths, reset_caches
from warden.ui import combined_view, components, results_data

APP = str(get_paths().root / "src" / "warden" / "ui" / "app.py")
LIVE_OVERVIEW_PAGE = str(get_paths().root / "src" / "warden" / "ui" / "pages" / "0_Overview.py")
_RUN_TIMEOUT = 60
PAGES = [
    ("render_overview", "Overview"),
    ("render_rule_detection", "Rule Detection"),
    ("render_multi_agent_investigation", "Multi-Agent Investigation"),
    ("render_ml_detection", "ML Detection"),
    ("render_combined_decision", "Combined Decision"),
]
NO_RESULTS = "No measured results yet"
DEV_LABEL = "Development numbers"
HEADLINE = "Headline: Production SOC alerts (real_alerts) - real-world data"
HOSTILE = '<script>alert("x")</script> [click](http://evil.test)'
WARNING = "real_alerts test ml: results for 3 of 40 alerts; the run is not finished"
LOOPBACK = {"127.0.0.1", "::1", "localhost"}


# --- a small measured result ------------------------------------------------------------------


def _view(
    f1: float | None,
    missed: float | None = 0.12,
    coverage: float = 0.75,
    accuracy: float | None = None,
) -> ScoreView:
    report = BinaryReport(
        n=40,
        decided=int(40 * coverage),
        coverage=coverage,
        tp=20,
        fp=4,
        fn=5,
        tn=11,
        accuracy=accuracy,
        balanced_accuracy=None,
        precision=None,
        recall=None,
        f1=f1,
        mcc=None,
        missed_attack_rate=missed,
    )
    bounds = None if f1 is None else (f1 - 0.05, f1 + 0.05)
    return ScoreView(report=report, intervals={"f1": bounds, "missed_attack_rate": None})


def _entry(method: str, mode: str | None = None, **values: Any) -> MethodEntry:
    fields: dict[str, Any] = {"status": "ok", "n_split": 40, "n_run": 40} | values
    return MethodEntry(method=method, mode=mode, **fields)


def _not_run(method: str, mode: str | None = None) -> MethodEntry:
    return MethodEntry(method=method, mode=mode, status="not run", n_split=40, n_run=0)


def _split(split: str, methods: dict[str, MethodEntry], **values: Any) -> SplitResults:
    fields: dict[str, Any] = {
        "alerts": 40,
        "attack": 25,
        "benign": 15,
        "unlabelled": 0,
        "groups": 8,
    } | values
    return SplitResults(split=split, is_dev=split == "dev", methods=methods, **fields)


def _real_alerts() -> SuiteResults:
    sampled = _entry(
        "agents",
        "informed",
        n_run=10,
        decided=_view(0.733),
        strict=_view(0.411, coverage=0.5),
        references=[
            ReferenceRow(
                name="always-attack",
                note="every alert called an attack",
                decided=_view(0.555),
                strict=_view(0.555),
            )
        ],
    )
    test = _split(
        "test",
        {
            "ml": _entry("ml", decided=_view(0.811), strict=_view(0.622, 0.24, accuracy=0.7)),
            "agents-blind": _not_run("agents", "blind"),
            "agents-informed": sampled,
            "hybrid": _not_run("hybrid"),
        },
        references=[
            ReferenceRow(
                name="always-attack",
                note="every alert called an attack",
                decided=_view(0.769),
                strict=_view(0.769),
            ),
            ReferenceRow(name="attack-type majority (dev)", note="fitted on dev"),
            ReferenceRow(
                name="published 16-LLM average",
                note="different split",
                tpr=0.7971,
                fpr=0.4413,
                f1=0.7092,
            ),
        ],
    )
    dev = _split("dev", {"ml": _entry("ml", decided=_view(0.999), strict=_view(0.998))})
    return SuiteResults(suite="real_alerts", real_world=True, status="ok", test=test, dev=dev)


def _log_split(split: str, methods: dict[str, MethodEntry], **values: Any) -> SplitResults:
    return _split(split, methods, attack=30, benign=0, unlabelled=10, **values)


def _results() -> MeasuredResults:
    step = StepCoverage(
        organisation="org Y",
        step=HOSTILE,
        labelled_lines=1234,
        covered=True,
        alerts=7,
        decisions={"ml": Decisions(escalated=4, closed=2, to_human=1)},
    )
    real_web = SuiteResults(
        suite="real_web",
        real_world=True,
        status="ok",
        test=_log_split(
            "test_real",
            {"ml": _entry("ml"), "hybrid-informed": _not_run("hybrid", "informed")},
            step_coverage=[step],
            benign_load={"ml": BenignLoad(raised=10, escalated=3, closed=6, to_human=1)},
        ),
        review=ReviewResult(
            status="reviewed",
            reason="both sheets are filled",
            method="hybrid-informed",
            sampled=60,
            left_out=12,
            escalated_agreed=24,
            escalated_attack=15,
            precision=0.625,
            closed_agreed=24,
            closed_attack=1,
        ),
    )
    windows = SuiteResults(
        suite="windows",
        real_world=False,
        status="ok",
        test=_split(
            "test",
            {
                "rule": _entry("rule", decided=_view(None), strict=_view(None)),
                "novelty": _not_run("novelty"),
            },
        ),
    )
    ait_rm = SuiteResults(
        suite="ait_rm",
        real_world=False,
        status="ok",
        dev=_log_split("dev", {"rule": _entry("rule")}),
    )
    ait_santos = SuiteResults(suite="ait_santos", real_world=False, status="not run")
    suites = [_real_alerts(), windows, real_web, ait_santos, ait_rm]
    return MeasuredResults(
        config_hash="abc",
        config_sha256={},
        suites={s.suite: s for s in suites},
        test_runs=[],
        warnings=[WARNING],
        ablations=[],
    )


# --- harness ----------------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def summary(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Where the dashboard looks in every test here. No file until a test writes one."""
    paths = WardenPaths(
        root=tmp_path / "root", data=tmp_path / "unused", approver_key_dir=tmp_path / "keys"
    )
    monkeypatch.setattr(results_data, "get_paths", lambda: paths)
    path = paths.final_reports / "bench_v2" / "summary.json"
    path.parent.mkdir(parents=True)
    return path


@pytest.fixture
def measured(summary: Path) -> None:
    summary.write_text(_results().model_dump_json(), encoding="utf-8", newline="\n")


@pytest.fixture(autouse=True)
def _reset_background_worker() -> Iterator[None]:
    """The live pages start the triage worker through a process-wide singleton behind
    ``st.cache_resource``; reset both around every test so no test inherits another's."""
    components._ensure_background_worker.clear()
    triage_worker.reset_worker_singleton_for_tests()
    yield
    components._ensure_background_worker.clear()
    triage_worker.reset_worker_singleton_for_tests()


def _run_app() -> AppTest:
    return AppTest.from_file(APP, default_timeout=_RUN_TIMEOUT).run()


def _page(name: str) -> AppTest:
    def script(page: str) -> None:
        from warden.ui import demo_view

        getattr(demo_view, page)()

    at = AppTest.from_function(script, args=(name,), default_timeout=_RUN_TIMEOUT).run()
    assert not at.exception
    return at


def _cells(block: Any) -> str:
    """Every table header and cell under ``block``."""
    parts = []
    for frame in block.dataframe:
        parts += list(frame.value.columns)
        parts += [str(cell) for row in frame.value.values.tolist() for cell in row]
    return "\n".join(parts)


def _prose(at: AppTest) -> str:
    """Everything shown outside the tables (the stylesheet aside)."""
    groups = (at.markdown, at.caption, at.title, at.subheader, at.info, at.warning, at.error)
    parts = [str(e.value) for group in groups for e in group]
    parts += [str(e.value) for e in at.code] + [str(e.label) for e in at.expander]
    parts += [f"{m.label} {m.value}" for m in at.metric]
    return "\n".join(p for p in parts if "<style>" not in p)


def _rows(frame: Any) -> list[list[str]]:
    return [[str(cell) for cell in row] for row in frame.value.values.tolist()]


# --- no results, or results that cannot be used -----------------------------------------------


def _assert_no_number(at: AppTest) -> None:
    assert len(at.dataframe) == 0
    assert len(at.metric) == 0
    assert not re.search(r"\d", _prose(at))


def test_with_no_file_the_app_says_so_and_shows_no_number() -> None:
    at = _run_app()

    assert not at.exception
    assert at.title[0].value == "Overview"
    assert [NO_RESULTS in i.value for i in at.info] == [True]
    _assert_no_number(at)


@pytest.mark.parametrize(("name", "title"), PAGES)
def test_with_no_file_every_page_says_so_and_shows_no_number(name: str, title: str) -> None:
    at = _page(name)

    assert at.title[0].value == title
    assert [NO_RESULTS in i.value for i in at.info] == [True]
    _assert_no_number(at)


@pytest.mark.parametrize(("name", "_title"), PAGES)
def test_a_broken_file_is_an_error_and_never_no_results(
    name: str, _title: str, summary: Path
) -> None:
    summary.write_text('{"config_hash": "SECRET-41"}', encoding="utf-8")

    at = _page(name)

    assert len(at.error) == 1
    assert "summary.json" in at.error[0].value
    assert NO_RESULTS not in _prose(at)
    assert "SECRET" not in _prose(at)
    _assert_no_number(at)


# --- measured results -------------------------------------------------------------------------


def test_the_overview_shows_the_real_world_headline_first_with_its_reference_rows(
    measured: None,
) -> None:
    at = _page("render_overview")

    assert at.subheader[0].value == HEADLINE
    rows = {row[0]: row for row in _rows(at.dataframe[0])}
    assert list(at.dataframe[0].value.columns)[:6] == [
        "Method",
        "Alerts",
        "Right out of all [95% interval]",
        "Coverage",  # before the scores: few answers must be seen beside a high score
        "F1 decided [95% interval]",
        "F1 strict [95% interval]",
    ]
    assert rows["Alert model"][1:6] == [
        "40 of 40",
        "0.700 [n/a]",
        "0.750",
        "0.811 [0.761, 0.861]",
        "0.622 [0.572, 0.672]",
    ]
    assert rows["Alert model"][6:8] == ["0.120 [n/a]", "0.240 [n/a]"]
    assert rows["Multi-agent (informed)"][1] == "10 of 40"
    assert rows["Multi-agent (blind)"][1:8] == ["not run"] * 7
    assert rows["Combined decision"][1:8] == ["not run"] * 7
    assert rows["always-attack"][4] == "0.769 [0.719, 0.819]"
    assert rows["always-attack, on the alerts of Multi-agent (informed)"][4].startswith("0.555")
    assert rows["attack-type majority (dev)"][2:6] == ["n/a"] * 4
    assert rows["published 16-LLM average"][2:5] == ["n/a", "n/a", "0.709 (different split)"]
    assert rows["published 16-LLM average"][5:8] == ["n/a"] * 3
    assert rows["published 16-LLM average"][8] == "different split"


@pytest.mark.parametrize(("name", "_title"), PAGES)
def test_every_page_shows_each_suite_and_says_which_are_real_world(
    name: str, _title: str, measured: None
) -> None:
    at = _page(name)

    headline = HEADLINE if name == "render_overview" else HEADLINE.removeprefix("Headline: ")
    assert [s.value for s in at.subheader] == [
        headline,
        "Windows event logs (windows) - not real-world data",
        "Web server logs (real_web) - real-world data",
        "AIT testbed logs, santos (ait_santos) - not real-world data",
        "AIT testbed logs, russellmitchell (ait_rm) - not real-world data",
    ]
    captions = " ".join(c.value for c in at.caption)
    assert "Test split: not run" in captions  # ait_santos
    assert "no test split" in captions  # ait_rm
    terms = _prose(at)
    for needle in (
        "only the alerts it answered",
        "sent to a person counts as wrong",
        "share of alerts it answered",
        "95% interval",
    ):
        assert needle in terms, needle
    assert [c.value for c in at.code] == [WARNING]


@pytest.mark.parametrize(
    ("name", "shown", "hidden"),
    [
        ("render_rule_detection", ["Rules"], ["Alert model", "Multi-agent", "Combined"]),
        ("render_multi_agent_investigation", ["Multi-agent (informed)"], ["Alert model", "Rules"]),
        ("render_ml_detection", ["Alert model", "Novelty model"], ["Multi-agent", "Rules"]),
        ("render_combined_decision", ["Combined decision"], ["Alert model", "Multi-agent"]),
    ],
)
def test_a_method_page_shows_its_own_methods_and_the_reference_rows(
    name: str, shown: list[str], hidden: list[str], measured: None
) -> None:
    at = _page(name)

    methods = []
    for frame in at.dataframe:
        columns = list(frame.value.columns)
        if "Method" in columns:
            methods += [str(cell) for cell in frame.value["Method"]]
    for wanted in shown:
        assert any(m.startswith(wanted) for m in methods), wanted
    for unwanted in hidden:
        assert not any(m.startswith(unwanted) for m in methods), unwanted
    first = [row[0] for row in _rows(at.dataframe[0])]  # real_alerts, test split
    assert {"always-attack", "attack-type majority (dev)", "published 16-LLM average"} <= set(first)


def test_newer_results_come_first_and_say_they_are_no_proof(measured: None, summary: Path) -> None:
    results = _results()
    suite = results.suites["real_alerts"]
    assert suite.test is not None
    methods = {
        **suite.test.methods,
        "triage": _entry("triage", decided=_view(0.9), strict=_view(0.9, accuracy=0.888)),
        "combined": _entry("combined", decided=_view(0.9), strict=_view(0.9, accuracy=0.877)),
    }
    test = suite.test.model_copy(update={"methods": methods})
    suites = {**results.suites, "real_alerts": suite.model_copy(update={"test": test})}
    newer = results.model_copy(update={"suites": suites})
    path = summary.parent.parent / "after_freeze" / "summary.json"
    path.parent.mkdir(parents=True)
    path.write_text(newer.model_dump_json(), encoding="utf-8")

    for page, name, value in (
        ("render_multi_agent_investigation", "Triage team (new)", "0.888"),
        ("render_combined_decision", "Best guess: ML + triage team (new)", "0.877"),
    ):
        at = _page(page)
        rows = {row[0]: row for row in _rows(at.dataframe[0])}
        assert rows[name][2].startswith(value)
        assert ["not an independent proof" in i.value for i in at.info] == [True]


def test_frozen_results_alone_carry_no_such_note(measured: None) -> None:
    assert not _page("render_overview").info


def test_not_run_and_undefined_are_never_zero(measured: None) -> None:
    rules = _page("render_rule_detection")
    by_table = [_rows(frame) for frame in rules.dataframe]
    assert by_table[0][0] == ["Rules", *["not run"] * 7, ""]  # no rule entry for real_alerts
    windows = next(rows for rows in by_table if rows[0][:2] == ["Rules", "40 of 40"])
    assert windows[0][4:6] == ["n/a", "n/a"]


def test_dev_numbers_are_labelled_and_stay_out_of_the_headline(measured: None) -> None:
    at = _page("render_overview")

    assert "0.999" not in _cells_of_first(at)
    dev = [e for e in at.expander if DEV_LABEL in e.label]
    assert len(dev) == len(at.expander) == 2  # real_alerts and ait_rm have a dev split here
    inside = "\n".join(_cells(e) for e in dev)
    assert inside.count("0.999") == _cells(at).count("0.999") == 1


def _cells_of_first(at: AppTest) -> str:
    return str(_rows(at.dataframe[0]))


def test_the_log_suites_show_counts_and_never_a_percentage_score(measured: None) -> None:
    at = _page("render_overview")

    counted = [f for f in at.dataframe if "Method" not in f.value.columns or "Escalated" in f.value]
    cells = [cell for frame in counted for row in _rows(frame) for cell in row]
    assert not [c for c in cells if "%" in c or re.search(r"\d\.\d", c)]
    assert "0.625" not in _cells(at)  # the review's precision is a score: counts only
    steps = next(f for f in at.dataframe if "Step" in f.value.columns)
    assert _rows(steps)[0] == [
        "org Y",
        HOSTILE,
        "1234",
        "yes",
        "7",
        "Alert model",
        "4",
        "2",
        "1",
        "0",
    ]
    assert _rows(steps)[1][5:] == ["Combined decision (informed)", *["not run"] * 4]
    load = next(f for f in at.dataframe if "Raised" in f.value.columns)
    assert _rows(load)[0] == ["Alert model", "10", "3", "6", "1", "0"]
    assert _rows(load)[1] == ["Combined decision (informed)", *["not run"] * 5]
    review = next(f for f in at.dataframe if "What" in f.value.columns)
    assert dict(_rows(review))["Of those escalated, an attack"] == "15"


def test_text_from_the_file_is_only_ever_table_or_code_text(measured: None) -> None:
    at = _page("render_overview")

    assert HOSTILE in _cells(at)
    for group in (at.markdown, at.caption, at.subheader, at.info, at.warning):
        for element in group:
            assert "evil.test" not in element.value
            assert WARNING not in element.value


def test_the_five_navigation_sections_keep_their_titles_and_url_paths() -> None:
    def script() -> None:
        import streamlit as st

        from warden.ui import demo_view

        # st.Page is only fully constructed inside a script run, so read it from one
        pages = demo_view.pages()
        st.session_state["titles"] = [p.title for p in pages]
        st.session_state["paths"] = [p.url_path for p in pages]

    at = AppTest.from_function(script, default_timeout=_RUN_TIMEOUT).run()

    assert not at.exception
    assert at.session_state["titles"] == [title for _, title in PAGES]
    paths = at.session_state["paths"]
    assert paths[0] == ""  # Streamlit serves the default page (Overview) at the root
    assert all(p.startswith("demo-") for p in paths[1:])  # never a live url path
    assert len(set(paths)) == 5


# --- isolation and the live pages -------------------------------------------------------------


def test_the_dashboard_touches_no_data_directory_worker_or_outside_connection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, measured: None
) -> None:
    ghost = tmp_path / "no_such_data_dir"
    monkeypatch.setenv("WARDEN_DATA_DIR", str(ghost))
    reset_caches()
    attempts: list[str] = []
    real_connect = socket.socket.connect
    real_getaddrinfo = socket.getaddrinfo
    real_create_connection = socket.create_connection

    def host_of(address: object) -> str:
        return str(address[0]) if isinstance(address, tuple) else str(address)

    def guarded_connect(self: socket.socket, address: object) -> None:
        if host_of(address) not in LOOPBACK:  # asyncio's own self-pipe uses loopback
            attempts.append(f"connect {address!r}")
            raise AssertionError("the dashboard opened an outside connection")
        return real_connect(self, address)  # type: ignore[arg-type]

    def guarded_getaddrinfo(host: object, *args: object, **kwargs: object) -> object:
        if str(host) not in LOOPBACK:
            attempts.append(f"resolve {host!r}")
            raise AssertionError("the dashboard resolved an outside host name")
        return real_getaddrinfo(host, *args, **kwargs)  # type: ignore[arg-type]

    def guarded_create_connection(address: object, *args: object, **kwargs: object) -> object:
        if host_of(address) not in LOOPBACK:
            attempts.append(f"create_connection {address!r}")
            raise AssertionError("the dashboard opened an outside connection")
        return real_create_connection(address, *args, **kwargs)  # type: ignore[arg-type]

    def no_worker(*_args: object, **_kwargs: object) -> None:
        attempts.append("worker")
        raise AssertionError("the dashboard reached the live worker")

    monkeypatch.setattr(socket.socket, "connect", guarded_connect)
    monkeypatch.setattr(socket, "getaddrinfo", guarded_getaddrinfo)
    monkeypatch.setattr(socket, "create_connection", guarded_create_connection)
    monkeypatch.setattr(components, "ensure_background_worker_started", no_worker)
    monkeypatch.setattr(triage_worker, "get_worker", no_worker)

    assert not _run_app().exception
    for name, _title in PAGES:
        _page(name)

    assert attempts == []
    assert not ghost.exists()
    assert os.environ["WARDEN_WORKER_ENABLED"] == "false"  # and nothing here switches it on


def _alert(alert_id: str) -> Alert:
    when = datetime(2026, 10, 1, 12, 0, tzinfo=UTC)
    return Alert(
        alert_id=alert_id,
        rule_id="WARDEN-CUSTOM-SSH-BRUTE-FORCE",
        rule_title="SSH brute force",
        rule_level="medium",
        rule_tags=["attack.credential-access"],
        family="auth_brute_force",
        host="LabSZ",
        first_seen=when,
        last_seen=when,
        trigger_event_ids=[],
        context_event_ids=[],
    )


def _snapshot(base: Path) -> dict[str, tuple[int, int]]:
    """Every file under ``base`` with its size and mtime -- a stat-only fingerprint."""
    return {
        str(path.relative_to(base)): (path.stat().st_size, path.stat().st_mtime_ns)
        for path in base.rglob("*")
        if path.is_file()
    }


def test_the_live_overview_page_still_shows_genuine_data_and_none_of_the_dashboard(
    tmp_data_dir: Path, measured: None
) -> None:
    paths = get_paths()
    EventStore(paths.warden_db).store_alerts([_alert("a" * 32), _alert("b" * 32)])
    expected = components.compute_overview(paths)

    at = AppTest.from_file(LIVE_OVERVIEW_PAGE, default_timeout=_RUN_TIMEOUT).run()

    assert not at.exception
    assert at.title[0].value == "Overview"
    metrics = {m.label: m.value for m in at.metric}
    assert metrics["Total cases"] == str(expected.total_alerts) == "2"
    text = _prose(at)
    for needle in (NO_RESULTS, DEV_LABEL, "Headline:", WARNING):
        assert needle not in text, needle


def test_rendering_the_dashboard_leaves_live_results_unchanged(
    tmp_data_dir: Path, measured: None
) -> None:
    paths = get_paths()
    EventStore(paths.warden_db).store_alerts([_alert("a" * 32)])
    overview_before = components.compute_overview(paths)
    combined_before = combined_view.compute_combined_results(paths)
    files_before = _snapshot(paths.data)

    assert not _run_app().exception
    for name, _title in PAGES:
        _page(name)

    assert _snapshot(paths.data) == files_before
    assert components.compute_overview(paths) == overview_before
    assert combined_view.compute_combined_results(paths) == combined_before
