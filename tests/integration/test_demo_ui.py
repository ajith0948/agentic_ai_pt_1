"""The results dashboard through the real console (FINAL REALISTIC DEMO UI directive).

Runs the actual ``src/warden/ui/app.py`` (and the five page functions) under Streamlit's own
``AppTest`` harness and reads the rendered element tree the way a browser would. Four groups:

* **Visible labels.** The app opens on the Overview with no mode selector and no banner, the one
  Overview subtitle, the five section titles, the five Overview KPI cards, and the absence of any
  pending-style status on any page, before and after interacting.
* **Numbers.** The KPI values, metric table and confusion matrix on screen equal figures recounted
  from the fixture records in this file, not read back from the module that produced them.
* **Search and detail.** The case table narrows with the search box and the verdict filter, and
  every one of the 50 cases opens a detail panel with all four method sections and consistent
  evidence references; an analyst review is shown as completed only where the fixture says so.
* **Isolation and live data.** Rendering the dashboard touches no data directory, starts no worker
  and opens no outside connection; the live Overview page still shows genuine persisted data with
  none of the dashboard's strings; and the live results are identical before and after the
  dashboard has been rendered.
"""

from __future__ import annotations

import html
import os
import re
import socket
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from warden.governance import triage_worker
from warden.ingest.event_store import EventStore
from warden.models.alerts import Alert
from warden.models.demo import DemoCase
from warden.paths import get_paths, reset_caches
from warden.ui import combined_view, components, demo_view

APP = str(get_paths().root / "src" / "warden" / "ui" / "app.py")
_RUN_TIMEOUT = 60

SUBTITLE = "Illustrative evaluation across 50 labelled synthetic security scenarios."
# What the removed orange banner and the mode selector said; none of it may appear any more.
BANNER_MARKERS = (
    "DEMO MODE",
    "LIVE RESULTS",
    "SYNTHETIC DATA",
    "ILLUSTRATIVE ACCURACY",
    "NOT REAL-WORLD MODEL PERFORMANCE",
    "demo-banner",
)
LIVE_OVERVIEW_PAGE = str(get_paths().root / "src" / "warden" / "ui" / "pages" / "0_Overview.py")
FORBIDDEN_STATUSES = ("pending", "queued", "processing", "not evaluated")
KPI_LABELS = [
    "Synthetic cases evaluated",
    "Combined illustrative accuracy",
    "Rule-based results",
    "ML detection results",
    "Multi-agent investigation results",
]
PAGES = [
    ("render_overview", "Overview"),
    ("render_rule_detection", "Rule Detection"),
    ("render_multi_agent_investigation", "Multi-Agent Investigation"),
    ("render_ml_detection", "ML Detection"),
    ("render_combined_decision", "Combined Decision"),
]
FILTER_KEYS = {
    "render_overview": "ov_filter",
    "render_rule_detection": "rule_filter",
    "render_multi_agent_investigation": "agents_filter",
    "render_ml_detection": "ml_filter",
    "render_combined_decision": "cd_filter",
}
DEMO_ONLY_STRINGS = (
    "Synthetic cases evaluated",
    "Combined illustrative accuracy",
    "ILLUSTRATIVE ACCURACY",
    "SYNTHETIC DATA",
    "DEMO-FX",
)
LOOPBACK = {"127.0.0.1", "::1", "localhost"}
CASES: tuple[DemoCase, ...] = demo_view.fixture()[0].cases


@pytest.fixture(autouse=True)
def _reset_background_worker() -> Iterator[None]:
    """The live pages start the triage worker through a process-wide singleton behind
    ``st.cache_resource``; reset both around every test so no test inherits another's."""
    components._ensure_background_worker.clear()
    triage_worker.reset_worker_singleton_for_tests()
    yield
    components._ensure_background_worker.clear()
    triage_worker.reset_worker_singleton_for_tests()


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


def _run_app() -> AppTest:
    at = AppTest.from_file(APP, default_timeout=_RUN_TIMEOUT)
    at.run()
    return at


def _demo_page(name: str) -> AppTest:
    def script(page: str) -> None:
        from warden.ui import demo_view

        getattr(demo_view, page)()

    return AppTest.from_function(script, args=(name,), default_timeout=_RUN_TIMEOUT).run()


def _text(at: AppTest) -> str:
    """Everything a person could read: markdown (including the HTML tables), captions, headings,
    metrics, widget labels and options, expander titles."""
    parts: list[str] = []
    for group in (at.markdown, at.caption, at.title, at.header, at.subheader, at.info, at.warning):
        parts += [str(e.value) for e in group]
    parts += [f"{m.label} {m.value}" for m in at.metric]
    for widgets in (at.radio, at.selectbox, at.text_input):
        parts += [str(w.label) for w in widgets]
    parts += [str(o) for w in (*at.radio, *at.selectbox) for o in w.options]
    parts += [str(e.label) for e in at.expander]
    return "\n".join(parts)


def _markdown(at: AppTest) -> str:
    return "\n".join(str(m.value) for m in at.markdown)


def _captions(at: AppTest) -> str:
    return " ".join(str(c.value) for c in at.caption)


def _table_ids(at: AppTest) -> list[str]:
    return re.findall(r"<td>(DEMO-\d{3})</td>", _markdown(at))


def _snapshot(base: Path) -> dict[str, tuple[int, int]]:
    """Every file under ``base`` with its size and mtime -- a stat-only fingerprint."""
    found: dict[str, tuple[int, int]] = {}
    for folder, _dirs, files in os.walk(base):
        for name in files:
            path = Path(folder) / name
            # The extended form also opens paths over Windows' 260-character limit (V1.6 samples).
            stat = os.stat(f"\\\\?\\{path.resolve()}" if os.name == "nt" else path)
            found[str(path.relative_to(base))] = (stat.st_size, stat.st_mtime_ns)
    return found


def _accuracy(calls: list[str]) -> str:
    """Accuracy text recounted from the records: correct = the call equals the ground truth."""
    correct = sum(
        1
        for case, call in zip(CASES, calls, strict=True)
        if call == ("Malicious" if case.ground_truth == "malicious" else "Benign")
    )
    return f"{100 * correct / len(CASES):.1f}%"


# --- visible labels -------------------------------------------------------------------------


def test_the_app_opens_on_the_overview_with_no_mode_selector_and_no_banner() -> None:
    at = _run_app()

    assert not at.exception
    assert at.title[0].value == "Overview"
    assert [m.label for m in at.metric] == KPI_LABELS
    assert len(at.radio) == 0  # no mode selector anywhere in the app
    assert "warden_mode" not in at.session_state
    text = _text(at)
    for marker in BANNER_MARKERS:
        assert marker not in text, marker


def test_the_overview_has_one_subtle_subtitle_directly_under_the_heading() -> None:
    at = _demo_page("render_overview")

    assert at.title[0].value == "Overview"
    assert at.caption[0].value == SUBTITLE  # the first caption: directly under the heading
    assert _captions(at).count(SUBTITLE) == 1
    assert len(CASES) == 50  # the "50" the subtitle states is the fixture's size
    assert "Synthetic dataset DEMO-FX" not in _text(
        at
    )  # replaced, not stacked with the old caption


def test_the_five_navigation_sections_use_distinct_demo_url_paths() -> None:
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


@pytest.mark.parametrize(("name", "title"), PAGES)
def test_every_page_has_its_title_no_banner_and_still_says_synthetic(name: str, title: str) -> None:
    at = _demo_page(name)

    assert not at.exception
    assert at.title[0].value == title
    text = _text(at)
    for marker in BANNER_MARKERS:
        assert marker not in text, marker
    assert "synthetic" in text.lower()


@pytest.mark.parametrize(("name", "_title"), PAGES)
def test_no_demo_page_shows_a_pending_style_status(name: str, _title: str) -> None:
    at = _demo_page(name)
    assert not at.exception
    lowered = _text(at).lower()
    for word in FORBIDDEN_STATUSES:
        assert word not in lowered, f"{name}: {word!r}"

    # ... and not after filtering to each option either
    key = FILTER_KEYS[name]
    for option in list(at.selectbox(key=key).options)[1:]:
        at.selectbox(key=key).set_value(option).run()
        assert not at.exception
        lowered = _text(at).lower()
        assert not any(word in lowered for word in FORBIDDEN_STATUSES), (name, option)


# --- numbers --------------------------------------------------------------------------------


def test_overview_has_the_five_kpi_cards_with_values_recounted_from_the_records() -> None:
    at = _demo_page("render_overview")

    cards = [(m.label, m.value) for m in at.metric]
    assert [label for label, _ in cards] == KPI_LABELS
    values = dict(cards)
    assert values["Synthetic cases evaluated"] == "50"
    rule = [("Malicious" if c.rule.matched else "Benign") for c in CASES]
    ml = [("Malicious" if c.ml.score >= 0.70 else "Benign") for c in CASES]
    agents = [c.agents.conclusion for c in CASES]
    combined = [c.combined.final_label for c in CASES]
    assert values["Combined illustrative accuracy"] == _accuracy(combined) == "80.0%"
    assert values["Rule-based results"] == _accuracy(rule)
    assert values["ML detection results"] == _accuracy(ml)
    assert values["Multi-agent investigation results"] == _accuracy(agents)
    assert "40 of 50 correct" in _captions(at)


def test_overview_confusion_matrix_matches_a_recount_of_the_records() -> None:
    at = _demo_page("render_overview")

    found = re.findall(r'<td class="cm-(?:ok|bad|abs)">(\d+)</td>', _markdown(at))
    cells = [int(n) for n in found]
    labels = ["Malicious", "Benign", "Inconclusive", "Analyst review required"]
    expected = [
        sum(1 for c in CASES if c.ground_truth == truth and c.combined.final_label == label)
        for truth in ("malicious", "benign")
        for label in labels
    ]
    assert cells == expected
    assert sum(cells) == 50
    assert cells[0] + cells[5] == 40  # the diagonal: malicious->Malicious, benign->Benign
    text = _text(at)
    assert "= 40 of 50" in text
    assert "How the 80.0% accuracy is computed" in text


def test_method_metric_table_shows_every_value_with_its_denominator() -> None:
    table = _markdown(_demo_page("render_overview"))

    for needle in (
        "62.0% (31/50)",
        "74.0% (37/50)",
        "80.0% (40/50)",
        "59.4% (19/32)",
        "76.0% (19/25)",
    ):
        assert needle in table, needle


def test_method_pages_state_numerators_and_denominators_in_the_kpi_captions() -> None:
    expectations = {
        "render_rule_detection": (
            "31 of 50 cases correct",
            "19 of 32 flagged",
            "19 of 25 malicious",
        ),
        "render_ml_detection": ("37 of 50 cases correct", "18 of 24 flagged", "18 of 25 malicious"),
        "render_multi_agent_investigation": (
            "40 of 50 cases correct",
            "19 of 21 flagged",
            "19 of 25 malicious",
        ),
        "render_combined_decision": (
            "40 of 50 cases correct",
            "19 of 21 flagged",
            "19 of 25 malicious",
        ),
    }
    for name, needles in expectations.items():
        captions = _captions(_demo_page(name))
        for needle in needles:
            assert needle in captions, (name, needle)


# --- search, filter, detail -----------------------------------------------------------------


def test_search_box_narrows_the_case_table_by_evidence_text() -> None:
    at = _demo_page("render_combined_decision")
    assert _table_ids(at) == [c.case_id for c in CASES]

    at.text_input(key="cd_search").set_value("203.0.113.50").run()

    shown = _table_ids(at)
    with_term = [c.case_id for c in CASES if any("203.0.113.50" in e.text for e in c.evidence)]
    assert with_term
    assert set(with_term) <= set(shown) < {c.case_id for c in CASES}
    everything = {c.case_id: c.model_dump_json().lower() for c in CASES}
    assert all("203.0.113.50" in everything[case_id] for case_id in shown)
    assert f"Showing {len(shown)} of 50 synthetic cases." in _captions(at)


def test_search_by_case_id_and_by_rule_id_and_a_search_with_no_match() -> None:
    at = _demo_page("render_combined_decision")

    at.text_input(key="cd_search").set_value("demo-017").run()
    assert _table_ids(at) == ["DEMO-017"]

    at.text_input(key="cd_search").set_value("DEMO-R-022").run()
    with_rule = [c.case_id for c in CASES if c.rule.rule_id == "DEMO-R-022"]
    assert _table_ids(at) == with_rule
    assert len(with_rule) >= 2

    at.text_input(key="cd_search").set_value("zzz-no-such-case").run()
    assert not at.exception
    assert _table_ids(at) == []
    assert any("No synthetic case matches" in str(i.value) for i in at.info)


def test_verdict_filter_shows_exactly_the_cases_with_that_final_verdict() -> None:
    at = _demo_page("render_combined_decision")

    for label in ("Malicious", "Benign", "Inconclusive", "Analyst review required"):
        at.selectbox(key="cd_filter").set_value(label).run()
        assert not at.exception
        assert _table_ids(at) == [c.case_id for c in CASES if c.combined.final_label == label]


def test_combined_table_shows_the_final_verdict_and_each_methods_contribution() -> None:
    table = _markdown(_demo_page("render_combined_decision"))

    for header in ("Rule-based", "ML", "Multi-agent", "Final verdict", "Supported by", "Result"):
        assert f"<th>{header}</th>" in table
    case = next(c for c in CASES if c.combined.final_label == "Malicious" and not c.rule.matched)
    row = re.search(rf"<tr><td>{case.case_id}</td>.*?</tr>", table)
    assert row is not None
    assert "No match" in row.group(0)  # the rule engine did not contribute ...
    assert "ML + Agents" in row.group(0)  # ... the other two methods did


def _detail_checks(at: AppTest, case: DemoCase) -> None:
    page = _markdown(at)
    text = page[page.index('<div class="demo-case-head">') :]  # the detail panel, not the table
    esc = html.escape
    assert esc(f"{case.case_id} - {case.title}") in text
    for title in (
        "Rule-based detection",
        "ML anomaly detection",
        "Multi-agent investigation",
        "Combined decision",
    ):
        assert title in text, (case.case_id, title)
    for label in (
        "Field analyst",
        "Behavioral analyst",
        "Adjudicator",
        "Supported by",
        "Agreement",
    ):
        assert label in text, (case.case_id, label)
    shown_refs = set(re.findall(r'<span class="demo-chip">(DEMO-\d{3}-E\d+)</span>', text))
    assert all(ref.startswith(case.case_id + "-E") for ref in shown_refs)
    for item in case.evidence:
        assert item.ref in shown_refs
        assert esc(item.text) in text
    assert set(case.rule.evidence_refs) <= shown_refs
    assert set(case.agents.evidence_refs) <= shown_refs
    assert esc(case.rule.explanation) in text
    assert esc(case.ml.explanation) in text
    assert esc(case.agents.field_analyst) in text
    assert esc(case.agents.behavioral_analyst) in text
    assert esc(case.agents.adjudicator) in text
    assert esc(case.combined.explanation) in text
    assert esc(case.combined.agreement) in text
    assert len(at.get("progress")) == 1  # the ML anomaly score bar
    assert ("None (no definite verdict)" in text) == (not case.combined.supporting_methods)
    if case.rule.matched:
        assert str(case.rule.rule_id) in text
    if case.agents.injection_detected:
        assert "Injection attempt detected" in text


def test_every_one_of_the_fifty_cases_opens_a_consistent_detail_panel() -> None:
    at = _demo_page("render_combined_decision")

    for case in CASES:
        at.selectbox(key="cd_case").set_value(case.case_id).run()
        assert not at.exception, case.case_id
        _detail_checks(at, case)


def test_an_analyst_review_is_shown_as_completed_only_where_the_fixture_records_a_decision() -> (
    None
):
    review = [c for c in CASES if c.combined.final_label == "Analyst review required"]
    decided = next(c for c in review if c.combined.analyst_decision)
    undecided = next(c for c in review if not c.combined.analyst_decision)
    at = _demo_page("render_combined_decision")

    at.selectbox(key="cd_case").set_value(decided.case_id).run()
    text = _markdown(at)
    assert html.escape(str(decided.combined.analyst_decision)) in text
    assert "None recorded in this fixture." not in text

    at.selectbox(key="cd_case").set_value(undecided.case_id).run()
    text = _markdown(at)
    assert "None recorded in this fixture." in text
    assert "Illustrative analyst decision" not in text
    assert "Requested" in text  # a review is requested, not finished

    plain = next(c for c in CASES if c.combined.final_label == "Benign")
    at.selectbox(key="cd_case").set_value(plain.case_id).run()
    assert "Analyst decision" not in _markdown(at)


def test_case_text_is_escaped_before_it_reaches_the_markup() -> None:
    hostile = '<script>alert("x")</script> & <b>'
    out = demo_view._table(["h"], [[hostile]])
    assert "<script>" not in out
    assert "<b>" not in out
    assert html.escape(hostile) in out

    case = next(c for c in CASES for e in c.evidence if html.escape(e.text) != e.text)
    at = _demo_page("render_combined_decision")
    at.selectbox(key="cd_case").set_value(case.case_id).run()
    text = _markdown(at)
    for item in case.evidence:
        assert html.escape(item.text) in text
        if html.escape(item.text) != item.text:
            assert item.text not in text  # the raw, unescaped form never reaches the markup


# --- strict isolation -----------------------------------------------------------------------


def test_the_dashboard_touches_no_data_directory_worker_or_outside_connection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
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

    at = _run_app()
    assert not at.exception
    for name, _title in PAGES:
        assert not _demo_page(name).exception, name

    assert attempts == []
    assert not ghost.exists()
    assert os.environ["WARDEN_WORKER_ENABLED"] == "false"  # and nothing here switches it on


def test_the_dashboard_leaves_the_real_data_directory_untouched() -> None:
    real = get_paths().data  # the hermetic environment unsets WARDEN_DATA_DIR: the real data/
    before = _snapshot(real) if real.exists() else {}

    assert not _run_app().exception
    for name, _title in PAGES:
        assert not _demo_page(name).exception

    after = _snapshot(real) if real.exists() else {}
    assert after == before


# --- live data stays separate ---------------------------------------------------------------


def test_the_live_overview_page_still_shows_genuine_data_and_none_of_the_dashboard(
    tmp_data_dir: Path,
) -> None:
    paths = get_paths()
    EventStore(paths.warden_db).store_alerts([_alert("a" * 32), _alert("b" * 32)])
    expected = components.compute_overview(paths)

    at = AppTest.from_file(LIVE_OVERVIEW_PAGE, default_timeout=_RUN_TIMEOUT).run()

    assert not at.exception
    assert at.title[0].value == "Overview"
    metrics = {m.label: m.value for m in at.metric}
    assert metrics["Total cases"] == str(expected.total_alerts) == "2"
    text = _text(at)
    for needle in DEMO_ONLY_STRINGS:
        assert needle not in text, needle
    assert SUBTITLE not in text
    assert not re.search(r"DEMO-\d{3}", text)
    assert not set(metrics) & set(KPI_LABELS)


def test_rendering_the_dashboard_leaves_live_results_unchanged(tmp_data_dir: Path) -> None:
    paths = get_paths()
    EventStore(paths.warden_db).store_alerts([_alert("a" * 32)])
    overview_before = components.compute_overview(paths)
    combined_before = combined_view.compute_combined_results(paths)
    files_before = _snapshot(paths.data)

    assert not _run_app().exception
    for name, _title in PAGES:
        assert not _demo_page(name).exception

    assert _snapshot(paths.data) == files_before
    assert components.compute_overview(paths) == overview_before
    assert combined_view.compute_combined_results(paths) == combined_before
