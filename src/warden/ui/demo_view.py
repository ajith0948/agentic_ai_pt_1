"""The results dashboard's five pages: the measured results of WARDEN-Bench v2 and nothing else
(ARCHITECTURE §12.8).

This module reads no file; ``results_data.load_results`` does. Text taken from the report (step and
organisation names, warnings) is shown only by ``st.dataframe`` and ``st.code``, which do not
interpret markup. ``tests/unit/test_demo_isolation.py`` enforces both.
"""

from __future__ import annotations

from collections.abc import Sequence

import streamlit as st

from warden.models.bench_v2 import Method, Suite
from warden.models.measured import (
    BenignLoad,
    Decisions,
    MeasuredResults,
    MethodEntry,
    ReferenceRow,
    ReviewResult,
    ScoreView,
    SplitResults,
    SuiteResults,
)
from warden.ui import results_data

_SUITE_TITLES: dict[Suite, str] = {
    "real_alerts": "Production SOC alerts (real_alerts)",
    "windows": "Windows event logs (windows)",
    "real_web": "Web server logs (real_web)",
    "ait_santos": "AIT testbed logs, santos (ait_santos)",
    "ait_rm": "AIT testbed logs, russellmitchell (ait_rm)",
}
_SCORED_SUITES = ("real_alerts", "windows")  # the only labels that support scores (FR-EV2-09)
_METHOD_NAMES: dict[Method, str] = {
    "rule": "Rules",
    "novelty": "Novelty model",
    "ml": "Alert model",
    "agents": "Multi-agent",
    "hybrid": "Combined decision",
    "triage": "Triage team (new)",
    "combined": "Best guess: ML + triage team (new)",
    "b0": "Baseline b0",
    "b1": "Baseline b1",
}
_TERMS = """
- **Decided**: the score on only the alerts it answered.
- **Strict**: the score on all alerts; an alert it sent to a person counts as wrong.
- **Right out of all**: right answers divided by all alerts; no answer counts as not right.
- **Coverage**: the share of alerts it answered.
- **F1**: one score, at best 1, that balances attacks caught against false alarms.
- **Missed attacks**: the share of attacks it called harmless. Lower is better.
- **95% interval** (in square brackets): the range the score would likely fall in on similar data.
- **Escalated**: called a threat. **Closed**: called harmless. **To a person**: no answer.
- **blind / informed**: the agents did not / did see the machine-learning score.
- **not run**: there is no result. **n/a**: it cannot be calculated. Neither means zero.
"""
_NEW_METHODS: tuple[Method, ...] = ("triage", "combined")
_NEW_NOTE = (
    "Methods marked (new) were built after the frozen test. Their rules were chosen on development "
    "alerts, but the test alerts had been seen by then, so their test numbers are not an "
    "independent proof. They are best guesses for a person: they close nothing."
)
_SCORE_HEADERS = (
    "Method",
    "Alerts",
    "Right out of all [95% interval]",
    "Coverage",
    "F1 decided [95% interval]",
    "F1 strict [95% interval]",
    "Missed attacks decided [95% interval]",
    "Missed attacks strict [95% interval]",
    "Note",
)
_STEP_HEADERS = (
    "Organisation",
    "Step",
    "Labelled lines",
    "Covered by an alert",
    "Alerts",
    "Method",
    "Escalated",
    "Closed",
    "To a person",
    "No result",
)
_LOAD_HEADERS = ("Method", "Raised", "Escalated", "Closed", "To a person", "No result")

_Entries = list[tuple[str, str, MethodEntry | None]]  # key, shown name, entry


def _table(headers: Sequence[str], rows: Sequence[Sequence[str]]) -> None:
    if not rows:
        st.caption("not run")
        return
    st.dataframe(
        [dict(zip(headers, row, strict=True)) for row in rows], width="stretch", hide_index=True
    )


def _name(method: Method, mode: str | None) -> str:
    return _METHOD_NAMES[method] + (f" ({mode})" if mode else "")


def _entries(split: SplitResults, methods: tuple[Method, ...] | None) -> _Entries:
    """The page's methods (``None``: all). One with no entry at all is listed as not run."""
    found: _Entries = [
        (key, _name(entry.method, entry.mode), entry)
        for key, entry in split.methods.items()
        if methods is None or entry.method in methods
    ]
    present = {entry.method for entry in split.methods.values()}
    return found + [(m, _name(m, None), None) for m in methods or () if m not in present]


# --------------------------------------------------------------------------- suites with scores


def _score(view: ScoreView | None, metric: str) -> str:
    value: float | None = None if view is None else getattr(view.report, metric)
    if view is None or value is None:
        return "n/a"
    interval = view.intervals.get(metric)
    bounds = "n/a" if interval is None else f"{interval[0]:.3f}, {interval[1]:.3f}"
    return f"{value:.3f} [{bounds}]"


def _score_row(
    name: str, alerts: str, decided: ScoreView | None, strict: ScoreView | None, note: str = ""
) -> list[str]:
    return [
        name,
        alerts,
        _score(strict, "accuracy"),
        "n/a" if decided is None else f"{decided.report.coverage:.3f}",
        _score(decided, "f1"),
        _score(strict, "f1"),
        _score(decided, "missed_attack_rate"),
        _score(strict, "missed_attack_rate"),
        note,
    ]


def _reference_row(row: ReferenceRow, name: str, alerts: str) -> list[str]:
    if row.f1 is None:
        return _score_row(name, alerts, row.decided, row.strict, row.note)
    # A published figure: another split, and only F1 is comparable.
    f1 = f"{row.f1:.3f} (different split)"
    return [name, "different split", "n/a", "n/a", f1, "n/a", "n/a", "n/a", row.note]


def _scores(split: SplitResults, methods: tuple[Method, ...] | None) -> None:
    st.caption(
        f"{split.alerts} alerts: {split.attack} attack, {split.benign} benign, "
        f"in {split.groups} groups."
    )
    rows: list[list[str]] = []
    for _, name, entry in _entries(split, methods):
        if entry is None or entry.status == "not run":
            rows.append([name, *["not run"] * (len(_SCORE_HEADERS) - 2), ""])
            continue
        alerts = f"{entry.n_run} of {entry.n_split}"
        rows.append(_score_row(name, alerts, entry.decided, entry.strict))
        rows += [
            _reference_row(row, f"{row.name}, on the alerts of {name}", str(entry.n_run))
            for row in entry.references
        ]
    rows += [_reference_row(row, row.name, str(split.alerts)) for row in split.references]
    _table(_SCORE_HEADERS, rows)


# ------------------------------------------------------------------------- log suites: counts


def _counts(found: Decisions | None) -> list[str]:
    if found is None:
        return ["not run"] * 4
    return [str(n) for n in (found.escalated, found.closed, found.to_human, found.no_result)]


def _load_row(load: BenignLoad | None) -> list[str]:
    return ["not run" if load is None else str(load.raised), *_counts(load)]


def _log_counts(split: SplitResults, methods: tuple[Method, ...] | None) -> None:
    st.caption(
        f"{split.alerts} alerts: {split.attack} on labelled attack lines, "
        f"{split.alerts - split.attack} on unlabelled activity. These labels support counts, "
        "not scores."
    )
    entries = _entries(split, methods) or [("", "-", None)]
    st.markdown("**Step coverage**: did an alert cover each labelled attack step?")
    rows = []
    for step in split.step_coverage or []:
        start = [
            step.organisation or "-",
            step.step,
            str(step.labelled_lines),
            "yes" if step.covered else "no",
            str(step.alerts),
        ]
        rows += [[*start, name, *_counts(step.decisions.get(key))] for key, name, _ in entries]
    _table(_STEP_HEADERS, rows)
    st.markdown("**Benign load**: alerts raised on activity with no attack label.")
    _table(
        _LOAD_HEADERS,
        [[name, *_load_row(split.benign_load.get(key))] for key, name, _ in entries],
    )


def _review(review: ReviewResult) -> None:
    st.markdown("**Two-reviewer sample**: two people judged a sample of the combined decisions.")
    if review.status != "reviewed":
        _table(("Status", "Reason"), [[review.status, review.reason]])
        return
    rows = [
        ["Judged against", review.method or "-"],
        ["Alerts sampled", str(review.sampled)],
        ["Left out (a reviewer was unsure, or they disagreed)", str(review.left_out)],
        ["Escalated, both reviewers agreed", str(review.escalated_agreed)],
        ["Of those escalated, an attack", str(review.escalated_attack)],
        ["Closed, both reviewers agreed", str(review.closed_agreed)],
        ["Of those closed, an attack", str(review.closed_attack)],
    ]
    _table(("What", "Value"), rows)


# ---------------------------------------------------------------------------------- the pages


def _suite(suite: SuiteResults, methods: tuple[Method, ...] | None) -> None:
    show = _scores if suite.suite in _SCORED_SUITES else _log_counts
    world = "real-world data" if suite.real_world else "not real-world data"
    headline = "Headline: " if methods is None and suite.suite == "real_alerts" else ""
    st.subheader(f"{headline}{_SUITE_TITLES[suite.suite]} - {world}")
    if suite.test is not None:
        st.caption("Test split: alerts kept back for the final measurement.")
        show(suite.test, methods)
    elif suite.suite == "ait_rm":
        st.caption("This suite has no test split; it is used for development only.")
    else:
        st.caption("Test split: not run")
    if suite.review is not None and (methods is None or "hybrid" in methods):
        _review(suite.review)
    if suite.dev is not None:
        with st.expander("Development numbers (dev split) - used while building, not a result"):
            show(suite.dev, methods)


def _has_new(measured: MeasuredResults) -> bool:
    return any(
        entry.method in _NEW_METHODS
        for suite in measured.suites.values()
        for split in (suite.test, suite.dev)
        if split is not None
        for entry in split.methods.values()
    )


def _page(title: str, methods: tuple[Method, ...] | None) -> None:
    st.title(title)
    try:
        measured = results_data.load_results()
    except results_data.ResultsError as exc:
        st.error(f"The results file cannot be used, so no numbers are shown: {exc}")
        return
    if measured is None:
        st.info("No measured results yet. Run `uv run warden bench report` after the benchmark.")
        return
    if measured.warnings:
        st.warning("The report carries warnings. Read them before the numbers.")
        st.code("\n".join(measured.warnings), language=None)
    st.markdown(_TERMS)
    if _has_new(measured):
        st.info(_NEW_NOTE)
    # The real-world headline suite comes first whatever the file's order.
    for suite in sorted(measured.suites.values(), key=lambda s: s.suite != "real_alerts"):
        _suite(suite, methods)


def render_overview() -> None:
    _page("Overview", None)


def render_rule_detection() -> None:
    _page("Rule Detection", ("rule",))


def render_multi_agent_investigation() -> None:
    _page("Multi-Agent Investigation", ("agents", "triage"))


def render_ml_detection() -> None:
    _page("ML Detection", ("ml", "novelty"))


def render_combined_decision() -> None:
    _page("Combined Decision", ("hybrid", "combined"))


def pages() -> list[st.Page]:
    """The five dashboard sections, under url paths distinct from the live console's pages."""
    return [
        st.Page(
            render_overview,
            title="Overview",
            icon=":material/space_dashboard:",
            url_path="demo-overview",
            default=True,
        ),
        st.Page(
            render_rule_detection,
            title="Rule Detection",
            icon=":material/rule:",
            url_path="demo-rule-detection",
        ),
        st.Page(
            render_multi_agent_investigation,
            title="Multi-Agent Investigation",
            icon=":material/hub:",
            url_path="demo-multi-agent-investigation",
        ),
        st.Page(
            render_ml_detection,
            title="ML Detection",
            icon=":material/model_training:",
            url_path="demo-ml-detection",
        ),
        st.Page(
            render_combined_decision,
            title="Combined Decision",
            icon=":material/table_view:",
            url_path="demo-combined-decision",
        ),
    ]
