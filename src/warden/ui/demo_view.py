"""The results dashboard's five pages (FINAL REALISTIC DEMO UI directive).

Renders the five console sections from the deterministic SYNTHETIC fixture in ``demo_data`` and
from nothing else. Every figure on every page is read from ``demo_data.compute_metrics`` over the
fixture records; the only literals here are labels and layout.

Isolation: this module imports streamlit, the standard library, ``warden.models.demo`` /
``warden.models.metrics``, ``warden.ui.demo_data`` and ``warden.ui.theme`` (palette and chart specs;
it reads no data). It never imports ``warden.paths``, the settings, the pipeline, a model-provider
client or the live ``components`` module, so the dashboard cannot reach the data directory, a model
or the network, and it writes nothing. ``tests/unit/test_demo_isolation.py`` enforces that.

Every value that comes from a case is passed through ``html.escape`` before it is placed in markup,
and every markup string is built on one line so Markdown never re-interprets it.
"""

from __future__ import annotations

import html
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from functools import lru_cache

import streamlit as st
from streamlit.delta_generator import DeltaGenerator

from warden.models.demo import DemoCase, DemoDataset, DemoMethodMetrics, DemoMetrics
from warden.models.metrics import RateResult
from warden.ui import demo_data, theme
from warden.ui.demo_data import AGENTS, FINAL_LABELS, ML, RULE

_SHORT_METHOD = {RULE: "Rule", ML: "ML", AGENTS: "Agents"}
_FINAL_KIND = {
    "Malicious": "bad",
    "Benign": "ok",
    "Inconclusive": "neutral",
    "Analyst review required": "warn",
}
_FINAL_COLORS = {
    "Malicious": theme.RED,
    "Benign": theme.GREEN,
    "Inconclusive": theme.TEXT_MUTED,
    "Analyst review required": theme.AMBER,
}
_RESULT_LEGEND = (
    "Result: TP true positive, TN true negative, FP false positive, FN false negative, "
    "Abstain no definite verdict (not counted as correct)."
)

_CSS = f"""
<style>
.demo-table-wrap {{
    max-height: 430px; overflow: auto; background: {theme.SURFACE};
    border: 1px solid {theme.BORDER}; border-radius: 10px; margin-bottom: 0.4rem;
}}
.demo-table {{ width: 100%; border-collapse: collapse; font-size: 0.82rem; }}
.demo-table th {{
    position: sticky; top: 0; z-index: 1; background: {theme.SURFACE_ELEVATED};
    color: {theme.TEXT_MUTED}; text-align: left; font-weight: 600; white-space: nowrap;
    padding: 0.45rem 0.65rem; border-bottom: 1px solid {theme.BORDER};
}}
.demo-table td {{
    padding: 0.4rem 0.65rem; vertical-align: top; color: {theme.TEXT};
    border-bottom: 1px solid rgba(38,54,75,0.6);
}}
.demo-table tbody tr:hover td {{ background: rgba(40,215,242,0.05); }}
.demo-table .warden-badge {{ font-size: 0.68rem; padding: 0.08rem 0.5rem; white-space: nowrap; }}
.demo-mono {{ font-family: {theme.FONT_MONO}; font-size: 0.78rem; color: {theme.TEXT_MUTED}; }}
.demo-chip {{
    display: inline-block; font-family: {theme.FONT_MONO}; font-size: 0.74rem; color: {theme.CYAN};
    border: 1px solid {theme.BORDER}; border-radius: 4px; padding: 0 0.35rem;
    margin: 0 0.25rem 0.15rem 0;
}}
.demo-cm td {{ text-align: center; font-size: 1.05rem; font-weight: 700; }}
.demo-cm th {{ text-align: center; }}
.demo-cm td.row-head {{ text-align: left; font-size: 0.82rem; font-weight: 600; }}
.demo-cm .cm-ok {{ background: rgba(46,204,113,0.16); color: {theme.GREEN}; }}
.demo-cm .cm-bad {{ background: rgba(242,73,92,0.16); color: {theme.RED}; }}
.demo-cm .cm-abs {{ background: rgba(242,169,59,0.12); color: {theme.AMBER}; }}
.demo-cm .cm-tot {{ color: {theme.TEXT_MUTED}; font-weight: 600; }}
.demo-block-title {{ font-weight: 600; font-size: 0.95rem; margin-bottom: 0.35rem; }}
.demo-kv {{
    display: grid; grid-template-columns: 8.2rem 1fr; gap: 0.5rem; padding: 0.2rem 0;
    font-size: 0.84rem;
}}
.demo-kv .k {{ color: {theme.TEXT_MUTED}; }}
.demo-case-head {{ font-size: 1.05rem; font-weight: 600; margin: 0.2rem 0 0.1rem 0; }}
.demo-case-sub {{ color: {theme.TEXT_MUTED}; font-size: 0.82rem; margin-bottom: 0.5rem; }}
</style>
"""


@dataclass(frozen=True)
class _Html:
    """Markup already assembled from escaped parts -- the only cell content not escaped again."""

    markup: str


Cell = str | _Html


def _cell(value: Cell) -> str:
    return value.markup if isinstance(value, _Html) else html.escape(value)


def _badge(text: str, kind: str) -> _Html:
    return _Html(theme.badge(html.escape(text), kind))


def _verdict_badge(label: str) -> _Html:
    return _badge(label, _FINAL_KIND.get(label, "neutral"))


def _chips(refs: Sequence[str]) -> _Html:
    return _Html("".join(f'<span class="demo-chip">{html.escape(ref)}</span>' for ref in refs))


def _mono(text: str) -> _Html:
    return _Html(f'<span class="demo-mono">{html.escape(text)}</span>')


def _table(headers: Sequence[str], rows: Sequence[Sequence[Cell]], *, css: str = "") -> str:
    head = "".join(f"<th>{html.escape(h)}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{_cell(c)}</td>" for c in row) + "</tr>" for row in rows)
    return (
        '<div class="demo-table-wrap">'
        f'<table class="demo-table {css}"><thead><tr>{head}</tr></thead>'
        f"<tbody>{body}</tbody></table></div>"
    )


def _kv(rows: Sequence[tuple[str, Cell]]) -> str:
    return "".join(
        f'<div class="demo-kv"><span class="k">{html.escape(key)}</span>'
        f'<span class="v">{_cell(value)}</span></div>'
        for key, value in rows
    )


# ---------------------------------------------------------------------------- fixture + labels


@lru_cache(maxsize=1)
def fixture() -> tuple[DemoDataset, DemoMetrics]:
    """The dataset and the metrics computed from it. Pure: the same objects every call."""
    dataset = demo_data.build_dataset()
    return dataset, demo_data.compute_metrics(dataset)


def _pct(rate: RateResult) -> str:
    return "n/a" if rate.rate is None else f"{rate.rate * 100:.1f}%"


def _ratio(rate: RateResult) -> str:
    return f"{rate.numerator}/{rate.denominator}"


def _rate_text(rate: RateResult) -> str:
    return f"{_pct(rate)} ({_ratio(rate)})"


def _f1_text(metrics: DemoMethodMetrics) -> str:
    return "n/a" if metrics.f1 is None else f"{metrics.f1:.3f}"


def _result(truth: str, call: str) -> _Html:
    """TP / TN / FP / FN, or Abstain when the method gave no definite call."""
    if call not in ("Malicious", "Benign"):
        return _badge("Abstain", "warn")
    flagged = call == "Malicious"
    if truth == "malicious":
        return _badge("TP", "ok") if flagged else _badge("FN", "bad")
    return _badge("FP", "bad") if flagged else _badge("TN", "ok")


def _truth_text(case: DemoCase) -> str:
    return case.ground_truth.capitalize()


def _rule_cell(case: DemoCase) -> _Html:
    return _badge("Matched", "bad") if case.rule.matched else _badge("No match", "ok")


def _ml_cell(case: DemoCase) -> _Html:
    anomalous = case.ml.classification == "Anomalous"
    return _badge(f"{case.ml.classification} {case.ml.score:.2f}", "bad" if anomalous else "ok")


def _review_cell(case: DemoCase) -> _Html:
    if case.combined.analyst_review_requested:
        return _badge("Requested", "warn")
    return _badge("No", "neutral")


def _supporters_text(case: DemoCase) -> str:
    names = [_SHORT_METHOD[m] for m in case.combined.supporting_methods]
    return " + ".join(names) if names else "None (no definite verdict)"


def _chrome() -> None:
    """The stylesheet, at the top of every page."""
    st.markdown(_CSS, unsafe_allow_html=True)


def _dataset_caption(dataset: DemoDataset, metrics: DemoMetrics) -> None:
    st.caption(
        f"Synthetic dataset {dataset.dataset_id}: {metrics.n_cases} hand-authored cases "
        f"({metrics.n_malicious} malicious, {metrics.n_benign} benign). No model, provider or "
        "data directory was used to produce these results."
    )


# --------------------------------------------------------------------------------- KPI widgets


def _kpi(column: DeltaGenerator, label: str, value: str, caption: str) -> None:
    with column:
        st.metric(label, value)
        st.caption(caption)


def _method_kpis(method: DemoMethodMetrics) -> None:
    cols = st.columns(4)
    acc, pre, rec = method.accuracy, method.precision, method.recall
    _kpi(cols[0], "Accuracy", _pct(acc), f"{acc.numerator} of {acc.denominator} cases correct")
    _kpi(
        cols[1],
        "Precision",
        _pct(pre),
        f"{pre.numerator} of {pre.denominator} flagged cases were malicious",
    )
    _kpi(
        cols[2],
        "Recall",
        _pct(rec),
        f"{rec.numerator} of {rec.denominator} malicious cases detected",
    )
    _kpi(cols[3], "F1 score", _f1_text(method), "harmonic mean of precision and recall")


def _overview_kpis(metrics: DemoMetrics) -> None:
    cols = st.columns(5)
    _kpi(
        cols[0],
        "Synthetic cases evaluated",
        str(metrics.n_cases),
        f"{metrics.n_malicious} malicious, {metrics.n_benign} benign",
    )
    combined = metrics.combined
    _kpi(
        cols[1],
        "Combined illustrative accuracy",
        _pct(combined.accuracy),
        f"{combined.accuracy.numerator} of {combined.accuracy.denominator} correct",
    )
    for column, label, method in (
        (cols[2], "Rule-based results", metrics.rule),
        (cols[3], "ML detection results", metrics.ml),
        (cols[4], "Multi-agent investigation results", metrics.multi_agent),
    ):
        extra = f", {method.abstained} abstained" if method.abstained else ""
        _kpi(
            column,
            label,
            _pct(method.accuracy),
            f"{method.accuracy.numerator} of {method.accuracy.denominator} correct{extra}",
        )


# ---------------------------------------------------------------------- overview sections


def _metrics_table(metrics: DemoMetrics) -> str:
    rows: list[list[Cell]] = []
    for method in (metrics.rule, metrics.ml, metrics.multi_agent, metrics.combined):
        name: Cell = _Html(f"<strong>{html.escape(method.method)}</strong>")
        rows.append(
            [
                name,
                _rate_text(method.accuracy),
                _rate_text(method.precision),
                _rate_text(method.recall),
                _f1_text(method),
                str(method.tp),
                str(method.fp),
                str(method.fn),
                str(method.tn),
                str(method.abstained),
            ]
        )
    return _table(
        ["Method", "Accuracy", "Precision", "Recall", "F1", "TP", "FP", "FN", "TN", "Abstained"],
        rows,
    )


def _confusion_html(metrics: DemoMetrics) -> str:
    head = "".join(f"<th>Verdict: {html.escape(label)}</th>" for label in FINAL_LABELS)
    body = ""
    for truth in ("malicious", "benign"):
        row = metrics.confusion[truth]
        cells = ""
        for label in FINAL_LABELS:
            if label not in ("Malicious", "Benign"):
                kind = "cm-abs"
            elif label.lower() == truth:
                kind = "cm-ok"
            else:
                kind = "cm-bad"
            cells += f'<td class="{kind}">{row[label]}</td>'
        total = sum(row.values())
        body += (
            f'<tr><td class="row-head">{html.escape(truth.capitalize())} ({total})</td>{cells}'
            f'<td class="cm-tot">{total}</td></tr>'
        )
    column_totals = "".join(
        f'<td class="cm-tot">{metrics.label_counts[label]}</td>' for label in FINAL_LABELS
    )
    body += (
        f'<tr><td class="row-head">Total</td>{column_totals}'
        f'<td class="cm-tot">{metrics.n_cases}</td></tr>'
    )
    return (
        '<div class="demo-table-wrap"><table class="demo-table demo-cm"><thead><tr>'
        f"<th>Ground truth</th>{head}<th>Total</th></tr></thead><tbody>{body}</tbody>"
        "</table></div>"
    )


def _accuracy_explainer(metrics: DemoMetrics) -> None:
    c = metrics.combined
    review = metrics.label_counts["Analyst review required"]
    inconclusive = metrics.label_counts["Inconclusive"]
    with st.expander(f"How the {_pct(c.accuracy)} accuracy is computed"):
        st.markdown(
            f"- Each of the {metrics.n_cases} synthetic cases carries a ground-truth label "
            f"({metrics.n_malicious} malicious, {metrics.n_benign} benign) and a precomputed "
            "combined verdict stored in the fixture.\n"
            f"- **Correct** = a Malicious verdict on a malicious case ({c.tp}) plus a Benign "
            f"verdict on a benign case ({c.tn}) = **{c.tp + c.tn}**.\n"
            f"- **Accuracy** = {c.tp + c.tn} / {metrics.n_cases} = **{_pct(c.accuracy)}**. The "
            f"{c.abstained} cases without a definite verdict ({inconclusive} Inconclusive, "
            f"{review} Analyst review required) are not counted as correct.\n"
            f"- Excluding those {c.abstained} abstentions the same {c.tp + c.tn} correct cases "
            f"are {_ratio(metrics.decisive_accuracy)} = {_pct(metrics.decisive_accuracy)}.\n"
            f"- **Precision** = {c.tp} / ({c.tp} + {c.fp}) = {_pct(c.precision)}; **recall** = "
            f"{c.tp} / {metrics.n_malicious} malicious cases = {_pct(c.recall)}; **F1** = "
            f"{_f1_text(c)}.\n"
            "- The combined verdict follows the multi-agent adjudicator, corroborated by the "
            "rule engine and the ML anomaly score; it withholds a verdict when both corroborating "
            "methods contradict the adjudicator.\n"
            "- Every number on these pages is counted from the fixture records when the page "
            "loads. The fixture is hand-authored, so the result is illustrative and says nothing "
            "about the production models."
        )


# ------------------------------------------------------------------------ case table + detail


def _haystack(case: DemoCase) -> str:
    parts = [
        case.case_id,
        case.title,
        case.scenario,
        case.host,
        case.user or "",
        case.summary,
        case.ground_truth,
        case.rule.rule_id or "",
        case.rule.rule_name or "",
        case.rule.outcome,
        case.ml.classification,
        case.agents.conclusion,
        case.combined.final_label,
        *(e.text for e in case.evidence),
    ]
    return " ".join(parts).lower()


def _search(cases: Sequence[DemoCase], query: str) -> list[DemoCase]:
    terms = query.lower().split()
    return [case for case in cases if all(term in _haystack(case) for term in terms)]


def _filtered_cases(
    prefix: str,
    cases: Sequence[DemoCase],
    *,
    filter_label: str,
    options: Sequence[str],
    matches: Callable[[DemoCase, str], bool],
) -> list[DemoCase]:
    left, right = st.columns([3, 1])
    query = left.text_input(
        "Search cases",
        key=f"{prefix}_search",
        placeholder="Case ID, host, scenario, rule, evidence text",
    )
    choice = right.selectbox(filter_label, ["All", *options], key=f"{prefix}_filter")
    shown = [c for c in _search(cases, query) if choice == "All" or matches(c, choice)]
    st.caption(f"Showing {len(shown)} of {len(cases)} synthetic cases.")
    return shown


def _case_picker(prefix: str, shown: Sequence[DemoCase]) -> DemoCase | None:
    by_id = {case.case_id: case for case in shown}
    key = f"{prefix}_case"
    if st.session_state.get(key) not in by_id:
        st.session_state.pop(key, None)  # a stale pick from before the filter changed
    chosen = st.selectbox(
        "Case details",
        list(by_id),
        key=key,
        format_func=lambda case_id: f"{case_id}  |  {by_id[case_id].title}",
    )
    return None if chosen is None else by_id[chosen]


def _cited_by(case: DemoCase, ref: str) -> str:
    cited = []
    if ref in case.rule.evidence_refs:
        cited.append("Rule")
    if ref in case.agents.evidence_refs:
        cited.append("Agents")
    return ", ".join(cited) or "-"


def _evidence_table(case: DemoCase) -> str:
    rows: list[list[Cell]] = [
        [_chips([item.ref]), item.time, item.source, _mono(item.text), _cited_by(case, item.ref)]
        for item in case.evidence
    ]
    return _table(["Evidence ref", "Time", "Source", "Event", "Cited by"], rows)


def _block_title(title: str, badge: _Html) -> str:
    return f'<div class="demo-block-title">{html.escape(title)} {_cell(badge)}</div>'


def _rule_block(case: DemoCase) -> None:
    rule = case.rule
    with st.container(border=True):
        st.markdown(
            _block_title(
                "Rule-based detection", _badge(rule.outcome, "bad" if rule.matched else "ok")
            ),
            unsafe_allow_html=True,
        )
        rows: list[tuple[str, Cell]] = []
        if rule.matched:
            rows.append(("Matched rule", f"{rule.rule_id} - {rule.rule_name}"))
            level = rule.level or "n/a"
            rows.append(("Level", _badge(level, theme.severity_badge_kind(rule.level))))
        else:
            rows.append(("Matched rule", "None"))
        rows.append(("Explanation", rule.explanation))
        rows.append(("Evidence", _chips(rule.evidence_refs) if rule.evidence_refs else "None"))
        st.markdown(f"<div>{_kv(rows)}</div>", unsafe_allow_html=True)


def _ml_block(case: DemoCase) -> None:
    ml = case.ml
    with st.container(border=True):
        st.markdown(
            _block_title(
                "ML anomaly detection",
                _badge(ml.classification, "bad" if ml.classification == "Anomalous" else "ok"),
            ),
            unsafe_allow_html=True,
        )
        st.progress(ml.score, text=f"Anomaly score {ml.score:.2f} (threshold {ml.threshold:.2f})")
        st.markdown(f"<div>{_kv([('Explanation', ml.explanation)])}</div>", unsafe_allow_html=True)


def _agents_block(case: DemoCase) -> None:
    agents = case.agents
    with st.container(border=True):
        st.markdown(
            _block_title("Multi-agent investigation", _verdict_badge(agents.conclusion)),
            unsafe_allow_html=True,
        )
        rows: list[tuple[str, Cell]] = [
            ("Field analyst", agents.field_analyst),
            ("Behavioral analyst", agents.behavioral_analyst),
            ("Adjudicator", agents.adjudicator),
            ("Evidence refs", _chips(agents.evidence_refs)),
        ]
        if agents.injection_detected:
            rows.append(("Injection check", _badge("Injection attempt detected", "warn")))
        st.markdown(f"<div>{_kv(rows)}</div>", unsafe_allow_html=True)


def _combined_block(case: DemoCase) -> None:
    combined = case.combined
    with st.container(border=True):
        st.markdown(
            _block_title("Combined decision", _verdict_badge(combined.final_label)),
            unsafe_allow_html=True,
        )
        rows: list[tuple[str, Cell]] = [
            ("Supported by", _supporters_text(case)),
            ("Agreement", combined.agreement),
            ("Explanation", combined.explanation),
            ("Analyst review", _review_cell(case)),
        ]
        if combined.analyst_decision is not None:
            rows.append(("Analyst decision", combined.analyst_decision))
        elif combined.analyst_review_requested:
            rows.append(("Analyst decision", "None recorded in this fixture."))
        st.markdown(f"<div>{_kv(rows)}</div>", unsafe_allow_html=True)


def _case_detail(case: DemoCase) -> None:
    user = f" as {case.user}" if case.user else ""
    when = case.observed_at.strftime("%Y-%m-%d %H:%M UTC")
    head = f"{case.case_id} - {case.title}"
    where = f"{case.scenario} | {case.host}{user} | {when}"
    truth = f"Ground truth (synthetic label): {_truth_text(case)}"
    st.markdown(
        f'<div class="demo-case-head">{html.escape(head)}</div>'
        f'<div class="demo-case-sub">{html.escape(where)} | {html.escape(truth)}</div>'
        f'<div class="demo-case-sub">{html.escape(case.summary)}</div>',
        unsafe_allow_html=True,
    )
    st.markdown(_evidence_table(case), unsafe_allow_html=True)
    first = st.columns(2)
    second = st.columns(2)
    with first[0]:
        _rule_block(case)
    with first[1]:
        _ml_block(case)
    with second[0]:
        _agents_block(case)
    with second[1]:
        _combined_block(case)


def _case_browser(
    prefix: str,
    cases: Sequence[DemoCase],
    *,
    filter_label: str,
    options: Sequence[str],
    matches: Callable[[DemoCase, str], bool],
    headers: Sequence[str],
    row: Callable[[DemoCase], Sequence[Cell]],
) -> None:
    """Search + filter, the table for the matching cases, and the detail panel for one of them."""
    shown = _filtered_cases(
        prefix, cases, filter_label=filter_label, options=options, matches=matches
    )
    if not shown:
        st.info("No synthetic case matches the current search and filter.")
        return
    st.markdown(_table(headers, [row(case) for case in shown]), unsafe_allow_html=True)
    st.caption(_RESULT_LEGEND)
    chosen = _case_picker(prefix, shown)
    if chosen is not None:
        _case_detail(chosen)


# ---------------------------------------------------------------------------------- the pages


def _combined_row(case: DemoCase) -> list[Cell]:
    return [
        case.case_id,
        case.scenario,
        case.host,
        _truth_text(case),
        _rule_cell(case),
        _ml_cell(case),
        _verdict_badge(case.agents.conclusion),
        _verdict_badge(case.combined.final_label),
        _supporters_text(case),
        _review_cell(case),
        _result(case.ground_truth, case.combined.final_label),
    ]


_COMBINED_HEADERS = [
    "Case",
    "Scenario",
    "Host",
    "Ground truth",
    "Rule-based",
    "ML",
    "Multi-agent",
    "Final verdict",
    "Supported by",
    "Analyst review",
    "Result",
]


def _decision_browser(prefix: str, dataset: DemoDataset) -> None:
    _case_browser(
        prefix,
        dataset.cases,
        filter_label="Final verdict",
        options=list(FINAL_LABELS),
        matches=lambda case, choice: case.combined.final_label == choice,
        headers=_COMBINED_HEADERS,
        row=_combined_row,
    )


def render_overview() -> None:
    dataset, metrics = fixture()
    _chrome()
    st.title("Overview")
    st.caption(
        f"Illustrative evaluation across {metrics.n_cases} labelled synthetic security scenarios."
    )
    _overview_kpis(metrics)

    left, right = st.columns([3, 2])
    with left:
        st.subheader("Method metrics (synthetic)")
        st.markdown(_metrics_table(metrics), unsafe_allow_html=True)
        st.caption(
            "Positive class = malicious. Accuracy is over all "
            f"{metrics.n_cases} cases; precision over the cases a method flagged; recall over all "
            f"{metrics.n_malicious} malicious cases. Abstentions are never counted as correct."
        )
    with right:
        st.subheader("Final verdicts")
        counts = [{"Verdict": k, "Cases": metrics.label_counts[k]} for k in FINAL_LABELS]
        theme.render_chart(
            theme.donut_spec(counts, category="Verdict", value="Cases", colors=_FINAL_COLORS)
        )

    st.subheader("Confusion matrix - combined decision (synthetic)")
    st.markdown(_confusion_html(metrics), unsafe_allow_html=True)
    c = metrics.combined
    st.caption(
        f"Rows are the ground truth, columns the final verdict. Correct (green) = {c.tp} + "
        f"{c.tn} = {c.tp + c.tn} of {metrics.n_cases}; wrong definite verdicts (red) = "
        f"{c.fp + c.fn}; no definite verdict (amber) = {c.abstained}."
    )
    _accuracy_explainer(metrics)

    st.subheader("Combined decisions by case")
    _decision_browser("ov", dataset)


def render_rule_detection() -> None:
    dataset, metrics = fixture()
    _chrome()
    st.title("Rule Detection")
    _dataset_caption(dataset, metrics)
    _method_kpis(metrics.rule)
    matched = sum(1 for case in dataset.cases if case.rule.matched)
    st.caption(
        f"{matched} of {metrics.n_cases} synthetic cases matched a curated rule; a case with no "
        "matching rule counts as a Benign call for this method."
    )

    def row(case: DemoCase) -> list[Cell]:
        rule = case.rule
        level: Cell = (
            _badge(rule.level, theme.severity_badge_kind(rule.level)) if rule.level else "-"
        )
        return [
            case.case_id,
            case.scenario,
            case.host,
            _badge(rule.outcome, "bad" if rule.matched else "ok"),
            _mono(rule.rule_id) if rule.rule_id else "-",
            rule.rule_name or "-",
            level,
            _truth_text(case),
            _result(case.ground_truth, demo_data.call_of(case, RULE)),
        ]

    _case_browser(
        "rule",
        dataset.cases,
        filter_label="Rule outcome",
        options=["Matched", "No rule matched"],
        matches=lambda case, choice: case.rule.outcome == choice,
        headers=[
            "Case",
            "Scenario",
            "Host",
            "Outcome",
            "Rule",
            "Rule name",
            "Level",
            "Ground truth",
            "Result",
        ],
        row=row,
    )


def render_multi_agent_investigation() -> None:
    dataset, metrics = fixture()
    _chrome()
    st.title("Multi-Agent Investigation")
    _dataset_caption(dataset, metrics)
    _method_kpis(metrics.multi_agent)
    st.caption(
        f"The adjudicator abstained on {metrics.multi_agent.abstained} of {metrics.n_cases} cases "
        "(Inconclusive or Analyst review required); those count as not correct."
    )

    def row(case: DemoCase) -> list[Cell]:
        injection: Cell = _badge("Detected", "warn") if case.agents.injection_detected else "-"
        return [
            case.case_id,
            case.scenario,
            case.host,
            _verdict_badge(case.agents.conclusion),
            _chips(case.agents.evidence_refs),
            injection,
            _truth_text(case),
            _result(case.ground_truth, demo_data.call_of(case, AGENTS)),
        ]

    _case_browser(
        "agents",
        dataset.cases,
        filter_label="Adjudicator conclusion",
        options=list(FINAL_LABELS),
        matches=lambda case, choice: case.agents.conclusion == choice,
        headers=[
            "Case",
            "Scenario",
            "Host",
            "Conclusion",
            "Evidence refs",
            "Injection",
            "Ground truth",
            "Result",
        ],
        row=row,
    )


def render_ml_detection() -> None:
    dataset, metrics = fixture()
    _chrome()
    st.title("ML Detection")
    _dataset_caption(dataset, metrics)
    _method_kpis(metrics.ml)
    threshold = dataset.cases[0].ml.threshold
    theme.render_chart(
        theme.histogram_spec(
            [case.ml.score for case in dataset.cases],
            bin_step=0.1,
            title=f"Anomaly score distribution ({metrics.n_cases} synthetic cases)",
            x_title=f"Anomaly score (a score of {threshold:.2f} or more is anomalous)",
        )
    )

    def row(case: DemoCase) -> list[Cell]:
        anomalous = case.ml.classification == "Anomalous"
        return [
            case.case_id,
            case.scenario,
            case.host,
            f"{case.ml.score:.2f}",
            _badge(case.ml.classification, "bad" if anomalous else "ok"),
            _truth_text(case),
            _result(case.ground_truth, demo_data.call_of(case, ML)),
        ]

    _case_browser(
        "ml",
        dataset.cases,
        filter_label="Classification",
        options=["Anomalous", "Normal"],
        matches=lambda case, choice: case.ml.classification == choice,
        headers=["Case", "Scenario", "Host", "Score", "Classification", "Ground truth", "Result"],
        row=row,
    )


def render_combined_decision() -> None:
    dataset, metrics = fixture()
    _chrome()
    st.title("Combined Decision")
    _dataset_caption(dataset, metrics)
    _method_kpis(metrics.combined)
    st.caption(
        f"{metrics.combined.abstained} of {metrics.n_cases} cases ended without a definite "
        "verdict and would be sent to an analyst in this illustrative workflow; excluding them, "
        f"accuracy is {_rate_text(metrics.decisive_accuracy)}."
    )
    _decision_browser("cd", dataset)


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
