"""The SOC console's shared visual system (TASKS T8.1-T8.6, WARDEN 2.0 redesign).

One palette, one stylesheet, one set of chart builders -- every page reaches into this module
instead of repeating CSS or hand-rolling a Vega-Lite spec. Chart builders return a plain dict (a
Vega-Lite spec) for ``st.vega_lite_chart``: Streamlit already ships a Vega-Lite renderer for its
own native chart elements, so this needs no extra charting dependency (TECH_DECISIONS.md), while
still giving full control over axis labels, legends, tooltips and dark-theme gridlines that the
native ``st.bar_chart``/``st.line_chart`` helpers do not expose.

Nothing here reads case data -- it only renders values a caller already computed and validated.
"""

from __future__ import annotations

from typing import Any

import streamlit as st

# --- palette (WARDEN 2.0 spec, verbatim hex values) ------------------------------------------
BG = "#080D16"
SURFACE = "#101827"
SURFACE_ELEVATED = "#141F30"
BORDER = "#26364B"
CYAN = "#28D7F2"
BLUE = "#5577FF"
GREEN = "#2ECC71"
AMBER = "#F2A93B"
RED = "#F2495C"
TEXT = "#E7EDF6"
TEXT_MUTED = "#8B9AB3"

# Severity/verdict/outcome -> color, used consistently across every page and chart.
SEVERITY_COLORS = {
    "critical": RED,
    "high": RED,
    "medium": AMBER,
    "low": BLUE,
    "info": TEXT_MUTED,
}
VERDICT_COLORS = {"malicious": RED, "suspicious": AMBER, "benign": GREEN}
STATUS_COLORS = {
    "auto_close": GREEN,
    "auto_execute": GREEN,
    "escalate": AMBER,
    "request_approval": AMBER,
    "needs_human": RED,
    "pending": TEXT_MUTED,
}

FONT_SANS = "'Inter', 'Segoe UI', system-ui, sans-serif"
FONT_MONO = "'JetBrains Mono', 'Cascadia Code', 'Consolas', monospace"

_CSS = f"""
<style>
.stApp {{ background-color: {BG}; color: {TEXT}; font-family: {FONT_SANS}; }}
[data-testid="stSidebar"] {{
    background-color: {SURFACE}; border-right: 1px solid {BORDER};
}}
[data-testid="stHeader"] {{ background-color: transparent; }}
h1, h2, h3 {{ color: {TEXT}; font-weight: 600; letter-spacing: -0.01em; }}
p, span, label, .stCaption {{ color: {TEXT}; }}
[data-testid="stCaptionContainer"] {{ color: {TEXT_MUTED}; }}

code, .stCode, [data-testid="stCodeBlock"] {{ font-family: {FONT_MONO} !important; }}

/* KPI / metric cards */
div[data-testid="stMetric"] {{
    background-color: {SURFACE_ELEVATED};
    border: 1px solid {BORDER};
    border-radius: 10px;
    padding: 0.9rem 1rem;
}}
div[data-testid="stMetric"]:hover {{ border-color: {CYAN}; transition: border-color 0.15s ease; }}
div[data-testid="stMetricLabel"] {{ color: {TEXT_MUTED} !important; font-size: 0.8rem; }}

/* Buttons */
.stButton button, .stFormSubmitButton button {{
    background-color: {SURFACE_ELEVATED};
    border: 1px solid {BORDER};
    color: {TEXT};
    border-radius: 8px;
}}
.stButton button:hover, .stFormSubmitButton button:hover {{
    border-color: {CYAN}; color: {CYAN};
}}
.stButton button:focus-visible, .stFormSubmitButton button:focus-visible {{
    outline: 2px solid {CYAN}; outline-offset: 1px;
}}
button[kind="primary"] {{ background-color: {BLUE} !important; border-color: {BLUE} !important; }}

/* Tables / dataframes */
[data-testid="stDataFrame"], [data-testid="stTable"] {{
    border: 1px solid {BORDER}; border-radius: 10px;
}}

/* Expanders as cards */
[data-testid="stExpander"] {{
    background-color: {SURFACE_ELEVATED};
    border: 1px solid {BORDER} !important;
    border-radius: 10px;
}}

/* Bordered containers (st.container(border=True)) as cards -- the Overview page's three
   detection-method cards use this */
[data-testid="stVerticalBlockBorderWrapper"] {{
    background-color: {SURFACE_ELEVATED};
    border: 1px solid {BORDER} !important;
    border-radius: 10px;
}}

/* A single badge span: warden-badge-{{ok,warn,bad,neutral}} */
.warden-badge {{
    display: inline-block; padding: 0.15rem 0.6rem; border-radius: 999px;
    font-size: 0.78rem; font-weight: 600; letter-spacing: 0.02em; text-transform: uppercase;
}}
.warden-badge-ok {{
    background: rgba(46,204,113,0.15); color: {GREEN}; border: 1px solid {GREEN};
}}
.warden-badge-warn {{
    background: rgba(242,169,59,0.15); color: {AMBER}; border: 1px solid {AMBER};
}}
.warden-badge-bad {{
    background: rgba(242,73,92,0.15); color: {RED}; border: 1px solid {RED};
}}
.warden-badge-neutral {{
    background: rgba(139,154,179,0.12); color: {TEXT_MUTED}; border: 1px solid {BORDER};
}}
.warden-mono {{ font-family: {FONT_MONO}; font-size: 0.85rem; color: {TEXT_MUTED}; }}
.warden-sidebar-brand {{
    font-family: {FONT_MONO}; font-weight: 700; font-size: 1.1rem; letter-spacing: 0.08em;
    color: {CYAN}; padding: 0.6rem 0 0.2rem 0; text-transform: uppercase;
}}
.warden-sidebar-sub {{ color: {TEXT_MUTED}; font-size: 0.75rem; padding-bottom: 0.6rem; }}
.warden-pipeline-diagram {{
    display: flex; flex-wrap: wrap; align-items: center; gap: 0.3rem; padding: 0.5rem 0;
}}
.warden-pipeline-step {{
    background-color: {SURFACE_ELEVATED}; border: 1px solid {BORDER}; border-radius: 8px;
    padding: 0.5rem 0.8rem; font-size: 0.85rem; color: {TEXT}; white-space: nowrap;
}}
.warden-pipeline-arrow {{ color: {CYAN}; font-size: 1rem; padding: 0 0.1rem; }}
</style>
"""


def inject_css() -> None:
    """Apply the WARDEN 2.0 stylesheet. Call once, near the top of the app's entry script."""
    st.markdown(_CSS, unsafe_allow_html=True)


def sidebar_brand() -> None:
    """The 'WARDEN' identity block shown above the page nav list."""
    st.sidebar.markdown(
        '<div class="warden-sidebar-brand">WARDEN</div>'
        '<div class="warden-sidebar-sub">Autonomous SOC alert triage</div>',
        unsafe_allow_html=True,
    )


PIPELINE_STAGES = [
    "Ingestion",
    "Normalization",
    "Detection",
    "Evidence gathering",
    "AI investigation",
    "Verdict",
    "Human review",
    "Reporting",
]


def pipeline_diagram(stages: list[str] | None = None) -> str:
    """A simple static HTML step diagram (no chart library) for the Overview page's architecture
    explanation -- conceptual stages, not data-driven counts (``ui/pipeline_metrics.py`` holds the
    real, data-driven funnel with real counts per stage)."""
    names = stages if stages is not None else PIPELINE_STAGES
    steps = "".join(
        f'<span class="warden-pipeline-step">{name}</span>'
        + ('<span class="warden-pipeline-arrow">&rarr;</span>' if i < len(names) - 1 else "")
        for i, name in enumerate(names)
    )
    return f'<div class="warden-pipeline-diagram">{steps}</div>'


def badge(text: str, kind: str) -> str:
    """An inline HTML badge span (``kind`` one of ok/warn/bad/neutral) for ``unsafe_allow_html``."""
    return f'<span class="warden-badge warden-badge-{kind}">{text}</span>'


def mono(text: str) -> str:
    """An inline span rendering ``text`` in the monospace technical-data font."""
    return f'<span class="warden-mono">{text}</span>'


def severity_badge_kind(severity: str | None) -> str:
    if severity in ("critical", "high"):
        return "bad"
    if severity == "medium":
        return "warn"
    return "neutral"


def verdict_badge_kind(verdict: str | None) -> str:
    return {"malicious": "bad", "suspicious": "warn", "benign": "ok"}.get(verdict or "", "neutral")


def status_badge_kind(status: str) -> str:
    return {
        "auto_close": "ok",
        "auto_execute": "ok",
        "escalate": "warn",
        "request_approval": "warn",
        "needs_human": "bad",
        "pending": "neutral",
    }.get(status, "neutral")


def outcome_badge_kind(outcome: str) -> str:
    """For the shared ``MethodOutcome`` vocabulary (detected/not_detected/error/not_run/
    human_verification_required) every detection method's dashboard page uses."""
    return {
        "detected": "bad",
        "not_detected": "ok",
        "error": "bad",
        "human_verification_required": "warn",
        "not_run": "neutral",
    }.get(outcome, "neutral")


# --- presentation labels: one vocabulary on every page (WARDEN exam-ready UI pass) -------------
#
# The internal ids (`not_run`, `pending`, `unable_to_classify`, ...) are persisted, compared and
# tested elsewhere, so they never change; these maps are only what a person reads. "Not
# evaluated" is the one phrase for "no investigation has happened for this alert" on every page,
# and nothing presentation-facing says "pending".

_OUTCOME_LABELS: dict[str, str] = {
    "detected": "Detected",
    "not_detected": "Not detected",
    "human_verification_required": "Human verification required",
    "error": "Automation failed",
    "not_run": "Not evaluated",
}
_FINAL_VERDICT_LABELS: dict[str, str] = {
    "malicious": "Malicious",
    "benign": "Benign",
    "inconclusive": "Inconclusive",
    "human_verification_required": "Human verification required",
    "investigation_failed": "Automation failed",
    "unable_to_classify": "Not evaluated",
}
# The five persisted final outcomes (governance/final_outcomes.py): the answer recorded for an alert
# once its automatic processing is finished.
_FINAL_OUTCOME_LABELS: dict[str, str] = {
    "malicious": "Malicious",
    "benign": "Benign",
    "inconclusive": "Inconclusive",
    "human_verification_required": "Human verification required",
    "automation_failed": "Automation failed",
}
_WORKFLOW_LABELS: dict[str, str] = {
    "pending": "Not evaluated",
    "auto_close": "Auto-closed",
    "auto_execute": "Auto-executed",
    "escalate": "Escalated",
    "request_approval": "Approval requested",
    "needs_human": "Human verification required",
}


def _humanise(identifier: str) -> str:
    return identifier.replace("_", " ").capitalize()


def outcome_label(outcome: str) -> str:
    """A detection method's ``MethodOutcome`` id as the reader sees it."""
    return _OUTCOME_LABELS.get(outcome, _humanise(outcome))


def final_verdict_label(verdict: str) -> str:
    """A ``FinalVerdict`` id as the reader sees it."""
    return _FINAL_VERDICT_LABELS.get(verdict, _humanise(verdict))


def final_outcome_label(outcome: str) -> str:
    """A persisted ``FinalOutcomeKind`` id as the reader sees it."""
    return _FINAL_OUTCOME_LABELS.get(outcome, _humanise(outcome))


def workflow_label(status: str) -> str:
    """A case's workflow/gate status id as the reader sees it."""
    return _WORKFLOW_LABELS.get(status, _humanise(status))


def final_verdict_badge_kind(verdict: str) -> str:
    """For ``ui/combined_view.py``'s ``FinalVerdict`` vocabulary (WARDEN -- Final Product
    Completion, section 2): a different colour per final-security-classification answer, never
    reused from ``outcome_badge_kind`` (a final verdict and a method's execution outcome answer
    different questions and must stay visually distinct)."""
    return {
        "malicious": "bad",
        "benign": "ok",
        "inconclusive": "neutral",
        "human_verification_required": "warn",
        "investigation_failed": "bad",
        "unable_to_classify": "neutral",
    }.get(verdict, "neutral")


# --- chart builders: each returns a Vega-Lite spec dict for st.vega_lite_chart ----------------

_BASE_CONFIG: dict[str, Any] = {
    "background": "transparent",
    "axis": {
        "labelColor": TEXT_MUTED,
        "titleColor": TEXT_MUTED,
        "gridColor": BORDER,
        "domainColor": BORDER,
        "tickColor": BORDER,
    },
    "legend": {"labelColor": TEXT_MUTED, "titleColor": TEXT_MUTED},
    "view": {"stroke": "transparent"},
    "title": {"color": TEXT},
}


def _chart(spec: dict[str, Any], *, height: int = 260) -> dict[str, Any]:
    return {
        "$schema": "https://vega.github.io/schema/vega-lite/v5.json",
        "config": _BASE_CONFIG,
        "height": height,
        "width": "container",
        "background": "transparent",
        **spec,
    }


def render_chart(spec: dict[str, Any]) -> None:
    st.vega_lite_chart(spec, width="stretch")


def donut_spec(
    data: list[dict[str, Any]], *, category: str, value: str, colors: dict[str, str]
) -> dict[str, Any]:
    """Disposition donut: one arc per category, coloured by the shared severity/verdict palette."""
    domain = list(colors)
    return _chart(
        {
            "data": {"values": data},
            "mark": {"type": "arc", "innerRadius": 60, "tooltip": True},
            "encoding": {
                "theta": {"field": value, "type": "quantitative"},
                "color": {
                    "field": category,
                    "type": "nominal",
                    "scale": {"domain": domain, "range": [colors[d] for d in domain]},
                    "legend": {"title": None},
                },
                "tooltip": [
                    {"field": category, "type": "nominal"},
                    {"field": value, "type": "quantitative"},
                ],
            },
        },
        height=280,
    )


def bar_spec(
    data: list[dict[str, Any]],
    *,
    category: str,
    value: str,
    title: str,
    category_title: str,
    value_title: str,
    color: str = CYAN,
) -> dict[str, Any]:
    """A simple sorted horizontal bar chart (severity/family/rule distribution)."""
    return _chart(
        {
            "data": {"values": data},
            "title": title,
            "mark": {"type": "bar", "tooltip": True, "color": color, "cornerRadiusEnd": 3},
            "encoding": {
                "y": {"field": category, "type": "nominal", "sort": "-x", "title": category_title},
                "x": {"field": value, "type": "quantitative", "title": value_title},
                "tooltip": [
                    {"field": category, "type": "nominal"},
                    {"field": value, "type": "quantitative"},
                ],
            },
        }
    )


def histogram_spec(
    values: list[float], *, bin_step: float, title: str, x_title: str, color: str = BLUE
) -> dict[str, Any]:
    """A binned histogram over ``values`` -- the range/step is explicit, never implied."""
    return _chart(
        {
            "data": {"values": [{"v": v} for v in values]},
            "title": title,
            "mark": {"type": "bar", "tooltip": True, "color": color},
            "encoding": {
                "x": {
                    "field": "v",
                    "bin": {"step": bin_step},
                    "type": "quantitative",
                    "title": x_title,
                },
                "y": {"aggregate": "count", "type": "quantitative", "title": "Count"},
                "tooltip": [{"aggregate": "count", "type": "quantitative", "title": "Count"}],
            },
        }
    )


def scatter_spec(
    data: list[dict[str, Any]],
    *,
    x: str,
    y: str,
    x_title: str,
    y_title: str,
    color_field: str | None = None,
    colors: dict[str, str] | None = None,
) -> dict[str, Any]:
    tooltip = [{"field": x}, {"field": y}]
    if color_field:
        tooltip.append({"field": color_field})
    encoding: dict[str, Any] = {
        "x": {"field": x, "type": "quantitative", "title": x_title},
        "y": {"field": y, "type": "quantitative", "title": y_title},
        "tooltip": tooltip,
    }
    if color_field and colors:
        domain = list(colors)
        encoding["color"] = {
            "field": color_field,
            "type": "nominal",
            "scale": {"domain": domain, "range": [colors[d] for d in domain]},
            "legend": {"title": None},
        }
    else:
        encoding["color"] = {"value": CYAN}
    return _chart(
        {
            "data": {"values": data},
            "mark": {"type": "circle", "size": 70, "opacity": 0.85, "tooltip": True},
            "encoding": encoding,
        }
    )


def timeseries_spec(
    data: list[dict[str, Any]], *, x: str, y: str, x_title: str, y_title: str, color: str = CYAN
) -> dict[str, Any]:
    return _chart(
        {
            "data": {"values": data},
            "mark": {"type": "line", "point": True, "color": color, "tooltip": True},
            "encoding": {
                "x": {"field": x, "type": "temporal", "title": x_title},
                "y": {"field": y, "type": "quantitative", "title": y_title},
                "tooltip": [{"field": x, "type": "temporal"}, {"field": y, "type": "quantitative"}],
            },
        }
    )


def heatmap_spec(
    data: list[dict[str, Any]], *, x: str, y: str, value: str, x_title: str, y_title: str
) -> dict[str, Any]:
    return _chart(
        {
            "data": {"values": data},
            "mark": {"type": "rect", "tooltip": True},
            "encoding": {
                "x": {"field": x, "type": "ordinal", "title": x_title},
                "y": {"field": y, "type": "ordinal", "title": y_title},
                "color": {
                    "field": value,
                    "type": "quantitative",
                    "scale": {"scheme": "blues"},
                    "legend": {"title": None},
                },
                "tooltip": [{"field": x}, {"field": y}, {"field": value}],
            },
        }
    )
