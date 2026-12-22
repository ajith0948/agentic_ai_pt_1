"""Shared page chrome for every dashboard page: config, CSS, header, status chips.

Each Streamlit multipage script runs independently, so every page module calls `setup_page()`
first thing. Keeping it in one place means the dark SOC-console look (and the demo-mode banner)
stays identical across all six pages without copy-pasting CSS into each one.
"""

from __future__ import annotations

import streamlit as st

ACCENT = "#38bdf8"
GOOD = "#22c55e"
WARN = "#f59e0b"
BAD = "#ef4444"
MUTED = "#6b7280"

STATUS_COLORS = {
    "done": GOOD,
    "in_progress": WARN,
    "blocked": BAD,
    "not_started": MUTED,
    "real": GOOD,
    "stub": WARN,
    "wired": GOOD,
}

STATUS_LABELS = {
    "done": "Done",
    "in_progress": "In progress",
    "blocked": "Blocked",
    "not_started": "Not started",
    "real": "Real, tested",
    "stub": "M1 stub",
    "wired": "Wired into graph",
}

_CSS = f"""
<style>
    .block-container {{ padding-top: 2rem; max-width: 1200px; }}
    h1, h2, h3 {{ letter-spacing: -0.01em; }}
    [data-testid="stMetricValue"] {{ font-size: 1.65rem; }}
    .wd-chip {{
        display: inline-block; padding: 0.15rem 0.6rem; border-radius: 999px;
        font-size: 0.78rem; font-weight: 600; letter-spacing: 0.02em;
    }}
    .wd-card {{
        background: rgba(255,255,255,0.03); border: 1px solid rgba(255,255,255,0.08);
        border-radius: 0.6rem; padding: 1rem 1.2rem; margin-bottom: 0.8rem;
    }}
    .wd-demo-banner {{
        background: rgba(56,189,248,0.10); border: 1px solid rgba(56,189,248,0.35);
        border-radius: 0.5rem; padding: 0.55rem 1rem; font-size: 0.85rem;
        margin-bottom: 1.2rem; color: #cbd5e1;
    }}
    .wd-accent {{ color: {ACCENT}; }}
    code {{ color: #e5e7eb; }}
</style>
"""


def setup_page(title: str, icon: str = "shield") -> None:
    st.set_page_config(page_title=f"WARDEN — {title}", page_icon="🛡️", layout="wide")
    st.markdown(_CSS, unsafe_allow_html=True)
    st.markdown(
        '<div class="wd-demo-banner">🛡️ <strong>Project demonstration dashboard</strong> — '
        "not a live SOC monitoring console. Every figure shown is read from this repository's own "
        "code, config, tests and data on 2026-10-17; targets are labelled as targets, not results."
        "</div>",
        unsafe_allow_html=True,
    )


def chip(status: str) -> str:
    color = STATUS_COLORS.get(status, MUTED)
    label = STATUS_LABELS.get(status, status)
    return (
        f'<span class="wd-chip" style="background:{color}26;color:{color};'
        f'border:1px solid {color}66;">{label}</span>'
    )


def section_header(title: str, subtitle: str = "") -> None:
    st.markdown(f"## {title}")
    if subtitle:
        st.caption(subtitle)
