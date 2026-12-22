"""WARDEN review dashboard — Page 6: Roadmap and Project Status."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import altair as alt
import pandas as pd
import streamlit as st
import theme

import data

theme.setup_page("Roadmap & Status")

st.markdown("# Roadmap & Project Status")
st.caption(
    "Every row below is transcribed directly from TASKS.md's own checkbox state on 2026-10-17 — "
    "this page does not infer status from the plan or from how the work 'should' be going."
)

totals = data.task_totals()
c1, c2, c3, c4 = st.columns(4)
c1.metric("Done", totals["done"])
c2.metric("In progress", totals["in_progress"])
c3.metric("Blocked", totals["blocked"])
c4.metric("Not started", totals["not_started"])
st.caption(
    f"{totals['done']} / {totals['total']} tracked tasks done "
    f"({round(100 * totals['done'] / totals['total'])}%). Method: counts every TASKS.md checklist "
    "item except the 4 milestones (M1-M4, shown separately below). A task counts as 'blocked' only "
    "when TASKS.md's own Status note names a specific external dependency; there is no task marked "
    "'at risk' or similar that isn't one of the four statuses here."
)

theme.section_header("Milestones")
m_cols = st.columns(4)
for col, (m_id, name, when, status) in zip(m_cols, data.MILESTONES, strict=True):
    with col:
        st.markdown(theme.chip(status), unsafe_allow_html=True)
        st.markdown(f"**{m_id} — {name}**")
        st.caption(when)

theme.section_header(
    "Phase-by-phase progress",
    "Stacked by status; hover a segment for the exact count.",
)
phase_rows = data.phase_progress()
phase_long = []
for row in phase_rows:
    for status in ("done", "in_progress", "blocked", "not_started"):
        if row[status]:
            phase_long.append({"phase": row["phase"], "status": status, "count": row[status]})
phase_df = pd.DataFrame(phase_long)
status_order = ["done", "in_progress", "blocked", "not_started"]
chart = (
    alt.Chart(phase_df)
    .mark_bar()
    .encode(
        y=alt.Y("phase:N", sort=data.PHASE_ORDER, title=None),
        x=alt.X("count:Q", title="Tasks"),
        color=alt.Color(
            "status:N",
            scale=alt.Scale(
                domain=status_order,
                range=[theme.GOOD, theme.WARN, theme.BAD, theme.MUTED],
            ),
            legend=alt.Legend(title="Status"),
        ),
        order=alt.Order("status:N", sort="ascending"),
        tooltip=["phase", "status", "count"],
    )
    .properties(height=420)
)
st.altair_chart(chart, width="stretch")

theme.section_header("Full task table", "Filter by status to drill in.")
status_filter = st.multiselect(
    "Status",
    options=["done", "in_progress", "blocked", "not_started"],
    default=["in_progress", "blocked", "not_started"],
    format_func=lambda s: theme.STATUS_LABELS[s],
)
task_df = pd.DataFrame(data.TASKS, columns=["ID", "Phase", "Task", "Status", "Note"])
if status_filter:
    task_df = task_df[task_df["Status"].isin(status_filter)]
st.dataframe(
    task_df,
    width="stretch",
    hide_index=True,
    height=480,
    column_config={
        "Status": st.column_config.TextColumn(width="small"),
        "Note": st.column_config.TextColumn(width="large"),
    },
)

theme.section_header("Known gaps and technical debt")
for gap in data.KNOWN_GAPS:
    st.markdown(f"- {gap}")

theme.section_header("Next priorities, in dependency order")
st.markdown(
    """
Phases 0-8 are code-complete (T0.4/T0.5 excepted — see gaps above), and every Phase 9/10 task has
real, tested tooling. What is left is not more code to write; it is two external dependencies,
neither of which this session can grant itself:

1. **Human labelling (T9.1).** Ingest the full ~300-alert dataset across >= 6 families, then have
   two people independently label the `suspicious` candidates and anything auto-labelling can't
   resolve. Today only 46 real alerts exist (29 auto-labelled benign, 17 awaiting a human call).
   Every downstream Phase 9/10 "Done when" (T9.2-T9.4, T9.6-T9.8, T10.1's gate-vs-B0, T10.2's ISR)
   is one real, authorized harness/adapter call away from satisfied once this lands — no new
   adapter, generator, or report code is needed.
2. **Explicit authorization to spend on live LLM calls.** Needed for M2's 20-dev-alert record run,
   T9.8's final runs, and T10.1/T10.2's own live measurements. This project's own standing rule is
   to never make a billed call without that authorization being asked for and given separately —
   so it stays unrequested until asked for.
3. **Once both land**, Phase 11 (stretch SIEM adapters) becomes in-order per TASKS.md's own "only
   after M3 if ahead" gate, and Phase 12 (final report, demo, viva) can finally cite real measured
   numbers instead of targets.
"""
)
