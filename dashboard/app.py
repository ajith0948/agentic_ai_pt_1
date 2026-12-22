"""WARDEN review dashboard — Page 1: Executive Overview (entry point).

Run with `streamlit run dashboard/app.py` from the repo root. Streamlit auto-discovers the sibling
`pages/` directory for the other five pages. See dashboard/README.md for exact launch commands.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import streamlit as st
import theme

import data

theme.setup_page("Executive Overview")

st.markdown(
    f"# 🛡️ {data.PROJECT['title']} "
    f"<span style='font-size:1.1rem;color:#9ca3af'>— {data.PROJECT['full_name']}</span>",
    unsafe_allow_html=True,
)
st.markdown(f"*“{data.PROJECT['tagline']}”*")
st.caption(
    f"{data.PROJECT['course']} · {data.PROJECT['team']} · snapshot {data.PROJECT['snapshot_date']}"
)

st.divider()

totals = data.task_totals()
test_results = data.TEST_RESULTS
done_pct = round(100 * totals["done"] / totals["total"])

c1, c2, c3, c4, c5 = st.columns(5)
c1.metric("Tasks done", f"{totals['done']} / {totals['total']}", f"{done_pct}%")
c2.metric("Phases fully complete", "7 / 13", "Phases 1-6 + 3")
c3.metric("Tests passing", f"{test_results['total_passed']}", "latest run, 0 failures")
c4.metric("Lint / types", "clean", "ruff + mypy, 0 issues")
c5.metric("KB chunks indexed", f"{data.KB_STATS['total_chunks']:,}", "ATT&CK + Sigma + ATLAS")

st.divider()

left, right = st.columns([3, 2], gap="large")

with left:
    theme.section_header("The problem")
    for point in data.PROBLEM_POINTS:
        st.markdown(f"- {point}")

    theme.section_header("What WARDEN does")
    st.markdown(
        "WARDEN takes an alert, investigates it like a Tier-1 analyst, and produces one of three "
        "outcomes: **auto-close** a false positive with evidence attached, **escalate** a "
        "suspicious/malicious alert with a ready-made case file, or **recommend containment** that "
        "only runs after a human signs off."
    )
    for pillar in data.PILLARS:
        with st.container(border=True):
            st.markdown(f"**{pillar['name']}**")
            st.markdown(pillar["means"])
            st.caption(pillar["enforced_by"])

with right:
    theme.section_header("Verified right now")
    st.markdown(
        f"""
- **{test_results["total_passed"]} tests passing** across unit, security and integration suites
  ({test_results["total_deselected"]} deselected — live-API tests, no network by design)
- **`ruff check`**: {data.LINT_RESULTS["ruff_check"]}
- **`ruff format --check`**: {data.LINT_RESULTS["ruff_format"]}
- **`mypy src`**: {data.LINT_RESULTS["mypy"]}
- **{len(data.SECURITY_TEST_FILES)} dedicated security test files**,
  {test_results["security"]["passed"]} tests, covering injection detection, the
  privileged-prompt boundary, approval signatures, ledger tamper-evidence and tool-broker policy
- **Retrieval eval**: Recall@5 = **{data.KB_STATS["recall_at_5"]:.2f}** on
  {data.KB_STATS["recall_at_5_queries"]} labelled queries
  (target ≥ {data.KB_STATS["recall_at_5_target"]:.2f})
- **One real detection run on disk**: {data.DETECTION_RUN["events_ingested"]:,} events ingested →
  {data.DETECTION_RUN["alerts_generated"]} alerts across 5 families
        """
    )

    theme.section_header("Milestones")
    for m_id, name, when, status in data.MILESTONES:
        st.markdown(f"{theme.chip(status)} **{m_id}** — {name} ({when})", unsafe_allow_html=True)

st.divider()
theme.section_header(
    "Completed, in progress, and pending",
    "Phase-by-phase detail is on the Roadmap & Status page.",
)
cols = st.columns(4)
labels = [
    ("done", "Done"),
    ("in_progress", "In progress"),
    ("blocked", "Blocked"),
    ("not_started", "Not started"),
]
for col, (key, label) in zip(cols, labels, strict=True):
    col.markdown(theme.chip(key), unsafe_allow_html=True)
    col.metric(label, totals[key])

st.caption(
    "Method: counts every TASKS.md checklist item except milestones (71 items). 'Blocked' items "
    "have a documented external dependency (live API keys, CI not yet run); 'in progress' is T7.7 "
    "only, whose code and tests are complete but whose TASKS.md tick is pending. See the Roadmap "
    "page for the full per-task table."
)
