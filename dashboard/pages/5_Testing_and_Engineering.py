"""WARDEN review dashboard — Page 5: Testing and Engineering."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import altair as alt
import pandas as pd
import streamlit as st
import theme

import data

theme.setup_page("Testing & Engineering")

st.markdown("# Testing & Engineering")
st.caption(
    "Live `uv run pytest` / `ruff` / `mypy` run against this exact tree, 2026-10-17. No numbers "
    "below are estimated."
)

tr = data.TEST_RESULTS
c1, c2, c3, c4 = st.columns(4)
c1.metric("Tests passing", tr["total_passed"])
c2.metric("Tests deselected (live)", tr["total_deselected"], "no network by design")
c3.metric("Failures", 0)
c4.metric("Full suite wall time", f"{tr['wall_time_s']:.0f} s")

theme.section_header("Coverage by suite")
suite_stats = (
    ("unit", tr["unit"]),
    ("security", tr["security"]),
    ("integration", tr["integration"]),
)
suite_df = pd.DataFrame(
    [
        {
            "suite": suite,
            "passed": stats["passed"],
            "deselected": stats["deselected"],
            "files": stats["files"],
        }
        for suite, stats in suite_stats
    ]
)
col_chart, col_table = st.columns([2, 3])
with col_chart:
    chart = (
        alt.Chart(suite_df)
        .mark_bar(color=theme.ACCENT)
        .encode(
            x=alt.X("passed:Q", title="Tests passing"),
            y=alt.Y("suite:N", sort="-x", title=None),
            tooltip=["suite", "passed", "deselected", "files"],
        )
        .properties(height=160)
    )
    st.altair_chart(chart, width="stretch")
with col_table:
    st.dataframe(suite_df, width="stretch", hide_index=True)
st.caption(f"{tr['deselected_reason']}")

theme.section_header("Lint & type checking")
lc1, lc2, lc3 = st.columns(3)
lc1.metric("ruff check", "0 issues")
lc2.metric("ruff format --check", "0 reformats")
lc3.metric("mypy src", "0 errors", "119 source files")
strict_modules = "`, `".join(data.LINT_RESULTS["mypy_strict_modules"])
st.markdown(
    f"""
- `uv run ruff check .` → **{data.LINT_RESULTS["ruff_check"]}**
- `uv run ruff format --check .` → **{data.LINT_RESULTS["ruff_format"]}**
- `uv run mypy src` → **{data.LINT_RESULTS["mypy"]}**
- `mypy` runs in `--strict` mode specifically on: `{strict_modules}`
  — the modules CLAUDE.md rule 2 calls out as the actual security guarantees.
"""
)

theme.section_header(
    "Security test suite in detail",
    f"{tr['security']['files']} dedicated files, {tr['security']['passed']} tests, all passing.",
)
sec_df = pd.DataFrame(data.SECURITY_TEST_FILES, columns=["File", "What it establishes"])
st.dataframe(sec_df, width="stretch", hide_index=True, height=420)

theme.section_header("What remains unrun, and why")
st.markdown(
    f"""
- **{tr["total_deselected"]} tests marked `@pytest.mark.live`** are skipped in every default run —
  they would hit real Gemini/Groq/VirusTotal/AbuseIPDB endpoints. This is by design
  (CLAUDE.md rule 7, IMPLEMENTATION_PLAN §6 working agreement #3): the project ships without
  requiring API keys to verify correctness.
- `warden doctor --live --list-models` (T0.4) is written and offline-tested, but has not been run
  against real keys in this environment.
- No `uv run pytest --cov=warden` coverage percentage is published on this dashboard — NFR-10 sets
  a target (≥ 80% on `models`/`security`/`governance`, ≥ 60% overall) but no coverage run has
  been recorded in this tree, so a number here would be invented. Run
  `uv run pytest --cov=warden --cov-report=term-missing` to get a real one.
- Evaluation-harness tests (Phase 9: WARDEN-Bench, baselines, ablations, metrics) don't exist yet —
  that phase hasn't started.
"""
)
