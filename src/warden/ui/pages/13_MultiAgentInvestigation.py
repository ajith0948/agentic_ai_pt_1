"""Multi-Agent Investigation page: real per-case outcomes, per-agent execution status and
tool-call tallies (WARDEN -- Complete the Three Core Detection Methods, section 8.B)."""

from __future__ import annotations

import streamlit as st

from warden.ui import components

st.set_page_config(page_title="WARDEN - Multi-Agent Investigation", layout="wide")
components.render_multi_agent_investigation()
