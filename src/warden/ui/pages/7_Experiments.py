"""Experiments and Results page: real evaluation-harness runs and operational run history
(WARDEN judge-ready UI pass, Page C)."""

from __future__ import annotations

import streamlit as st

from warden.ui import components, theme

st.set_page_config(page_title="WARDEN - Experiments", layout="wide")
theme.inject_css()
components.render_experiments()
