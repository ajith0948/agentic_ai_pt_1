"""Detection Loss & Pipeline Efficiency page: real stage counts, losses, latency and cost where
measurable (WARDEN judge-ready UI pass, Page F)."""

from __future__ import annotations

import streamlit as st

from warden.ui import components, theme

st.set_page_config(page_title="WARDEN - Pipeline", layout="wide")
theme.inject_css()
components.render_pipeline()
