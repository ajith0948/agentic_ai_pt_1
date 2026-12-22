"""Human Review & Judge Demo page: a reviewer's second opinion plus a reproducible offline/live
demo workflow (WARDEN judge-ready UI pass, Page G)."""

from __future__ import annotations

import streamlit as st

from warden.ui import components, theme

st.set_page_config(page_title="WARDEN - Human Review", layout="wide")
theme.inject_css()
components.render_human_review()
