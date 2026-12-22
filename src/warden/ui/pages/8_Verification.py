"""Verification Center page: a fixed, allow-listed set of runnable checks (WARDEN judge-ready UI
pass, Page D)."""

from __future__ import annotations

import streamlit as st

from warden.ui import components, theme

st.set_page_config(page_title="WARDEN - Verification", layout="wide")
theme.inject_css()
components.render_verification()
