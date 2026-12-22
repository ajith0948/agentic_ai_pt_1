"""Overview page: real-time KPIs and charts over the alert store (WARDEN 2.0 redesign, B2/B3)."""

from __future__ import annotations

import streamlit as st

from warden.ui import components, theme

st.set_page_config(page_title="WARDEN - Overview", layout="wide")
theme.inject_css()
components.render_overview()
