"""Case page: timeline, injection findings, claims and the gate's reasoning (TASKS T8.2,
ARCHITECTURE §12). Picks a case from ``?case_id=`` in the URL if present, else a selectbox."""

from __future__ import annotations

import streamlit as st

from warden.ui import components

st.set_page_config(page_title="WARDEN - Case", layout="wide")
components.render_case()
