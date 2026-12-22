"""Queue page: every detected alert and its triage outcome (TASKS T8.1, ARCHITECTURE §12)."""

from __future__ import annotations

import streamlit as st

from warden.ui import components

st.set_page_config(page_title="WARDEN - Queue", layout="wide")
components.render_queue()
