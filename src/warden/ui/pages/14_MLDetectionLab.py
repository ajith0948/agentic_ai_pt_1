"""ML Detection Lab page: the real, persisted IsolationForest's own training record and live
scoring of the real alert store against it (WARDEN -- Complete the Three Core Detection Methods,
section 8.C)."""

from __future__ import annotations

import streamlit as st

from warden.ui import components

st.set_page_config(page_title="WARDEN - ML Detection Lab", layout="wide")
components.render_ml_detection_lab()
