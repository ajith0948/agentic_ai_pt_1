"""Metrics page: browse a `warden eval report` run's main results, ablation deltas and
calibration (TASKS T9.6, FR-UI-06, ARCHITECTURE §13.6)."""

from __future__ import annotations

import streamlit as st

from warden.ui import components

st.set_page_config(page_title="WARDEN - Metrics", layout="wide")
components.render_metrics()
