"""Approvals page: pending actions, sign locally, resume the graph (TASKS T8.3,
ARCHITECTURE §11.2, §12)."""

from __future__ import annotations

import streamlit as st

from warden.ui import components

st.set_page_config(page_title="WARDEN - Approvals", layout="wide")
components.render_approvals()
