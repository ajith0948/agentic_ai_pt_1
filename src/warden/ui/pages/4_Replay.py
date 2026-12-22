"""Replay page: re-run a case deterministically and compare it against the ledger (TASKS T8.4,
ARCHITECTURE §11.3, §12)."""

from __future__ import annotations

import streamlit as st

from warden.ui import components

st.set_page_config(page_title="WARDEN - Replay", layout="wide")
components.render_replay()
