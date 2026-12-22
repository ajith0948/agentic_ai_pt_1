"""Ledger page: verify the audit hash chain and show the head hash plus anchor status (TASKS
T8.4, ARCHITECTURE §11.1, §12)."""

from __future__ import annotations

import streamlit as st

from warden.ui import components

st.set_page_config(page_title="WARDEN - Ledger", layout="wide")
components.render_ledger()
