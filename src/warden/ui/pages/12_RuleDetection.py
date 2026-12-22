"""Rule Detection page: real counts by rule, attack category, severity and time from the most
recently recorded `warden detect` pass (WARDEN -- Complete the Three Core Detection Methods,
section 8.A)."""

from __future__ import annotations

import streamlit as st

from warden.ui import components

st.set_page_config(page_title="WARDEN - Rule Detection", layout="wide")
components.render_rule_detection()
