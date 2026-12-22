"""Combined Results page: the real, live-joined per-incident table across rule-based detection,
the multi-agent investigation and the ML model (WARDEN -- Complete the Three Core Detection
Methods, Phase 4: Cross-Method Correlation and Combined Results Dashboard)."""

from __future__ import annotations

import streamlit as st

from warden.ui import components

st.set_page_config(page_title="WARDEN - Combined Results", layout="wide")
components.render_combined_results()
