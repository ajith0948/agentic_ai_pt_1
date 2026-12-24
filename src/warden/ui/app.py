"""WARDEN analyst console entry point (TASKS T8.1, ARCHITECTURE §12, §12.8).

Opens directly on the results dashboard: five primary sidebar sections declared via
``st.navigation`` -- Overview, Rule Detection, Multi-Agent Investigation, ML Detection, Combined
Decision -- rendered by ``demo_view`` from the measured results that ``results_data`` loads from the
benchmark report's ``summary.json``, and nothing else.

This entry point imports neither ``components`` (the live pages) nor anything that reaches the data
directory, the pipeline, a model provider or the background worker: it never touches persisted
cases, checkpoints, the audit ledger or the knowledge base, and it does not start the triage worker
(``WARDEN_WORKER_ENABLED`` is not consulted here). The live pages still exist, unchanged, as the
standalone scripts under ``pages/`` (and in ``components``), each with its own ``AppTest`` entry
point (``tests/integration/test_ui_pages.py``); ``st.navigation`` suppresses Streamlit's own
discovery of ``pages/``, so this app never reaches them.

Run with ``uv run warden ui`` or directly via ``uv run streamlit run src/warden/ui/app.py``.
"""

from __future__ import annotations

import streamlit as st

from warden.ui import demo_view, theme

st.set_page_config(page_title="WARDEN", layout="wide", page_icon=":material/shield:")
theme.inject_css()
theme.sidebar_brand()
st.navigation(demo_view.pages()).run()
