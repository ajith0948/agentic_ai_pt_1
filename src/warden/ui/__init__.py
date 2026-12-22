"""WARDEN's Streamlit analyst console (ARCHITECTURE §12, TASKS Phase 8).

Every page is read-only over recorded cases and the alert store, except for the few explicit
actions ARCHITECTURE §12 names (start a triage run, resume one with approvals, load a case) -- and
even those go through ``warden.graph.runner``. No page in this package calls an LLM or a tool
directly.
"""

from __future__ import annotations
