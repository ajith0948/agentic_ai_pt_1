"""WARDEN review dashboard — Page 4: Security and Governance."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pandas as pd
import streamlit as st
import theme

import data

theme.setup_page("Security & Governance")

st.markdown("# Security & Governance")
st.caption(
    "Every control below is backed by a named source file and a named test file in this repo — "
    "not claimed complete just because it appears in ARCHITECTURE.md."
)

theme.section_header("Defense-in-depth pipeline")
pipeline_df = pd.DataFrame(
    data.SECURITY_PIPELINE, columns=["Stage", "What it does", "Source", "Tests"]
)
st.dataframe(pipeline_df, width="stretch", hide_index=True, height=450)

theme.section_header(
    "Action catalogue & approval tiers (config/policy.yaml)",
    "Tier ≥ 2 actions always require a human, regardless of the evidence score.",
)
action_df = pd.DataFrame(data.ACTION_CATALOGUE, columns=["Action", "Tier", "Reversible", "Notes"])
st.dataframe(action_df, width="stretch", hide_index=True)

theme.section_header(
    "Deterministic evidence score (E_d) — never LLM confidence",
    "ADR-011: restraint is enforced outside the model. The gate is plain code over five weighted, "
    "code-computed slots.",
)
slot_df = pd.DataFrame(data.EVIDENCE_SLOTS, columns=["Slot", "Weight", "Score computation"])
st.dataframe(slot_df, width="stretch", hide_index=True)
st.caption(
    "Injection findings are excluded from every slot above by construction — an attacker cannot "
    "manufacture a fake injection to either trigger or block containment (defeats adversary A3)."
)

theme.section_header(
    "Fail-closed behaviour",
    "CLAUDE.md rule 3 and NFR-05: any node error or unfixable verification routes to needs_human — "
    "triage never silently returns benign on error.",
)
st.markdown(
    """
- An uncaught exception inside any node is captured by the `@node` decorator into a `NodeError`
  and routed to `needs_human` — confirmed by a dedicated regression test this session proving a
  real LangGraph control-flow signal (`GraphInterrupt`) is *not* mistaken for an application error.
- A gate outcome this graph doesn't recognise also routes to `needs_human` (never defaults to a
  benign close).
- Approval tampering (bad signature, wrong verdict hash, replayed nonce, unknown approver) is
  refused **before** the mock tool is ever called, and logged.
"""
)
