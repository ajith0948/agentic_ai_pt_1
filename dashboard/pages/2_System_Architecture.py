"""WARDEN review dashboard — Page 2: System Architecture."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pandas as pd
import streamlit as st
import theme

import data

theme.setup_page("System Architecture")

st.markdown("# System Architecture")
st.caption(
    "Nodes, status and data flow, read directly from ARCHITECTURE.md §5 and "
    "src/warden/graph/build.py on 2026-10-17."
)

theme.section_header("30-second version")
st.code(
    """
 raw logs ──► Normalize + provenance tags ──► Sigma detection ──► ALERT
                                                                    │
 ┌──────────────────────────────── WARDEN triage graph (LangGraph) ─┴───────────────┐
 │ 1 SANITIZER        provenance check · injection sentinel · spotlighting · fast-path│
 │                    known-benign suppression (trusted fields only)                  │
 │   └─ Field Analyst (QUARANTINED LLM, no tools, enum-only output)                   │
 │ 2 EVIDENCE GATHERER  plan-then-execute playbook over MCP tools                     │
 │                    (event store · process tree · VirusTotal · AbuseIPDB · assets)  │
 │ 3 BEHAVIORAL ANALYST (PRIVILEGED LLM)  maps evidence → ATT&CK via hybrid RAG        │
 │ 4 ADJUDICATOR (PRIVILEGED LLM) → verdict + claims ──► CITATION VERIFIER (code)      │
 │ 5 CALIBRATION & SAFETY GATE (code)  evidence score + policy → close / escalate /    │
 │                    request human approval ──► mock EDR action ──► report           │
 └─────────────────────────── every step appended to SHA-256 hash-chained ledger ─────┘
    """,
    language=None,
)

theme.section_header(
    "Graph diagram (ARCHITECTURE §5.2)",
    "Routing rule: any node that records an error goes to needs_human instead of its normal edge.",
)
st.markdown(
    """
```mermaid
flowchart TD
  START([START]) --> load_case --> sentinel --> fast_path
  fast_path -->|suppressed| report
  fast_path -->|continue| field_analyst --> plan --> gather --> retrieve_kb
  retrieve_kb --> behavioral_analyst --> adjudicator --> citation_verifier
  citation_verifier -->|ok| gate
  citation_verifier -->|fixable, attempts<2| adjudicator
  citation_verifier -->|unfixable| needs_human
  gate -->|auto_close / escalate| report
  gate -->|request_approval| human_review
  gate -->|auto_execute| execute
  human_review -->|approved| execute
  human_review -->|denied| report
  execute --> report
  needs_human --> report
  report --> END([END])
```
"""
)

theme.section_header(
    "Node-by-node status",
    "T7.8 is done: src/warden/graph/build.py's DEFAULT_STAGES now points every node from "
    "field_analyst through needs_human at its real, independently tested implementation — the "
    "'real vs. stub' split the M1 skeleton left behind no longer exists.",
)
node_df = pd.DataFrame(
    data.GRAPH_NODES, columns=["Node", "Stage", "Type", "Implementation", "Graph wiring"]
)
st.dataframe(
    node_df,
    width="stretch",
    hide_index=True,
    column_config={
        "Implementation": st.column_config.TextColumn(
            help="real = implemented and unit/integration tested"
        ),
        "Graph wiring": st.column_config.TextColumn(
            help="wired = live in build.py's DEFAULT_STAGES, confirmed by T7.8"
        ),
    },
)
real_n = sum(1 for *_, impl, _ in data.GRAPH_NODES if impl == "real")
wired_n = sum(1 for *_, wiring in data.GRAPH_NODES if wiring == "wired")
c1, c2, c3 = st.columns(3)
c1.metric("Nodes with real, tested logic", f"{real_n} / {len(data.GRAPH_NODES)}")
c2.metric("Nodes wired into the live graph", f"{wired_n} / {len(data.GRAPH_NODES)}")
c3.metric("Next buildable task", "none", "T7.8 done; Phase 9+ blocked on human data/live spend")

theme.section_header("The three security pillars")
for pillar in data.PILLARS:
    with st.container(border=True):
        st.markdown(f"### {pillar['name']}")
        st.markdown(f"**What it means:** {pillar['means']}")
        st.markdown(f"**Enforced by:** {pillar['enforced_by']}")

theme.section_header(
    "Components referenced in this architecture",
    "Implementation status per component, from TASKS.md phase ownership.",
)
components = [
    ("Alert ingestion & event store (SQLite)", "Phase 1", "done"),
    ("Sigma detection + alert grouping/dedup", "Phase 1", "done"),
    ("SIEM adapter interface (local SQLite; Splunk/Wazuh optional)", "Phase 1 / 11", "done"),
    ("LangGraph triage workflow (nodes)", "Phase 6-7", "done"),
    ("LangGraph triage workflow (graph assembly)", "T7.8", "done"),
    ("Knowledge base & hybrid retrieval", "Phase 4", "done"),
    ("Tool validation & security policy", "Phase 5", "done"),
    ("Tool Broker & MCP servers", "Phase 5", "done"),
    ("Threat-intelligence clients (VirusTotal, AbuseIPDB)", "Phase 5", "done"),
    ("Playbook planning & execution", "Phase 5-6", "done"),
    ("Mock response tools & approval verification", "Phase 5 / 7", "done"),
    ("Privileged-view builder & evidence processing", "Phase 6", "done"),
    ("Streamlit analyst console (Queue/Case/Approvals/Replay)", "Phase 8", "done"),
    ("Evaluation harness & WARDEN-Bench", "Phase 9", "blocked"),
    ("External benchmark adapters (OpenSec, LogInject-1.0)", "Phase 10", "blocked"),
]
comp_df = pd.DataFrame(components, columns=["Component", "Owning phase", "Status"])
st.dataframe(comp_df, width="stretch", hide_index=True)
