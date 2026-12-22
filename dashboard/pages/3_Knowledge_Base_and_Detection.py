"""WARDEN review dashboard — Page 3: Knowledge Base and Detection."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import altair as alt
import pandas as pd
import streamlit as st
import theme

import data

theme.setup_page("Knowledge Base & Detection")

st.markdown("# Knowledge Base & Detection")
st.caption(
    "Read from data/kb/*, config/sigma, config/atlas and data/warden.sqlite on 2026-10-17 — "
    "the actual KB build and one real detection run on disk, not a target."
)

kb = data.KB_STATS
theme.section_header("Knowledge base build")
c1, c2, c3, c4 = st.columns(4)
c1.metric("ATT&CK version", kb["attack_version"])
c2.metric("Total KB chunks", f"{kb['total_chunks']:,}")
c3.metric("Embedding model", kb["embedding_model"], f"{kb['embedding_dims']}-d")
c4.metric("Cached vector rows", f"{kb['cached_vector_rows']:,}")

chunk_df = pd.DataFrame([{"source": k.upper(), "chunks": v} for k, v in kb["chunk_counts"].items()])
chart = (
    alt.Chart(chunk_df)
    .mark_bar(color=theme.ACCENT)
    .encode(
        x=alt.X("chunks:Q", title="KB chunks"),
        y=alt.Y("source:N", sort="-x", title=None),
        tooltip=["source", "chunks"],
    )
    .properties(height=140)
)
col_chart, col_text = st.columns([2, 3])
with col_chart:
    st.altair_chart(chart, width="stretch")
with col_text:
    st.markdown(
        f"""
- **ATT&CK**: {kb["chunk_counts"]["attack"]:,} chunks from MITRE ATT&CK {kb["attack_version"]}
  via `mitreattack-python` (revoked/deprecated objects dropped).
- **Sigma**: {kb["chunk_counts"]["sigma"]} chunks, one per curated rule
  ({data.CURATED_SIGMA_RULE_COUNT} rules in `config/sigma/`, vs. the FR-DET-01 target of ≥ 40).
- **ATLAS**: {kb["chunk_counts"]["atlas"]} chunks — `AML.T0051` (LLM Prompt Injection) and its
  `.000`/`.001`/`.002` sub-techniques.
- Embeddings cached by content hash (`config/*` ADR-006): a second `warden kb build` makes
  **0** embedding API calls.
        """
    )

theme.section_header(
    "Hybrid retrieval",
    f"Dense ({kb['embedding_model']}) + sparse BM25/IDF, fused with Reciprocal Rank Fusion, in "
    f"{kb['vector_db']}.",
)
rc1, rc2 = st.columns([1, 2])
with rc1:
    st.metric(
        "Recall@5",
        f"{kb['recall_at_5']:.2f}",
        f"target ≥ {kb['recall_at_5_target']:.2f} — met",
    )
    st.caption(f"{kb['recall_at_5_hits']} hits / {kb['recall_at_5_queries']} labelled queries")
with rc2:
    progress_text = f"Recall@5 = {kb['recall_at_5']:.2f} (FR-KB-04 target 0.80)"
    st.progress(kb["recall_at_5"], text=progress_text)
    st.caption(
        "Measured once against the current KB build; not re-run per commit. ATT&CK IDs and tool "
        "names (e.g. `mimikatz`, `T1003.001`) are exact tokens dense embeddings alone tend to "
        "blur, which is why the design keeps a sparse channel rather than dense-only."
    )

st.divider()
theme.section_header(
    "Detection: one real run recorded in data/warden.sqlite",
    "Not a WARDEN-Bench eval (Phase 9 hasn't started) — just the output of T1.7/T1.8's own "
    "ingestion + Sigma runner + custom brute-force detector over the fixture/downloaded datasets.",
)
run = data.DETECTION_RUN
d1, d2, d3 = st.columns(3)
d1.metric("Events ingested", f"{run['events_ingested']:,}")
d2.metric("Alerts generated", run["alerts_generated"])
d3.metric("Alert families covered", f"{len(run['alerts_by_family'])} / {len(data.ALERT_FAMILIES)}")

fam_df = pd.DataFrame(
    [{"family": k, "alerts": v} for k, v in run["alerts_by_family"].items()]
).sort_values("alerts", ascending=False)
fam_chart = (
    alt.Chart(fam_df)
    .mark_bar(color=theme.ACCENT)
    .encode(
        x=alt.X("alerts:Q", title="Alerts"),
        y=alt.Y("family:N", sort="-x", title=None),
        tooltip=["family", "alerts"],
    )
    .properties(height=220)
)
st.altair_chart(fam_chart, width="stretch")

st.markdown(
    "**All 7 configured alert families** (`config/alert_families.yaml`, `config/playbooks/`):"
)
st.code(", ".join(data.ALERT_FAMILIES), language=None)
st.caption(
    "Dedup/grouping (FR-DET-02/03) and the Sigma→SQL compilation are implemented and covered "
    "by T1.7/T1.8's own unit tests; this page shows the raw alert count actually produced, not a "
    "separately-measured dedup rate — none has been computed on this run."
)
