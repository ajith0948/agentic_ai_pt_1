"""Evaluation and Detection Accuracy page: honest TP/FP/TN/FN, precision/recall/F1, confusion
matrix -- only when real ground truth and a real run exist (WARDEN judge-ready UI pass, Page E)."""

from __future__ import annotations

import streamlit as st

from warden.ui import components, theme

st.set_page_config(page_title="WARDEN - Evaluation", layout="wide")
theme.inject_css()
components.render_evaluation()
