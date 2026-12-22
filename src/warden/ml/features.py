"""Feature extraction for the ML anomaly detector (WARDEN -- Complete the Three Core Detection
Methods, section 6/C): turns a ``NormalizedEvent`` into one flat row a tree-based model can fit.

Every feature is structural or contextual (source/host/channel/event_code/time-of-day/field
counts/tiers/lengths) -- never the literal *content* of a T1/T2 field value. This is not required
by CLAUDE.md rule 1 (nothing here reaches an LLM prompt), but it keeps the model from memorising
specific attacker-chosen strings instead of learning real structural anomalies, and it means a
feature never needs its own tier-aware handling the way a prompt payload would.
"""

from __future__ import annotations

import math
from collections.abc import Sequence

import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.preprocessing import OneHotEncoder

from warden.models.events import NormalizedEvent, Tier

CATEGORICAL_COLUMNS = ["source", "host", "channel", "event_code", "auth_result"]
NUMERIC_COLUMNS = [
    "hour_sin",
    "hour_cos",
    "weekday_sin",
    "weekday_cos",
    "field_count",
    "raw_length",
    "max_field_length",
    "tier0_count",
    "tier1_count",
    "tier2_count",
]
FEATURE_COLUMNS = CATEGORICAL_COLUMNS + NUMERIC_COLUMNS


def _row(event: NormalizedEvent) -> dict[str, object]:
    hour = event.ts.hour + event.ts.minute / 60
    weekday = event.ts.weekday()
    tier_counts = {Tier.T0: 0, Tier.T1: 0, Tier.T2: 0}
    max_len = 0
    for field in event.fields.values():
        tier_counts[field.tier] += 1
        max_len = max(max_len, len(field.value))
    auth_result = event.fields["auth_result"].value if "auth_result" in event.fields else "none"
    return {
        "source": event.source,
        "host": event.host,
        "channel": event.channel or "none",
        "event_code": event.event_code or "none",
        "auth_result": auth_result,
        "hour_sin": math.sin(2 * math.pi * hour / 24),
        "hour_cos": math.cos(2 * math.pi * hour / 24),
        "weekday_sin": math.sin(2 * math.pi * weekday / 7),
        "weekday_cos": math.cos(2 * math.pi * weekday / 7),
        "field_count": len(event.fields),
        "raw_length": len(event.raw),
        "max_field_length": max_len,
        "tier0_count": tier_counts[Tier.T0],
        "tier1_count": tier_counts[Tier.T1],
        "tier2_count": tier_counts[Tier.T2],
    }


def events_to_frame(events: Sequence[NormalizedEvent]) -> pd.DataFrame:
    """One row per event, columns exactly ``FEATURE_COLUMNS`` in that order. An empty ``events``
    still yields a correctly-shaped, zero-row frame rather than failing."""
    return pd.DataFrame([_row(event) for event in events], columns=FEATURE_COLUMNS)


def build_preprocessor() -> ColumnTransformer:
    """A fresh (unfit) column transformer: one-hot the categorical columns (unseen categories at
    inference time are ignored, not an error -- a host or event code the model never trained on
    simply contributes no categorical signal) and pass the numeric columns through unchanged.
    IsolationForest is tree-based, so the numeric columns need no scaling."""
    return ColumnTransformer(
        [("categorical", OneHotEncoder(handle_unknown="ignore"), CATEGORICAL_COLUMNS)],
        remainder="passthrough",
    )
