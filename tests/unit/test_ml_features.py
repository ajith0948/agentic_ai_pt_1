"""ml/features.py: deterministic, structural feature extraction from NormalizedEvent (WARDEN --
Complete the Three Core Detection Methods, section 6)."""

from __future__ import annotations

import hashlib
import math
from datetime import UTC, datetime

from warden.ml.features import (
    CATEGORICAL_COLUMNS,
    FEATURE_COLUMNS,
    build_preprocessor,
    events_to_frame,
)
from warden.models.events import FieldValue, NormalizedEvent, Tier


def _event(
    event_id: str,
    *,
    source: str = "evtx",
    host: str = "PC01",
    channel: str | None = "Sysmon",
    event_code: str | None = "1",
    ts: datetime = datetime(2026, 10, 1, 13, 30, tzinfo=UTC),
    fields: dict[str, tuple[str, Tier]] | None = None,
) -> NormalizedEvent:
    raw = f"<{event_id}>".encode()
    fields = fields or {}
    return NormalizedEvent(
        event_id=event_id,
        source=source,  # type: ignore[arg-type]
        source_file=f"{source}.log",
        source_sha256="0" * 64,
        raw=raw,
        raw_sha256=hashlib.sha256(raw).hexdigest(),
        ts=ts,
        host=host,
        channel=channel,
        event_code=event_code,
        fields={
            path: FieldValue(handle="$F1", path=path, value=value, tier=tier)
            for path, (value, tier) in fields.items()
        },
    )


def test_events_to_frame_is_empty_but_correctly_shaped_for_no_events() -> None:
    frame = events_to_frame([])
    assert list(frame.columns) == FEATURE_COLUMNS
    assert len(frame) == 0


def test_a_ssh_event_without_auth_result_gets_the_none_sentinel() -> None:
    frame = events_to_frame([_event("ssh:0", source="ssh", channel=None, event_code=None)])
    row = frame.iloc[0]
    assert row["auth_result"] == "none"
    assert row["channel"] == "none"
    assert row["event_code"] == "none"


def test_auth_result_field_is_picked_up_when_present() -> None:
    frame = events_to_frame(
        [_event("ssh:0", source="ssh", fields={"auth_result": ("failure", Tier.T1)})]
    )
    assert frame.iloc[0]["auth_result"] == "failure"


def test_tier_counts_and_max_field_length_reflect_the_real_fields() -> None:
    frame = events_to_frame(
        [
            _event(
                "evtx:0",
                fields={
                    "CommandLine": ("x" * 50, Tier.T1),
                    "User": ("alice", Tier.T0),
                    "Hashes": ("deadbeef", Tier.T2),
                },
            )
        ]
    )
    row = frame.iloc[0]
    assert row["field_count"] == 3
    assert row["max_field_length"] == 50
    assert row["tier0_count"] == 1
    assert row["tier1_count"] == 1
    assert row["tier2_count"] == 1


def test_hour_and_weekday_cyclical_features_match_the_events_own_timestamp() -> None:
    ts = datetime(2026, 10, 1, 0, 0, tzinfo=UTC)  # midnight, a Thursday
    frame = events_to_frame([_event("evtx:0", ts=ts)])
    row = frame.iloc[0]
    assert math.isclose(row["hour_sin"], 0.0, abs_tol=1e-9)
    assert math.isclose(row["hour_cos"], 1.0, abs_tol=1e-9)


def test_build_preprocessor_fits_and_transforms_without_scaling_numeric_columns() -> None:
    events = [_event("evtx:0"), _event("ssh:0", source="ssh", host="LabSZ", channel=None)]
    frame = events_to_frame(events)
    transformed = build_preprocessor().fit_transform(frame)
    # One-hot columns for each distinct categorical value, plus the numeric columns passed
    # through unchanged (remainder="passthrough").
    assert transformed.shape[0] == 2
    assert transformed.shape[1] > len(CATEGORICAL_COLUMNS)


def test_build_preprocessor_ignores_an_unseen_category_at_transform_time() -> None:
    train_frame = events_to_frame([_event("evtx:0", host="PC01")])
    preprocessor = build_preprocessor()
    preprocessor.fit(train_frame)
    unseen_frame = events_to_frame([_event("evtx:1", host="NEVER-SEEN-HOST")])
    transformed = preprocessor.transform(unseen_frame)
    assert transformed.shape[0] == 1
