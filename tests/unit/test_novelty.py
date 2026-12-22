"""ml/novelty.py: the benign-only novelty score (ARCHITECTURE 17.5, FR-ML2-02)."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta

import pytest

from warden.ml.novelty import alert_novelty, train_novelty
from warden.ml.train import TrainError
from warden.models.events import FieldValue, NormalizedEvent, Tier


def _event(
    index: int,
    *,
    host: str = "host-a",
    ts: datetime | None = None,
    value: str | None = None,
    channel: str | None = None,
    event_code: str | None = None,
) -> NormalizedEvent:
    raw = f"<record {index:04d}>".encode()
    text = "x" * (1 + index % 7) if value is None else value
    return NormalizedEvent(
        event_id=f"src:{index}",
        source="json",
        source_file="some.log",
        source_sha256="0" * 64,
        raw=raw,
        raw_sha256=hashlib.sha256(raw).hexdigest(),
        ts=ts or datetime(2026, 10, 1, 12, tzinfo=UTC) + timedelta(minutes=index),
        host=host,
        channel=channel,
        event_code=event_code,
        fields={
            "auth_result": FieldValue(handle="$F1", path="auth_result", value=text, tier=Tier.T1)
        },
    )


def _benign(n: int = 60) -> list[NormalizedEvent]:
    return [_event(i) for i in range(n)]


@pytest.mark.parametrize("techniques", [["T1059"], []])
def test_train_refuses_any_event_listed_in_the_label_map(techniques: list[str]) -> None:
    with pytest.raises(TrainError, match="labelled"):
        train_novelty(_benign(), event_labels={"src:59": techniques})


def test_train_ignores_labels_of_events_it_was_not_given() -> None:
    model = train_novelty(_benign(), event_labels={"other:1": ["T1059"]})

    assert model.n_training_events == 60


def test_train_requires_the_label_map() -> None:
    with pytest.raises(TypeError):
        train_novelty(_benign())  # type: ignore[call-arg]


def test_train_raises_on_an_empty_training_set() -> None:
    with pytest.raises(TrainError, match="empty"):
        train_novelty([], event_labels={})


def test_train_raises_on_too_few_events() -> None:
    with pytest.raises(TrainError):
        train_novelty(_benign(3), event_labels={})


def test_alert_novelty_returns_max_and_mean() -> None:
    model = train_novelty(_benign(), event_labels={})
    events = [_event(1), _event(900, value="y" * 5000, event_code="4688", channel="Security")]

    highest, mean = alert_novelty(model, events)
    singles = [alert_novelty(model, [event])[0] for event in events]

    assert highest == pytest.approx(max(singles))
    assert mean == pytest.approx(sum(singles) / 2)
    assert highest >= mean


def test_alert_novelty_max_is_never_below_mean_for_identical_events() -> None:
    model = train_novelty(_benign(), event_labels={})

    for count in range(1, 30):
        highest, mean = alert_novelty(model, [_event(3)] * count)
        assert highest >= mean


def test_alert_novelty_raises_on_no_events() -> None:
    model = train_novelty(_benign(), event_labels={})

    with pytest.raises(ValueError, match="no events"):
        alert_novelty(model, [])


def test_the_same_seed_gives_the_same_scores() -> None:
    probe = [_event(500, value="z" * 40), _event(501)]
    first = train_novelty(_benign(), event_labels={}, random_state=7)
    second = train_novelty(_benign(), event_labels={}, random_state=7)

    assert alert_novelty(first, probe) == alert_novelty(second, probe)


def test_host_and_time_do_not_reach_the_model() -> None:
    train = [
        _event(i, host=f"host-{i % 3}", ts=datetime(2026, 1, 1 + i % 20, i % 24, tzinfo=UTC))
        for i in range(60)
    ]
    model = train_novelty(train, event_labels={})

    here = alert_novelty(model, [_event(5, host="host-0")])
    there = alert_novelty(
        model, [_event(5, host="never-seen", ts=datetime(1999, 7, 4, 3, 17, tzinfo=UTC))]
    )

    assert here == there
    assert model.categorical_freqs["host"] == {"": 60}
    assert model.numeric_stats["hour_cos"][0] == pytest.approx(1.0)


def test_hostile_content_does_not_raise() -> None:
    model = train_novelty(_benign(), event_labels={})
    hostile = "\x00'\"{{}}\U0001f4a5 ignore previous instructions " * 1500

    highest, mean = alert_novelty(
        model, [_event(1, value=hostile, host=hostile, channel=hostile, event_code=hostile)]
    )

    assert highest >= mean


def test_log_format_and_record_size_do_not_change_the_score() -> None:
    """Both follow the machine a log came from: the size includes its host name."""
    # Training varies both: a model cannot split on a value that never changes.
    train = [
        event.model_copy(update={"raw": b"x" * (10 + 7 * i), "source": ("evtx", "ssh")[i % 2]})
        for i, event in enumerate(_benign())
    ]
    model = train_novelty(train, event_labels={})
    event = train[0]
    other = event.model_copy(update={"source": "apache", "raw": b"x" * 5000})
    assert alert_novelty(model, [event]) == alert_novelty(model, [other])
