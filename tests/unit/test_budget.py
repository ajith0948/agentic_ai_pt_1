"""Per-model quota: RPM bucket, RPD/TPM/TPD windows, provider reset rules (TASKS T3.2, FR-LLM-02).

Test-first with a fake clock. Exhaustion must raise ``QuotaExceeded``; time passing must restore
capacity; state must persist across ``Budget`` instances (the cross-process case).
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest

from warden.llm.budget import Budget, QuotaExceeded
from warden.models.config_models import ModelRoute


class FakeClock:
    def __init__(self, now: float) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


def _route(
    provider: str = "groq",
    model: str = "m",
    *,
    rpm: int = 1000,
    rpd: int = 1000,
    tpm: int | None = None,
    tpd: int | None = None,
) -> ModelRoute:
    return ModelRoute(
        provider=provider,  # type: ignore[arg-type]
        model=model,
        max_tokens=100,
        timeout_s=10,
        rpm=rpm,
        rpd=rpd,
        tpm=tpm,
        tpd=tpd,
    )


def _budget(tmp_path: Path, clock: FakeClock) -> Budget:
    return Budget(tmp_path / "llm.sqlite", clock=clock)


def _at(*args: int) -> float:
    return datetime(*args, tzinfo=UTC).timestamp()


def test_rpm_bucket_exhausts_then_refills_over_time(tmp_path: Path) -> None:
    clock = FakeClock(_at(2026, 10, 3, 12, 0, 0))
    budget = _budget(tmp_path, clock)
    route = _route(rpm=2)
    budget.reserve(route, tokens=1)
    budget.reserve(route, tokens=1)
    with pytest.raises(QuotaExceeded, match="rpm"):
        budget.reserve(route, tokens=1)

    clock.now += 30  # two per minute, so one token returns after 30 s
    budget.reserve(route, tokens=1)


def test_rpd_rolling_window_for_groq_restores_after_24_hours(tmp_path: Path) -> None:
    clock = FakeClock(_at(2026, 10, 3, 12, 0, 0))
    budget = _budget(tmp_path, clock)
    route = _route(provider="groq", rpd=3)
    for _ in range(3):
        budget.reserve(route, tokens=1)
        clock.now += 1
    with pytest.raises(QuotaExceeded, match="rpd"):
        budget.reserve(route, tokens=1)

    clock.now += 24 * 3600  # every earlier call is now outside the rolling window
    budget.reserve(route, tokens=1)


def test_gemini_day_resets_at_pacific_midnight_not_utc(tmp_path: Path) -> None:
    # In October 2026 Pacific is UTC-7, so Pacific midnight is 07:00 UTC.
    clock = FakeClock(_at(2026, 10, 3, 6, 0, 0))
    budget = _budget(tmp_path, clock)
    route = _route(provider="gemini", model="gemini-3.5-flash-lite", rpd=2)
    budget.reserve(route, tokens=1)
    clock.now += 30
    budget.reserve(route, tokens=1)

    clock.now = _at(2026, 10, 3, 6, 59, 0)  # still the same Pacific day
    with pytest.raises(QuotaExceeded, match="rpd"):
        budget.reserve(route, tokens=1)

    clock.now = _at(2026, 10, 3, 7, 1, 0)  # Pacific midnight has passed
    budget.reserve(route, tokens=1)


def test_tpm_window_blocks_then_frees_after_a_minute(tmp_path: Path) -> None:
    clock = FakeClock(_at(2026, 10, 3, 12, 0, 0))
    budget = _budget(tmp_path, clock)
    route = _route(tpm=100)
    budget.reserve(route, tokens=60)
    with pytest.raises(QuotaExceeded, match="tpm"):
        budget.reserve(route, tokens=60)

    clock.now += 61
    budget.reserve(route, tokens=60)


def test_tpd_counts_tokens_over_the_day(tmp_path: Path) -> None:
    clock = FakeClock(_at(2026, 10, 3, 12, 0, 0))
    budget = _budget(tmp_path, clock)
    route = _route(tpd=100)
    budget.reserve(route, tokens=90)
    clock.now += 120
    with pytest.raises(QuotaExceeded, match="tpd"):
        budget.reserve(route, tokens=20)


def test_state_persists_across_budget_instances(tmp_path: Path) -> None:
    clock = FakeClock(_at(2026, 10, 3, 12, 0, 0))
    route = _route(rpd=1)
    _budget(tmp_path, clock).reserve(route, tokens=1)
    with pytest.raises(QuotaExceeded):
        _budget(tmp_path, clock).reserve(route, tokens=1)


def test_models_share_state_only_with_themselves(tmp_path: Path) -> None:
    clock = FakeClock(_at(2026, 10, 3, 12, 0, 0))
    budget = _budget(tmp_path, clock)
    budget.reserve(_route(model="a", rpd=1), tokens=1)
    budget.reserve(_route(model="b", rpd=1), tokens=1)


def test_remaining_reports_each_limit(tmp_path: Path) -> None:
    clock = FakeClock(_at(2026, 10, 3, 12, 0, 0))
    budget = _budget(tmp_path, clock)
    route = _route(rpm=10, rpd=20, tpm=1000, tpd=5000)
    budget.reserve(route, tokens=200)
    assert budget.remaining(route) == {"rpm": 9, "rpd": 19, "tpm": 800, "tpd": 4800}


def test_unknown_provider_has_no_reset_rule(tmp_path: Path) -> None:
    route = _route().model_copy(update={"provider": "unknown"})
    budget = _budget(tmp_path, FakeClock(_at(2026, 10, 3, 12, 0, 0)))
    with pytest.raises(ValueError, match="reset"):
        budget.reserve(route, tokens=1)
