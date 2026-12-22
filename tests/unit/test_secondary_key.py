"""The secondary Gemini key (GEMINI_API_KEY_EXTRA) is a secret like the primary one (TASKS T4.4).

It must load from the environment, be redacted in every log or report, and leave the primary key
untouched. The fake keys are built by concatenation so this file holds no key-shaped literal.
"""

from __future__ import annotations

import pytest

from warden.kb.embeddings import embedding_key
from warden.settings import Settings

FAKE_PRIMARY = "AIza" + "p" * 35
FAKE_EXTRA = "AIza" + "e" * 35


def test_the_extra_key_loads_from_the_environment_without_touching_the_primary(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", FAKE_PRIMARY)
    monkeypatch.setenv("GEMINI_API_KEY_EXTRA", FAKE_EXTRA)
    settings = Settings(_env_file=None)  # type: ignore[call-arg]
    assert settings.gemini_api_key is not None
    assert settings.gemini_api_key.get_secret_value() == FAKE_PRIMARY
    assert settings.gemini_api_key_extra is not None
    assert settings.gemini_api_key_extra.get_secret_value() == FAKE_EXTRA


def test_the_extra_key_is_redacted_in_repr_and_is_a_known_secret(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GEMINI_API_KEY_EXTRA", FAKE_EXTRA)
    settings = Settings(_env_file=None)  # type: ignore[call-arg]
    assert FAKE_EXTRA not in repr(settings)
    assert FAKE_EXTRA in settings.secret_values()


def test_the_embedding_slot_picks_exactly_its_own_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", FAKE_PRIMARY)
    monkeypatch.setenv("GEMINI_API_KEY_EXTRA", FAKE_EXTRA)
    settings = Settings(_env_file=None)  # type: ignore[call-arg]
    primary = embedding_key(settings, "primary")
    extra = embedding_key(settings, "extra")
    assert primary is not None
    assert primary.get_secret_value() == FAKE_PRIMARY
    assert extra is not None
    assert extra.get_secret_value() == FAKE_EXTRA


def test_asking_for_a_missing_secondary_key_gives_none_not_the_primary(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", FAKE_PRIMARY)
    monkeypatch.delenv("GEMINI_API_KEY_EXTRA", raising=False)
    settings = Settings(_env_file=None)  # type: ignore[call-arg]
    assert embedding_key(settings, "extra") is None


def test_a_blank_extra_key_counts_as_unset(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GEMINI_API_KEY_EXTRA", "   ")
    settings = Settings(_env_file=None)  # type: ignore[call-arg]
    assert settings.gemini_api_key_extra is None
