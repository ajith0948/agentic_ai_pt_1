"""`warden doctor`: environment, masked keys, models file, secret scan (TASKS T0.4). Test-first.

Offline checks must never make a network call, so these tests run with no keys and no network.
The fake key strings are built by concatenation, so this file never contains a literal key shape.
"""

from __future__ import annotations

import shutil
from pathlib import Path

import httpx
import pytest
import respx
import yaml
from pydantic import SecretStr
from typer.testing import CliRunner

from warden.cli import app
from warden.doctor import run_live_checks, run_local_checks, run_offline_checks, scan_for_secrets
from warden.hosts import event_model
from warden.llm.providers import OLLAMA_BASE_URL, load_models_config
from warden.paths import WardenPaths, get_paths
from warden.settings import Settings
from warden.web import value_model

FAKE_GOOGLE = "AIza" + "x" * 35
FAKE_GROQ = "gsk" + "_" + "a" * 52


@pytest.fixture
def project(tmp_path: Path) -> Path:
    root = tmp_path / "project"
    (root / "config").mkdir(parents=True)
    shutil.copy(get_paths().config / "models.yaml", root / "config" / "models.yaml")
    (root / "src").mkdir()
    (root / "src" / "clean.py").write_text("print('hello')\n", encoding="utf-8")
    return root


def _paths(root: Path) -> WardenPaths:
    return WardenPaths(root=root, data=root / "data", approver_key_dir=root / "keys")


def test_offline_checks_pass_on_a_clean_tree_without_keys(project: Path) -> None:
    # _env_file=None: the developer's real .env must not count as configured keys in these tests.
    results = run_offline_checks(_paths(project), Settings(_env_file=None))  # type: ignore[call-arg]
    failing = [r for r in results if r.status == "fail"]
    assert failing == []
    assert any(r.name == "python" and r.status == "ok" for r in results)


def test_missing_keys_are_warnings_not_failures(project: Path) -> None:
    # _env_file=None: the developer's real .env must not count as configured keys in these tests.
    results = run_offline_checks(_paths(project), Settings(_env_file=None))  # type: ignore[call-arg]
    key_rows = [r for r in results if r.name.startswith("key:")]
    assert len(key_rows) == 5
    assert all(r.status == "warn" for r in key_rows)


def test_a_key_shaped_string_in_a_tracked_file_fails_the_scan(project: Path) -> None:
    (project / "src" / "leak.py").write_text(f'TOKEN = "{FAKE_GOOGLE}"\n', encoding="utf-8")
    findings = scan_for_secrets(project)
    assert [f.rule for f in findings] == ["google_api_key"]
    assert findings[0].path == "src/leak.py"


def test_a_key_shaped_string_in_a_markdown_doc_also_fails_the_scan(project: Path) -> None:
    # Regression: this exact false-alarm class has now shown up twice -- once in a Python test
    # fixture (tests/unit/test_review_evidence.py's redact() test) and once in prose documentation
    # (a TASKS.md status note that quoted the same PEM header while describing that first fix) --
    # because a bare PEM header line is itself key-shaped. scan_for_secrets() walks every file
    # regardless of extension (no existing test here wrote to anything but a .py file), so this
    # confirms detection still holds for a non-Python doc. Built via concatenation, like
    # FAKE_GOOGLE/FAKE_GROQ above, so this line is not itself a match on the real project tree.
    header = "-----BEGIN " + "PRIVATE KEY" + "-----"
    (project / "TASKS.md").write_text(
        f"Status: fixed a bug involving `{header}`.\n", encoding="utf-8"
    )
    findings = scan_for_secrets(project)
    assert [f.rule for f in findings] == ["private_key"]
    assert findings[0].path == "TASKS.md"


def test_the_scan_skips_ignored_directories_and_the_local_env_file(project: Path) -> None:
    (project / ".env").write_text(f"GROQ_API_KEY={FAKE_GROQ}\n", encoding="utf-8")
    (project / "data").mkdir()
    (project / "data" / "dump.txt").write_text(FAKE_GOOGLE, encoding="utf-8")
    assert scan_for_secrets(project) == []


def test_the_real_project_tree_has_no_key_shaped_strings() -> None:
    # Regression guard: a test fixture that happens to spell out a literal secret-shaped string
    # (e.g. a raw PEM header) makes `warden doctor` fail on an otherwise clean checkout. This
    # happened once in tests/unit/test_review_evidence.py's redact() fixture; fixed there by
    # building the literal via concatenation (this file's own established FAKE_GOOGLE/FAKE_GROQ
    # convention, see the module docstring). Runs the real scanner against the real repo root.
    findings = scan_for_secrets(get_paths().root)
    assert findings == []


def test_keys_are_masked_and_never_printed(project: Path) -> None:
    settings = Settings(groq_api_key=SecretStr(FAKE_GROQ))  # type: ignore[call-arg]
    results = run_offline_checks(_paths(project), settings)
    groq = next(r for r in results if r.name == "key:groq")
    assert groq.status == "ok"
    assert FAKE_GROQ not in groq.detail
    assert f"...{FAKE_GROQ[-4:]}" in groq.detail


def test_doctor_command_exits_zero_on_a_clean_offline_run(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("warden.cli.get_paths", lambda: _paths(project))
    monkeypatch.setattr("warden.cli.run_local_checks", lambda paths: [])  # no request in a test
    result = CliRunner().invoke(app, ["doctor"])
    assert result.exit_code == 0, result.output
    assert "python" in result.output


def test_doctor_command_exits_one_when_a_secret_is_found(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (project / "src" / "leak.py").write_text(f'TOKEN = "{FAKE_GOOGLE}"\n', encoding="utf-8")
    monkeypatch.setattr("warden.cli.get_paths", lambda: _paths(project))
    monkeypatch.setattr("warden.cli.run_local_checks", lambda paths: [])  # no request in a test
    result = CliRunner().invoke(app, ["doctor"])
    assert result.exit_code == 1
    assert FAKE_GOOGLE not in result.output
    assert "google_api_key" in result.output


# --- live checks: respx stands in for the network, so an unmocked request fails the test ---

OPENROUTER_URL = "https://openrouter.ai/api/v1/models"


def test_openrouter_models_are_listed_without_a_key(project: Path) -> None:
    # TASKS T0.4: --list-models covers every configured provider. OpenRouter's list is public, and
    # models.yaml marks its :free id UNVERIFIED until doctor confirms it.
    with respx.mock(assert_all_called=True) as mock:
        route = mock.get(OPENROUTER_URL).mock(
            return_value=httpx.Response(
                200, json={"data": [{"id": "openai/gpt-oss-120b:free"}, {"id": "other/model"}]}
            )
        )
        results, listings = run_live_checks(
            _paths(project),
            Settings(_env_file=None),
            list_models=True,  # type: ignore[call-arg]
        )
    assert listings["openrouter"] == ["openai/gpt-oss-120b:free", "other/model"]
    assert "authorization" not in {name.lower() for name in route.calls.last.request.headers}
    assert not [r for r in results if r.status == "fail"]


def test_keyless_gemini_and_groq_are_skipped_without_any_request(project: Path) -> None:
    # Only OpenRouter is mocked. Any request to Gemini or Groq would raise, failing the test.
    with respx.mock(assert_all_mocked=True) as mock:
        mock.get(OPENROUTER_URL).mock(return_value=httpx.Response(200, json={"data": []}))
        results, listings = run_live_checks(
            _paths(project),
            Settings(_env_file=None),
            list_models=True,  # type: ignore[call-arg]
        )
    skipped = {r.name for r in results if r.detail == "skipped, no key"}
    assert {"live:gemini", "live:groq"} <= skipped
    assert set(listings) == {"openrouter"}


def test_a_configured_model_missing_from_the_provider_list_is_warned(project: Path) -> None:
    """A synthetic ``models.yaml`` naming an OpenRouter model on purpose, rather than the real
    shipped one copied by the ``project`` fixture: as of the 2026-10-24 directive, no real role
    uses OpenRouter any more (``field_analyst``/``behavioral_analyst``/``adjudicator`` are
    ollama-only, ``baseline`` never did), so this check -- generic over whatever `models.yaml`
    names, per ``run_live_checks``'s own role-agnostic loop -- needs its own fixture to stay
    exercised at all."""
    role = {
        "provider": "ollama",
        "model": "llama3.2:3b-instruct-q4_K_M",
        "structured_method": "json_schema",
        "max_tokens": 256,
        "timeout_s": 20,
        "rpm": 10,
        "rpd": 100,
    }
    (project / "config" / "models.yaml").write_text(
        yaml.safe_dump(
            {
                "roles": {
                    "field_analyst": [
                        {
                            "provider": "openrouter",
                            "model": "vendor/made-up-model:free",
                            "structured_method": "json_schema",
                            "max_tokens": 256,
                            "timeout_s": 20,
                            "rpm": 10,
                            "rpd": 100,
                        }
                    ],
                    "behavioral_analyst": [role],
                    "adjudicator": [role],
                    "baseline": [role],
                    "injection_classifier": [role],
                    "embeddings": [role],
                }
            }
        ),
        encoding="utf-8",
    )
    with respx.mock(assert_all_mocked=True) as mock:
        mock.get(OPENROUTER_URL).mock(
            return_value=httpx.Response(200, json={"data": [{"id": "some/other"}]})
        )
        results, _ = run_live_checks(
            _paths(project),
            Settings(_env_file=None),
            list_models=True,  # type: ignore[call-arg]
        )
    warned = [r for r in results if r.name == "model:openrouter/vendor/made-up-model:free"]
    assert len(warned) == 1
    assert warned[0].status == "warn"


def test_a_file_that_vanishes_during_the_secret_scan_is_skipped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Other programs create and delete temporary files in the project while the scan runs."""
    (tmp_path / "kept.txt").write_text("nothing here", encoding="utf-8")
    listing = [(str(tmp_path), [], ["gone.tmp", "kept.txt"])]
    monkeypatch.setattr("warden.doctor.os.walk", lambda _root: iter(listing))
    assert scan_for_secrets(tmp_path) == []


# --- local checks: the Ollama daemon and the web model ---


def _local(project: Path, reply: httpx.Response | Exception) -> dict[str, tuple[str, str]]:
    def answer(request: httpx.Request) -> httpx.Response:
        assert str(request.url) == f"{OLLAMA_BASE_URL}/api/tags"
        if isinstance(reply, Exception):
            raise reply
        return reply

    with httpx.Client(transport=httpx.MockTransport(answer)) as client:
        results = run_local_checks(_paths(project), client=client)
    return {result.name: (result.status, result.detail) for result in results}


def _models_needed(project: Path) -> list[str]:
    roles = load_models_config(project / "config" / "models.yaml").roles.values()
    return sorted({r.model for chain in roles for r in chain if r.provider == "ollama"})


def test_installed_local_models_are_ok_and_a_missing_one_is_named(project: Path) -> None:
    needed = _models_needed(project)
    tags = [{"name": name if ":" in name else f"{name}:latest"} for name in needed]
    assert _local(project, httpx.Response(200, json={"models": tags}))["ollama"][0] == "ok"
    status, detail = _local(project, httpx.Response(200, json={"models": tags[1:]}))["ollama"]
    assert (status, detail) == ("warn", f"models missing, run: ollama pull {needed[0]}")


@pytest.mark.parametrize(
    "reply",
    [httpx.ConnectError("refused"), httpx.Response(500), httpx.Response(200, json=["odd"])],
)
def test_a_silent_or_odd_ollama_is_a_warning(
    project: Path, reply: httpx.Response | Exception
) -> None:
    status, detail = _local(project, reply)["ollama"]
    assert status == "warn"
    assert "start Ollama" in detail


def test_a_web_model_is_missing_or_changed(project: Path) -> None:
    gone = httpx.ConnectError("refused")
    status, detail = _local(project, gone)["web_model"]
    assert status == "warn"
    assert "warden web train" in detail
    folder = _paths(project).bench_v2_root / "web_general" / "ml"
    folder.mkdir(parents=True)
    (folder / value_model.FILE).write_bytes(b"changed")
    (folder / value_model.FILE).with_suffix(".sha256").write_text("0 0", encoding="ascii")
    assert _local(project, gone)["web_model"][0] == "fail"


def test_a_host_model_is_missing_or_changed(project: Path) -> None:
    gone = httpx.ConnectError("refused")
    status, detail = _local(project, gone)["host_model"]
    assert status == "warn"
    assert "warden host train" in detail
    folder = _paths(project).bench_v2_root / "host_general" / "ml"
    folder.mkdir(parents=True)
    (folder / event_model.FILE).write_bytes(b"changed")
    (folder / event_model.FILE).with_suffix(".sha256").write_text("0 0", encoding="ascii")
    assert _local(project, gone)["host_model"][0] == "fail"
