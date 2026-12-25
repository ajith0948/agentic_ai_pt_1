"""`warden doctor`: environment, masked keys, models file and secret scan (TASKS T0.4, C-1).

Offline checks run everywhere and never touch the network. The local checks ask the Ollama daemon
on this computer which models it has, and look for the trained web model. ``--live`` asks each
provider that has a key for its model list. Keys appear only as a masked suffix, never in full.
Missing keys are warnings, because replay-only work needs no keys. A failing check makes the
command exit 1.
"""

from __future__ import annotations

import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Literal

import httpx
from pydantic import SecretStr

from warden.hosts import event_model
from warden.llm.providers import OLLAMA_BASE_URL, ModelsConfigError, load_models_config
from warden.paths import WardenPaths
from warden.settings import Settings
from warden.web import value_model

Status = Literal["ok", "warn", "fail"]

KEY_SETTINGS: Final[dict[str, str]] = {
    "gemini": "gemini_api_key",
    "groq": "groq_api_key",
    "openrouter": "openrouter_api_key",
    "vt": "vt_api_key",
    "abuseipdb": "abuseipdb_api_key",
}
SECRET_RULES: Final[dict[str, re.Pattern[str]]] = {
    "google_api_key": re.compile(r"AIza[0-9A-Za-z_\-]{35}"),
    "groq_api_key": re.compile(r"gsk_[A-Za-z0-9]{52}"),
    "openrouter_api_key": re.compile(r"sk-or-v1-[0-9a-f]{64}"),
    "private_key": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
}
SKIP_DIRS: Final = frozenset(
    {
        ".venv",
        ".git",
        "data",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".hypothesis",
        "node_modules",
        "htmlcov",
    }
)
SKIP_FILES: Final = frozenset({".env"})  # the local, untracked file that is allowed to hold keys
MAX_SCAN_BYTES: Final = 2_000_000
MODEL_LIST_URLS: Final[dict[str, str]] = {
    "gemini": "https://generativelanguage.googleapis.com/v1beta/models",
    "groq": "https://api.groq.com/openai/v1/models",
    "openrouter": "https://openrouter.ai/api/v1/models",
}
# Providers whose model list is public. They are listed without a key, so an unverified id in
# models.yaml can be checked before any key is set.
PUBLIC_LIST_PROVIDERS: Final = frozenset({"openrouter"})


@dataclass(frozen=True)
class CheckResult:
    name: str
    status: Status
    detail: str


@dataclass(frozen=True)
class SecretFinding:
    rule: str
    path: str
    line: int


def _mask(secret: SecretStr) -> str:
    value = secret.get_secret_value()
    return f"...{value[-4:]}" if len(value) >= 8 else "set"


def _python_check() -> CheckResult:
    version = sys.version_info
    detail = f"{version.major}.{version.minor}.{version.micro}"
    if version >= (3, 12):
        return CheckResult("python", "ok", detail)
    return CheckResult("python", "fail", f"{detail} (3.12 or newer is required)")


def _key_checks(settings: Settings) -> list[CheckResult]:
    results = []
    for provider, attribute in KEY_SETTINGS.items():
        value: SecretStr | None = getattr(settings, attribute)
        if value is None:
            results.append(CheckResult(f"key:{provider}", "warn", "not set (optional offline)"))
        else:
            results.append(CheckResult(f"key:{provider}", "ok", f"set ({_mask(value)})"))
    return results


def _models_check(paths: WardenPaths) -> CheckResult:
    try:
        config = load_models_config(paths.config / "models.yaml")
    except ModelsConfigError as exc:
        return CheckResult("models.yaml", "fail", str(exc))
    routes = sum(len(chain) for chain in config.roles.values())
    return CheckResult("models.yaml", "ok", f"{len(config.roles)} roles, {routes} routes")


def _snapshot_check(paths: WardenPaths) -> CheckResult:
    if (paths.root / "docs" / "quota_snapshot.md").exists():
        return CheckResult("quota_snapshot", "ok", "docs/quota_snapshot.md present")
    return CheckResult("quota_snapshot", "warn", "docs/quota_snapshot.md missing (C-1)")


def scan_for_secrets(root: Path) -> list[SecretFinding]:
    """Find key-shaped strings in project files. Reports rule and location, never the text."""
    findings: list[SecretFinding] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for filename in sorted(filenames):
            path = Path(dirpath) / filename
            try:
                if filename in SKIP_FILES or path.stat().st_size > MAX_SCAN_BYTES:
                    continue
                text = path.read_bytes().decode("utf-8", errors="ignore")
            except FileNotFoundError:  # a temporary file deleted since the folder was listed
                continue
            relative = path.relative_to(root).as_posix()
            for number, line in enumerate(text.splitlines(), start=1):
                for rule, pattern in SECRET_RULES.items():
                    if pattern.search(line):
                        findings.append(SecretFinding(rule, relative, number))
    return findings


def _secret_check(root: Path) -> CheckResult:
    findings = scan_for_secrets(root)
    if not findings:
        return CheckResult("secret_scan", "ok", "no key-shaped strings in project files")
    detail = "; ".join(f"{f.rule} at {f.path}:{f.line}" for f in findings)
    return CheckResult("secret_scan", "fail", detail)


def run_offline_checks(paths: WardenPaths, settings: Settings) -> list[CheckResult]:
    return [
        _python_check(),
        *_key_checks(settings),
        _models_check(paths),
        _snapshot_check(paths),
        _secret_check(paths.root),
    ]


def run_local_checks(
    paths: WardenPaths, *, client: httpx.Client | None = None
) -> list[CheckResult]:
    """What the local layers need. All warnings: rules and replays work without any of it."""
    return [_ollama_check(paths, client), _web_model_check(paths), _host_model_check(paths)]


def _ollama_check(paths: WardenPaths, client: httpx.Client | None) -> CheckResult:
    try:
        config = load_models_config(paths.config / "models.yaml")
    except ModelsConfigError:
        return CheckResult("ollama", "warn", "not checked, models.yaml cannot be read")
    needed = {r.model for chain in config.roles.values() for r in chain if r.provider == "ollama"}
    url = f"{OLLAMA_BASE_URL}/api/tags"
    try:
        response = client.get(url) if client else httpx.get(url, timeout=3.0)
        response.raise_for_status()
        installed = {str(model["name"]) for model in response.json()["models"]}
    except (httpx.HTTPError, KeyError, TypeError, ValueError):
        return CheckResult("ollama", "warn", f"no answer from {OLLAMA_BASE_URL}; start Ollama")
    missing = sorted(
        name for name in needed if (name if ":" in name else f"{name}:latest") not in installed
    )
    if missing:
        commands = "; ".join(f"ollama pull {name}" for name in missing)
        return CheckResult("ollama", "warn", f"models missing, run: {commands}")
    return CheckResult("ollama", "ok", f"all {len(needed)} models installed")


def _web_model_check(paths: WardenPaths) -> CheckResult:
    folder = paths.bench_v2_root.resolve() / "web_general" / "ml"
    if not (folder / value_model.FILE).is_file():
        detail = "not trained; run: warden web download, then warden web train"
        return CheckResult("web_model", "warn", detail)
    try:
        value_model.load(folder)
    except value_model.ValueModelError as exc:
        return CheckResult("web_model", "fail", f"{exc}; run: warden web train")
    return CheckResult("web_model", "ok", "trained, matches its SHA-256")


def _host_model_check(paths: WardenPaths) -> CheckResult:
    folder = paths.bench_v2_root.resolve() / "host_general" / "ml"
    if not (folder / event_model.FILE).is_file():
        detail = "not trained; run: warden host collect, then warden host train"
        return CheckResult("host_model", "warn", detail)
    try:
        event_model.load(folder)
    except event_model.EventModelError as exc:
        return CheckResult("host_model", "fail", f"{exc}; run: warden host train")
    return CheckResult("host_model", "ok", "trained, matches its SHA-256")


def fetch_model_ids(provider: str, key: SecretStr | None, client: httpx.Client) -> list[str]:
    """Model ids the provider reports. A key, when given, travels in a header, never in the URL."""
    url = MODEL_LIST_URLS[provider]
    headers: dict[str, str] = {}
    if key is not None:
        if provider == "gemini":
            headers["x-goog-api-key"] = key.get_secret_value()
        else:
            headers["Authorization"] = f"Bearer {key.get_secret_value()}"
    response = client.get(url, headers=headers)
    response.raise_for_status()
    body = response.json()
    if provider == "gemini":
        return sorted(str(m["name"]).removeprefix("models/") for m in body["models"])
    return sorted(str(m["id"]) for m in body["data"])


def run_live_checks(
    paths: WardenPaths,
    settings: Settings,
    *,
    list_models: bool,
    client: httpx.Client | None = None,
) -> tuple[list[CheckResult], dict[str, list[str]]]:
    """List models for each provider that has a key, plus the public ones. Warn when models.yaml
    names an id that a provider does not list."""
    owned = client is None
    http = client if client is not None else httpx.Client(timeout=15.0)
    results: list[CheckResult] = []
    listings: dict[str, list[str]] = {}
    try:
        config = load_models_config(paths.config / "models.yaml")
        for provider in MODEL_LIST_URLS:
            key: SecretStr | None = getattr(settings, KEY_SETTINGS[provider])
            if key is None and provider not in PUBLIC_LIST_PROVIDERS:
                results.append(CheckResult(f"live:{provider}", "warn", "skipped, no key"))
                continue
            try:
                ids = fetch_model_ids(provider, key, http)
            except (httpx.HTTPError, KeyError, ValueError) as exc:
                results.append(CheckResult(f"live:{provider}", "fail", type(exc).__name__))
                continue
            listings[provider] = ids
            results.append(CheckResult(f"live:{provider}", "ok", f"{len(ids)} models listed"))
            for chain in config.roles.values():
                for route in chain:
                    if route.provider == provider and route.model not in ids:
                        results.append(
                            CheckResult(
                                f"model:{provider}/{route.model}",
                                "warn",
                                "not in the provider's list; update config/models.yaml",
                            )
                        )
    except ModelsConfigError as exc:
        results.append(CheckResult("live:models.yaml", "fail", str(exc)))
    finally:
        if owned:
            http.close()
    return results, listings if list_models else {}
