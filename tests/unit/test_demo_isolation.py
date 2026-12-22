"""The results dashboard must have no path to the data directory, a model provider or the network
(FINAL REALISTIC DEMO UI directive, section 5).

Two independent checks, neither of which trusts the modules' own claims:

* **Static.** The AST of every dashboard module -- the three demo modules and the ``app.py`` entry
  point -- is walked and each import must be on a short allowlist (a few standard-library modules,
  streamlit, pydantic, and five ``warden`` modules that read nothing). A new import of
  ``warden.paths``, the settings, the pipeline, a provider client, ``socket``, ``subprocess`` ...
  fails here before it can ship. File- and process-level calls (``open``, ``eval``,
  ``Path.write_text`` ...) are banned by name as well.
* **Dynamic.** A fresh interpreter imports the demo view and builds the fixture, with
  ``WARDEN_DATA_DIR`` pointing at a directory that does not exist; afterwards no live ``warden``
  module or provider SDK may be in ``sys.modules`` and the directory must still not exist.
"""

from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from warden.paths import get_paths

ROOT = get_paths().root
DEMO_SOURCES = [
    ROOT / "src" / "warden" / "models" / "demo.py",
    ROOT / "src" / "warden" / "ui" / "demo_data.py",
    ROOT / "src" / "warden" / "ui" / "demo_view.py",
    ROOT / "src" / "warden" / "ui" / "app.py",  # the entry point must not reach the live pages
]

ALLOWED_STDLIB = {
    "__future__",
    "base64",
    "collections",
    "dataclasses",
    "datetime",
    "functools",
    "hashlib",
    "html",
    "typing",
}
ALLOWED_THIRD_PARTY = {"pydantic", "streamlit"}
ALLOWED_WARDEN = {
    "warden.models.demo",
    "warden.models.metrics",
    "warden.ui.demo_data",
    "warden.ui.demo_view",
    "warden.ui.theme",
}
# Calls that read or write files, run code or spawn processes.
BANNED_CALLS = {"open", "exec", "eval", "compile", "__import__", "system", "popen"}
BANNED_ATTRIBUTES = {
    "read_text",
    "write_text",
    "read_bytes",
    "write_bytes",
    "mkdir",
    "unlink",
    "touch",
    "rmdir",
    "rename",
    "connect",
    "urlopen",
}

LIVE_WARDEN_MODULES = {
    "warden.paths",
    "warden.settings",
    "warden.llm",
    "warden.graph",
    "warden.ingest",
    "warden.governance",
    "warden.tools",
    "warden.eval",
    "warden.ml",
    "warden.kb",
    "warden.ui.components",
}
PROVIDER_SDK_ROOTS = (
    "google.genai",
    "langchain_google_genai",
    "langchain_groq",
    "langchain_openai",
    "langchain_ollama",
    "langgraph",
    "qdrant_client",
    "mcp",
    "sklearn",
)


def acceptable(name: str) -> bool:
    if any(name == m or name.startswith(m + ".") for m in ALLOWED_WARDEN):
        return True
    root = name.split(".")[0]
    return root in ALLOWED_STDLIB or root in ALLOWED_THIRD_PARTY


def imported_names(path: Path) -> set[str]:
    """Every module (and ``module.attribute``) a source file imports."""
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0, f"{path.name}: relative import"
            base = node.module or ""
            if base.split(".")[0] == "warden":
                # `from warden.ui import demo_data` imports the submodule warden.ui.demo_data;
                # the bare package is only a container, so judge the submodule.
                names.update(f"{base}.{alias.name}" for alias in node.names)
            else:
                names.add(base)
    return names


@pytest.mark.parametrize("path", DEMO_SOURCES, ids=lambda p: p.name)
def test_demo_modules_import_only_allowlisted_modules(path: Path) -> None:
    rejected = sorted(n for n in imported_names(path) if not acceptable(n))
    assert rejected == [], f"{path.name} imports modules outside the DEMO allowlist: {rejected}"


@pytest.mark.parametrize("path", DEMO_SOURCES, ids=lambda p: p.name)
def test_demo_modules_make_no_file_process_or_network_calls(path: Path) -> None:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    found: list[str] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if isinstance(func, ast.Name) and func.id in BANNED_CALLS:
            found.append(func.id)
        elif isinstance(func, ast.Attribute) and func.attr in (BANNED_CALLS | BANNED_ATTRIBUTES):
            found.append(func.attr)
    assert found == []


def test_the_allowlist_actually_rejects_what_it_is_meant_to_keep_out() -> None:
    """Guards against a vacuous allowlist: the live and network modules must fail it."""
    for name in (
        "warden.paths",
        "warden.paths.get_paths",
        "warden.settings",
        "warden.ui.components",
        "warden.governance.triage_worker",
        "warden.llm.router",
        "socket",
        "subprocess",
        "sqlite3",
        "httpx",
        "requests",
        "pathlib",
        "os",
        "langchain_ollama",
    ):
        assert not acceptable(name), name
    for name in (
        "html",
        "warden.models.demo.DemoCase",
        "warden.ui.demo_data.build_dataset",
        "warden.ui.theme",
        "streamlit",
        "pydantic",
    ):
        assert acceptable(name), name


def _under(module: str, roots: tuple[str, ...] | set[str]) -> bool:
    return any(module == root or module.startswith(root + ".") for root in roots)


def test_importing_the_demo_view_loads_no_live_module_or_provider_sdk(tmp_path: Path) -> None:
    ghost = tmp_path / "no_such_data_dir"
    code = textwrap.dedent(
        """
        import json, sys
        from warden.ui import demo_view
        demo_view.fixture()
        print(json.dumps(sorted(sys.modules)))
        """
    )
    env = {k: v for k, v in os.environ.items() if not k.startswith("WARDEN_")}
    env["WARDEN_DATA_DIR"] = str(ghost)
    env["WARDEN_WORKER_ENABLED"] = "false"
    env["PYTHONIOENCODING"] = "utf-8"
    for key in ("GEMINI_API_KEY", "GROQ_API_KEY", "OPENROUTER_API_KEY"):
        env.pop(key, None)
    result = subprocess.run(  # noqa: S603 -- our own interpreter and a fixed snippet
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        cwd=tmp_path,
        timeout=180,
        check=False,
    )
    assert result.returncode == 0, result.stderr[-2000:]
    loaded = set(json.loads(result.stdout.strip().splitlines()[-1]))
    assert sorted(m for m in loaded if _under(m, LIVE_WARDEN_MODULES)) == []
    warden_loaded = {m for m in loaded if m == "warden" or m.startswith("warden.")}
    assert warden_loaded <= {
        "warden",
        "warden.models",
        "warden.models.demo",
        "warden.models.metrics",
        "warden.ui",
        "warden.ui.demo_data",
        "warden.ui.demo_view",
        "warden.ui.theme",
    }
    assert sorted(m for m in loaded if _under(m, PROVIDER_SDK_ROOTS)) == []
    assert not ghost.exists()
