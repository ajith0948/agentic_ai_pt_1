"""The results dashboard must have no path to the data directory, a model provider or the network,
and may read only the report's summary file (ARCHITECTURE §12.8).

Two independent checks, neither of which trusts the modules' own claims:

* **Static.** The AST of every dashboard module is walked and each import must be on that module's
  short allowlist. File- and process-level calls (``open``, ``eval``, ``Path.write_text`` ...) are
  banned by name; ``results_data`` alone may call ``read_text``. ``unsafe_allow_html`` is banned in
  the pages, which show text taken from data files.
* **Dynamic.** A fresh interpreter imports the pages and loads a missing report, with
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

UI = get_paths().root / "src" / "warden" / "ui"

_STDLIB = {"__future__", "collections", "typing"}
_PAGES = _STDLIB | {
    "streamlit",
    "warden.models.bench_v2",
    "warden.models.measured",
    "warden.ui.demo_view",
    "warden.ui.results_data",
    "warden.ui.theme",
}
ALLOWED = {
    "demo_view.py": _PAGES,
    "app.py": _PAGES,  # the entry point must not reach the live pages
    "results_data.py": _STDLIB | {"warden.models.measured", "warden.paths"},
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

LIVE_WARDEN_MODULES = (
    "warden.llm",
    "warden.graph",
    "warden.ingest",
    "warden.governance",
    "warden.tools",
    "warden.eval",
    "warden.ml",
    "warden.kb",
    "warden.ui.components",
)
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


def _under(module: str, roots: tuple[str, ...] | set[str]) -> bool:
    return any(module == root or module.startswith(root + ".") for root in roots)


def _tree(name: str) -> ast.Module:
    return ast.parse((UI / name).read_text(encoding="utf-8"), filename=name)


def imported_names(tree: ast.Module) -> set[str]:
    """Every module (and ``module.attribute``) a source file imports."""
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0, "relative import"
            base = node.module or ""
            if base.split(".")[0] == "warden":
                # `from warden.ui import theme` imports the submodule warden.ui.theme; the bare
                # package is only a container, so judge the submodule.
                names.update(f"{base}.{alias.name}" for alias in node.names)
            else:
                names.add(base)
    return names


@pytest.mark.parametrize("name", ALLOWED)
def test_dashboard_modules_import_only_allowlisted_modules(name: str) -> None:
    rejected = sorted(n for n in imported_names(_tree(name)) if not _under(n, ALLOWED[name]))
    assert rejected == [], f"{name} imports modules outside its allowlist: {rejected}"


@pytest.mark.parametrize("name", ALLOWED)
def test_dashboard_modules_make_no_other_file_process_or_network_call(name: str) -> None:
    allowed = {"read_text"} if name == "results_data.py" else set()
    found: list[str] = []
    for node in ast.walk(_tree(name)):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if isinstance(func, ast.Name) and func.id in BANNED_CALLS:
            found.append(func.id)
        elif isinstance(func, ast.Attribute) and func.attr in (BANNED_CALLS | BANNED_ATTRIBUTES):
            found.append(func.attr)
    assert set(found) <= allowed


def test_the_pages_never_render_raw_html() -> None:
    keywords = {n.arg for n in ast.walk(_tree("demo_view.py")) if isinstance(n, ast.keyword)}
    assert "unsafe_allow_html" not in keywords


def test_the_allowlist_actually_rejects_what_it_is_meant_to_keep_out() -> None:
    """Guards against a vacuous allowlist: the live and network modules must fail it."""
    for name in (
        "warden.paths",
        "warden.settings",
        "warden.ui.components",
        "warden.ui.demo_data",
        "warden.governance.triage_worker",
        "warden.llm.router",
        "socket",
        "subprocess",
        "sqlite3",
        "httpx",
        "requests",
        "pathlib",
        "os",
    ):
        assert not _under(name, ALLOWED["demo_view.py"]), name
    for name in ("streamlit", "warden.ui.theme", "warden.models.measured.MeasuredResults"):
        assert _under(name, ALLOWED["demo_view.py"]), name


def test_importing_the_pages_loads_no_live_module_or_provider_sdk(tmp_path: Path) -> None:
    ghost = tmp_path / "no_such_data_dir"
    code = textwrap.dedent(
        """
        import json, sys
        from pathlib import Path
        from warden.paths import WardenPaths
        from warden.ui import demo_view, results_data
        here = Path.cwd()
        assert results_data.load_results(WardenPaths(here, here / "d", here / "k")) is None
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
    assert sorted(m for m in loaded if _under(m, PROVIDER_SDK_ROOTS)) == []
    assert not ghost.exists()
