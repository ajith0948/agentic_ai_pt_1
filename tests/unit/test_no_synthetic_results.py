"""No synthetic data can reach a measured result (FR-RWD-01).

Static checks on the source: neither the dashboard nor the v2 benchmark imports a synthetic
fixture, and only ``results_data`` reads a file for the dashboard.
"""

from __future__ import annotations

import ast
from pathlib import Path

from warden.paths import get_paths

SRC = get_paths().root / "src"
UI = SRC / "warden" / "ui"
SOURCES = [*sorted(UI.rglob("*.py")), *sorted((SRC / "warden" / "eval" / "bench_v2").rglob("*.py"))]
SYNTHETIC = (
    "warden.ui.demo_data",
    "warden.models.demo",
    "warden.eval.synthetic_bench",
    "warden.eval.synthetic_report",
    "warden.models.synthetic_bench",
)
READS = {"open", "read_text", "read_bytes", "read_csv", "read_parquet", "read_json", "connect"}


def _tree(path: Path) -> ast.Module:
    return ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def _imports(tree: ast.Module, package: str) -> set[str]:
    """Every module and ``module.name`` imported, with relative imports resolved."""
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            base = node.module or ""
            if node.level:
                parts = package.split(".")
                parent = parts[: len(parts) - node.level + 1]
                base = ".".join([*parent, base] if base else parent)
            names.add(base)
            names.update(f"{base}.{alias.name}" for alias in node.names)
    return names


def _synthetic(names: set[str]) -> list[str]:
    return sorted(
        name for name in names if any(name == s or name.startswith(s + ".") for s in SYNTHETIC)
    )


def test_the_check_sees_every_way_of_importing() -> None:
    for line in (
        "from warden.ui import demo_data",
        "from . import demo_data",
        "from .demo_data import build_dataset",
        "import warden.eval.synthetic_bench as bench",
        "from warden.models.demo import DemoCase",
    ):
        assert _synthetic(_imports(ast.parse(line), "warden.ui")), line
    assert not _synthetic(_imports(ast.parse("from warden.ui import theme"), "warden.ui"))


def test_no_dashboard_or_benchmark_module_imports_a_synthetic_fixture() -> None:
    assert len(SOURCES) > 20
    found = {}
    for path in SOURCES:
        package = ".".join(path.parent.relative_to(SRC).parts)
        if names := _synthetic(_imports(_tree(path), package)):
            found[path.name] = names
    assert found == {}


def test_results_data_is_the_only_dashboard_module_that_reads_a_file() -> None:
    """The dashboard is what ``app.py`` reaches inside ``warden.ui``; the other modules there are
    the live console's pages, which ``warden ui`` does not open."""
    seen: set[Path] = set()
    queue = [UI / "app.py"]
    while queue:
        path = queue.pop()
        if path in seen:
            continue
        seen.add(path)
        for name in _imports(_tree(path), "warden.ui"):
            module = UI / f"{name.removeprefix('warden.ui.')}.py"
            if name.startswith("warden.ui.") and module.is_file():
                queue.append(module)

    readers = set()
    for path in seen:
        for node in ast.walk(_tree(path)):
            if isinstance(node, ast.Call):
                called = node.func
                name = getattr(called, "attr", None) or getattr(called, "id", None)
                if name in READS:
                    readers.add(path.name)
    assert {p.name for p in seen} >= {"app.py", "demo_view.py", "results_data.py"}
    assert readers == {"results_data.py"}
