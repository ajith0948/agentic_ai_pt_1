"""Write docs/graph.mmd from the real compiled graph (ARCHITECTURE §5.2, TASKS T7.8).

Generated, not hand-typed, so it can never drift from ``graph/build.py``'s actual nodes and edges:
re-run this after any change to ``build.py`` or ``routing.py`` and commit the result together with
the ARCHITECTURE §5.2 update CLAUDE.md rule 10 requires.

Usage: uv run python scripts/export_graph_mermaid.py
"""

from __future__ import annotations

from warden.graph.build import build_graph
from warden.paths import get_paths


def main() -> None:
    mermaid = build_graph().get_graph().draw_mermaid()
    out = get_paths().root / "docs" / "graph.mmd"
    out.write_text(mermaid, encoding="utf-8")
    print(f"wrote {out}")


if __name__ == "__main__":
    main()
