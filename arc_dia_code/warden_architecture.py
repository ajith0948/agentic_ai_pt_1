"""Generate a simple WARDEN architecture diagram using Mermaid.

Install:
    python -m pip install merm

Run:
    python warden_architecture.py

Outputs in the current folder:
    WARDEN_Architecture.mmd  Editable Mermaid source
    WARDEN_Architecture.svg  Scalable diagram (can be inserted directly into Word)
    WARDEN_Architecture.png  Optional; requires Cairo native libraries on Windows
"""

from pathlib import Path

from merm import render_to_file

DIAGRAM = r"""flowchart TD
    A[Security Events] --> B[Rule-Based Detection]
    B --> C[Alert Generation]
    C --> D[ML Anomaly Detection - Isolation Forest]
    C --> E[Multi-Agent Investigation - Ollama]
    E --> F[Knowledge Base and Evidence Verification]
    B --> G[Combined Decision]
    D --> G
    F --> G
    G --> H[Final Results Dashboard]

    classDef node fill:#ffffff,stroke:#222222,color:#111111,stroke-width:1.5px;
    class A,B,C,D,E,F,G,H node;
"""


def main() -> None:
    base = Path.cwd()
    source_path = base / "WARDEN_Architecture.mmd"
    svg_path = base / "WARDEN_Architecture.svg"
    png_path = base / "WARDEN_Architecture.png"

    source_path.write_text(DIAGRAM, encoding="utf-8")
    # SVG rendering is handled by merm directly and does not need Cairo.
    render_to_file(DIAGRAM, str(svg_path))

    print("Created:")
    print(f"  Mermaid source: {source_path}")
    print(f"  SVG diagram:    {svg_path}")

    # PNG rendering through CairoSVG needs a native Cairo DLL on Windows.
    # Attempt it only as an optional output so a missing DLL does not fail the script.
    try:
        render_to_file(DIAGRAM, str(png_path))
    except (ImportError, OSError) as exc:
        print("  PNG diagram:    skipped (Cairo native library is unavailable)")
        print("  Use the SVG directly in Microsoft Word: Insert > Pictures > This Device.")
        print(f"  Technical detail: {exc}")
    else:
        print(f"  PNG diagram:    {png_path}")


if __name__ == "__main__":
    main()
