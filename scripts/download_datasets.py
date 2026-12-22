"""Download the datasets listed in config/datasets.yaml. Same as `uv run warden data download`.

Usage: uv run python scripts/download_datasets.py [--minimal]
"""

from __future__ import annotations

import sys

from warden.cli import app

if __name__ == "__main__":
    app(args=["data", "download", *sys.argv[1:]], prog_name="warden")
