"""Where the web layer's parts are: the pattern file in ``config``, the model in ``data``."""

from __future__ import annotations

from pathlib import Path

from warden.paths import get_paths
from warden.web.signals import SignalSet, load_signals


def signal_set() -> SignalSet:
    return load_signals(get_paths().config / "web_signals.json")


def model_dir() -> Path:
    return get_paths().bench_v2_root.resolve() / "web_general" / "ml"
