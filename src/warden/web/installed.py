"""Where the web layer's parts are: the pattern file in ``config``, the model in ``data``."""

from __future__ import annotations

from pathlib import Path

from warden.paths import get_paths
from warden.web.hard_signs import HardSigns, load_hard_signs
from warden.web.signals import SignalSet, load_signals


def signal_set() -> SignalSet:
    return load_signals(get_paths().config / "web_signals.json")


def signs_path() -> Path:
    return get_paths().config / "web_hard_signs.json"


def hard_signs() -> HardSigns:
    return load_hard_signs(signs_path())


def model_dir() -> Path:
    return get_paths().bench_v2_root.resolve() / "web_general" / "ml"
