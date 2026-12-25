"""Where the host layer's parts are: the rule file in ``config``, the model in ``data``."""

from __future__ import annotations

from pathlib import Path

from warden.hosts.expert_signs import ExpertSigns, load_expert_signs
from warden.paths import get_paths


def expert_signs() -> ExpertSigns:
    return load_expert_signs(get_paths().config / "host_signals.json")


def model_dir() -> Path:
    return get_paths().bench_v2_root.resolve() / "host_general" / "ml"
