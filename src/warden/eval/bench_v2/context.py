"""Switch the data directory to an isolated suite root (ARCHITECTURE §17.2, REQUIREMENTS C-8).

Enter the context before any store is opened: a store built earlier keeps its old path.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import get_args

from warden.models.bench_v2 import Suite
from warden.paths import WardenPaths, get_paths, reset_caches

_ENV_VAR = "WARDEN_DATA_DIR"


class BenchIsolationError(RuntimeError):
    """A benchmark step would touch something outside its suite root."""


@dataclass(frozen=True)
class BenchContext:
    suite: Suite
    source_raw: Path  # the default data directory's raw/, where the archives are
    paths: WardenPaths  # paths.data == bench_v2_root / suite


@contextmanager
def bench_context(suite: Suite) -> Iterator[BenchContext]:
    """Point ``WARDEN_DATA_DIR`` at the suite root and restore it on exit, error or not."""
    if suite not in get_args(Suite):
        raise BenchIsolationError(f"unknown suite: {suite!r}")
    outer = get_paths()
    if outer.data.parent.name == outer.bench_v2_root.name:
        raise BenchIsolationError(f"already inside a suite root: {outer.data}")
    bench_root = outer.bench_v2_root.resolve()
    root = bench_root / suite
    if root.resolve() != root:
        raise BenchIsolationError(f"suite root is a link to somewhere else: {root}")

    previous = os.environ.get(_ENV_VAR)
    try:
        os.environ[_ENV_VAR] = str(root)
        reset_caches()
        paths = get_paths()
        if paths.data != root:
            raise BenchIsolationError(f"data directory did not switch to {root}")
        yield BenchContext(suite=suite, source_raw=outer.raw, paths=paths)
    finally:
        if previous is None:
            os.environ.pop(_ENV_VAR, None)
        else:
            os.environ[_ENV_VAR] = previous
        reset_caches()


def assert_inside_bench(path: Path, ctx: BenchContext) -> None:
    """Raise unless ``path``, after resolving links and ``..``, is inside the suite root."""
    if not path.resolve().is_relative_to(ctx.paths.data):
        raise BenchIsolationError(f"outside the {ctx.suite} suite root: {path}")
