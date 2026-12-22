"""One run per method, mode and ``test*`` split (ARCHITECTURE §17.2, FR-BEN-08).

The record is appended before the run starts, so a crashed run counts. A log that cannot be read
or written stops the run, forced or not. The file name matches pytest's pattern, so ``__test__``
keeps pytest from collecting it.
"""

from __future__ import annotations

import json
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, get_args

from warden.eval.bench_v2.context import BenchContext, assert_inside_bench
from warden.models.bench_v2 import Method, SplitV2

__test__ = False

LOG_NAME = "test_runs.jsonl"


class TestLockError(RuntimeError):
    """A ``test*`` run is refused: it was run before, or the log cannot be trusted."""

    __test__ = False


def _read(path: Path) -> list[tuple[str, str | None, str]]:
    """``(method, mode, split)`` of every earlier run."""
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return []
    except (OSError, UnicodeDecodeError) as exc:
        raise TestLockError(f"cannot read {path}: {type(exc).__name__}") from exc
    runs: list[tuple[str, str | None, str]] = []
    for number, line in enumerate(text.splitlines(), start=1):
        try:
            row: Any = json.loads(line)
            method, mode, split = row["method"], row["mode"], row["split"]
            if not (
                isinstance(method, str)
                and isinstance(split, str)
                and (mode is None or isinstance(mode, str))
            ):
                raise TypeError
        except (ValueError, KeyError, TypeError, RecursionError):
            raise TestLockError(f"cannot read {path}: bad record on line {number}") from None
        runs.append((method, mode, split))
    return runs


def check_and_log_test_run(
    ctx: BenchContext, *, method: Method, mode: str | None, split: SplitV2, force: bool
) -> None:
    """Refuse a second run unless ``force``, then record this one. Other splits are never locked."""
    if split not in get_args(SplitV2):
        raise TestLockError(f"unknown split: {split!r}")
    if not split.startswith("test"):
        return
    path = ctx.paths.bench_dir / LOG_NAME
    assert_inside_bench(path, ctx)
    if (method, mode, split) in _read(path) and not force:
        raise TestLockError(
            f"{method} (mode {mode or 'none'}) has already run on {ctx.suite} {split}; "
            "--force-rerun runs it again and records it as forced"
        )
    record = {
        "at": datetime.now(UTC).isoformat(),
        "suite": ctx.suite,
        "method": method,
        "mode": mode,
        "split": split,
        "forced": force,
    }
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps(record) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
    except OSError as exc:
        raise TestLockError(f"cannot write {path}: {type(exc).__name__}") from exc
