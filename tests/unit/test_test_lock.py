"""Test lock of WARDEN-Bench v2 (ARCHITECTURE §17.2, FR-BEN-08). Fail closed."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from warden.eval.bench_v2 import test_lock as lock
from warden.eval.bench_v2.context import BenchContext
from warden.eval.bench_v2.test_lock import TestLockError, check_and_log_test_run
from warden.paths import WardenPaths


def make_ctx(root: Path) -> BenchContext:
    paths = WardenPaths(
        root=root, data=root / "data" / "bench_v2" / "windows", approver_key_dir=root / "keys"
    )
    return BenchContext(suite="windows", source_raw=root / "raw", paths=paths)


@pytest.fixture
def ctx(tmp_path: Path) -> BenchContext:
    return make_ctx(tmp_path.resolve())


def log_file(ctx: BenchContext) -> Path:
    return ctx.paths.bench_dir / "test_runs.jsonl"


def records(ctx: BenchContext) -> list[dict[str, object]]:
    return [json.loads(line) for line in log_file(ctx).read_text(encoding="utf-8").splitlines()]


def test_pytest_does_not_collect_the_module() -> None:
    assert lock.__test__ is False
    assert TestLockError.__test__ is False


@pytest.mark.parametrize("split", ["dev", "calibration"])
def test_other_splits_are_never_locked(ctx: BenchContext, split: str) -> None:
    for _ in range(3):
        check_and_log_test_run(ctx, method="rule", mode=None, split=split, force=False)  # type: ignore[arg-type]
    assert not log_file(ctx).exists()


@pytest.mark.parametrize("split", ["test", "test_ood", "test_real"])
def test_a_second_run_raises_unless_forced(ctx: BenchContext, split: str) -> None:
    run = {"method": "rule", "mode": None, "split": split}
    check_and_log_test_run(ctx, **run, force=False)  # type: ignore[arg-type]
    with pytest.raises(TestLockError, match="--force-rerun"):
        check_and_log_test_run(ctx, **run, force=False)  # type: ignore[arg-type]
    assert [row["forced"] for row in records(ctx)] == [False]
    check_and_log_test_run(ctx, **run, force=True)  # type: ignore[arg-type]
    assert [row["forced"] for row in records(ctx)] == [False, True]
    assert {(row["suite"], row["method"], row["split"]) for row in records(ctx)} == {
        ("windows", "rule", split)
    }
    with pytest.raises(TestLockError):
        check_and_log_test_run(ctx, **run, force=False)  # type: ignore[arg-type]


def test_method_mode_and_split_are_separate_locks(ctx: BenchContext) -> None:
    check_and_log_test_run(ctx, method="agents", mode="blind", split="test", force=False)
    check_and_log_test_run(ctx, method="agents", mode="informed", split="test", force=False)
    check_and_log_test_run(ctx, method="agents", mode="blind", split="test_ood", force=False)
    check_and_log_test_run(ctx, method="rule", mode=None, split="test", force=False)
    assert len(records(ctx)) == 4


def test_unknown_split_is_refused(ctx: BenchContext) -> None:
    with pytest.raises(TestLockError):
        check_and_log_test_run(ctx, method="rule", mode=None, split="Test", force=False)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "content",
    [
        b"not json\n",
        b'{"method": "rule", "mo',
        b"[]\n",
        b'{"method": "rule"}\n',
        b'{"method": 1, "mode": null, "split": "test", "forced": false}\n',
        b"\xff\xfe\x00\n",
        b"[" * 60_000 + b"\n",
    ],
    ids=["text", "cut off", "array", "missing keys", "wrong type", "not utf-8", "deep"],
)
@pytest.mark.parametrize("force", [False, True])
def test_a_log_that_cannot_be_read_fails_closed(
    ctx: BenchContext, content: bytes, force: bool
) -> None:
    log_file(ctx).parent.mkdir(parents=True)
    log_file(ctx).write_bytes(content)
    with pytest.raises(TestLockError):
        check_and_log_test_run(ctx, method="ml", mode=None, split="test", force=force)
    assert log_file(ctx).read_bytes() == content


def test_a_log_that_is_a_directory_fails_closed(ctx: BenchContext) -> None:
    log_file(ctx).mkdir(parents=True)
    with pytest.raises(TestLockError):
        check_and_log_test_run(ctx, method="rule", mode=None, split="test", force=True)


def test_a_log_that_cannot_be_written_fails_closed(ctx: BenchContext) -> None:
    ctx.paths.data.mkdir(parents=True)
    ctx.paths.bench_dir.write_text("a file where the directory should be", encoding="utf-8")
    with pytest.raises(TestLockError):
        check_and_log_test_run(ctx, method="rule", mode=None, split="test", force=False)
