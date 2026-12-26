"""Is each part of WARDEN ready on this computer (ARCHITECTURE §12.9)? Nothing is started."""

from __future__ import annotations

import ctypes
import sys
import threading
from collections.abc import Callable

from warden.doctor import CheckResult, run_local_checks
from warden.governance.audit_ledger import AuditLedger
from warden.hosts.installed import expert_signs
from warden.models.console import HealthCheck, PcLoad
from warden.paths import WardenPaths, get_paths

_NAMES = {
    "ollama": "AI agents (Ollama)",
    "web_model": "ML for web requests",
    "host_model": "ML for Windows logs",
}
_GB = 1024**3


def _rules(paths: WardenPaths) -> HealthCheck:
    count = sum(1 for _ in paths.sigma_dir.rglob("*.yml"))
    return HealthCheck(name="Detection rules", ok=count > 0, detail=f"{count:,} rules in place")


def _signs(paths: WardenPaths) -> HealthCheck:
    expert_signs()
    return HealthCheck(name="Known attack signs", ok=True, detail="public expert rules loaded")


def _ledger(paths: WardenPaths) -> HealthCheck:
    if not paths.ledger_file.is_file():
        return HealthCheck(name="Audit log", ok=True, detail="empty, nothing recorded yet")
    result = AuditLedger(paths.ledger_file).verify(
        anchors_file=paths.reports / "ledger_anchors.txt"
    )
    detail = f"{result.count:,} entries, unchanged" if result.ok else "changed or incomplete"
    return HealthCheck(name="Audit log", ok=result.ok, detail=detail)


def _local(result: CheckResult) -> HealthCheck:
    name = _NAMES.get(result.name, result.name)
    return HealthCheck(name=name, ok=result.status == "ok", detail=result.detail)


def checks(paths: WardenPaths | None = None) -> list[HealthCheck]:
    paths = paths or get_paths()
    own: tuple[tuple[str, Callable[[WardenPaths], HealthCheck]], ...] = (
        ("Detection rules", _rules),
        ("Known attack signs", _signs),
        ("Audit log", _ledger),
    )
    found = []
    for name, check in own:
        try:
            found.append(check(paths))
        except Exception as exc:  # a broken part is a result here, not a crash
            detail = f"broken ({type(exc).__name__})"
            found.append(HealthCheck(name=name, ok=False, detail=detail))
    return found + [_local(result) for result in run_local_checks(paths)]


class _Memory(ctypes.Structure):
    _fields_ = (
        ("length", ctypes.c_uint32),
        ("load", ctypes.c_uint32),
        ("total", ctypes.c_uint64),
        ("free", ctypes.c_uint64),
        ("total_page", ctypes.c_uint64),
        ("free_page", ctypes.c_uint64),
        ("total_virtual", ctypes.c_uint64),
        ("free_virtual", ctypes.c_uint64),
        ("free_extended", ctypes.c_uint64),
    )


class PcMeter:
    """How busy this computer is, from Windows itself. The processor's load is the share since the
    call before, so the first call has none."""

    def __init__(self) -> None:
        self._last: tuple[int, int] | None = None
        self._lock = threading.Lock()

    def read(self) -> PcLoad:
        if sys.platform != "win32":
            return PcLoad(cpu=None, memory=None, memory_used_gb=None, memory_total_gb=None)
        idle, kernel, user = (ctypes.c_uint64() for _ in range(3))
        kernel32 = ctypes.windll.kernel32
        cpu = None
        with self._lock:
            if kernel32.GetSystemTimes(*map(ctypes.byref, (idle, kernel, user))):
                now = (idle.value, kernel.value + user.value)  # the kernel's time holds the idle
                if self._last is not None and (total := now[1] - self._last[1]) > 0:
                    cpu = round(100 * (1 - (now[0] - self._last[0]) / total), 1)
                self._last = now
        memory = _Memory(length=ctypes.sizeof(_Memory))
        if not kernel32.GlobalMemoryStatusEx(ctypes.byref(memory)):
            return PcLoad(cpu=cpu, memory=None, memory_used_gb=None, memory_total_gb=None)
        used = memory.total - memory.free
        return PcLoad(
            cpu=None if cpu is None else min(100.0, max(0.0, cpu)),
            memory=round(100 * used / memory.total, 1),
            memory_used_gb=round(used / _GB, 1),
            memory_total_gb=round(memory.total / _GB, 1),
        )
