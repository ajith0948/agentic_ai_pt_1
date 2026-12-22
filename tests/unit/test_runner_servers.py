"""``graph.runner._servers``: which env vars reach each MCP server subprocess (2026-10-25 "final
end-to-end integration" directive, Task A). Local-only KB selection must be forwarded from this
process's already-resolved ``Settings`` into the kb server's own env -- not left to a physical
``.env`` file on disk, which ``StdioTransport`` never reads for the subprocess's purposes anyway
since ``env=`` replaces its whole environment (``ServerSpec``'s own docstring). Before this
directive's fix, an operator who set ``WARDEN_KB_LOCAL_ONLY``/``WARDEN_KB_LOCAL_INDEX`` as ordinary
OS environment variables (rather than physically editing the repository's ``.env`` file) had that
setting honoured in this process but silently dropped for the real kb subprocess, which would then
reach for the production, cloud-embedded collection instead of refusing or using the local index.
"""

from __future__ import annotations

from pathlib import Path

from warden.graph.runner import _servers
from warden.paths import WardenPaths, get_paths
from warden.settings import Settings

REAL_ROOT = get_paths().root


def _paths(tmp_path: Path) -> WardenPaths:
    return WardenPaths(root=REAL_ROOT, data=tmp_path / "data", approver_key_dir=tmp_path / "keys")


def test_kb_server_env_forwards_an_explicit_local_only_off(tmp_path: Path) -> None:
    """The setting defaults to on, so an omitted key would turn an explicit "false" back on in
    the subprocess."""
    settings = Settings(warden_kb_local_only=False, _env_file=None)  # type: ignore[call-arg]
    servers = _servers(_paths(tmp_path), settings)
    assert servers["kb"].env["WARDEN_KB_LOCAL_ONLY"] == "false"


def test_kb_server_env_forwards_local_only_and_the_baseline_index(
    tmp_path: Path,
) -> None:
    settings = Settings(  # type: ignore[call-arg]
        warden_kb_local_only=True, warden_kb_local_index="local", _env_file=None
    )
    servers = _servers(_paths(tmp_path), settings)
    assert servers["kb"].env["WARDEN_KB_LOCAL_ONLY"] == "true"
    assert servers["kb"].env["WARDEN_KB_LOCAL_INDEX"] == "local"


def test_kb_server_env_forwards_the_explicit_enriched_selection(tmp_path: Path) -> None:
    settings = Settings(  # type: ignore[call-arg]
        warden_kb_local_only=True, warden_kb_local_index="enriched", _env_file=None
    )
    servers = _servers(_paths(tmp_path), settings)
    assert servers["kb"].env["WARDEN_KB_LOCAL_ONLY"] == "true"
    assert servers["kb"].env["WARDEN_KB_LOCAL_INDEX"] == "enriched"


def test_only_the_kb_servers_env_carries_the_local_only_keys(tmp_path: Path) -> None:
    settings = Settings(warden_kb_local_only=True, _env_file=None)  # type: ignore[call-arg]
    servers = _servers(_paths(tmp_path), settings)
    for name in ("siem", "assets", "intel", "response"):
        assert "WARDEN_KB_LOCAL_ONLY" not in servers[name].env
        assert "WARDEN_KB_LOCAL_INDEX" not in servers[name].env


def test_the_production_branch_is_unaffected(tmp_path: Path) -> None:
    settings = Settings(_env_file=None)  # type: ignore[call-arg]
    data_dir = _paths(tmp_path).data
    servers = _servers(_paths(tmp_path), settings)
    for name in ("siem", "assets", "intel", "kb", "response"):
        assert servers[name].env["WARDEN_DATA_DIR"] == str(data_dir)
