"""Which planned tools a run cannot execute, derived from the settings (2026-10-25 real backlog).

``graph/runner.py`` starts the ``intel`` MCP server with a provider key only when that key is
configured (``_servers``); a key-less provider's tool can only fail, and a failed call is
``needs_human``. So the runner tells the planner which tools to leave out, and these tests pin that
the answer follows the same key rule as ``_servers`` -- including that nothing local is ever hidden.
"""

from __future__ import annotations

from typing import Any, cast

from warden.graph.runner import _configurable, _servers, unavailable_tools
from warden.paths import get_paths
from warden.settings import Settings
from warden.tools.validation import TOOL_ARGS

VT_TOOLS = {"intel.virustotal_hash", "intel.virustotal_ip", "intel.virustotal_domain"}
ABUSEIPDB_TOOLS = {"intel.abuseipdb_ip"}


def _settings(**keys: str) -> Settings:
    return Settings(_env_file=None, **keys)  # type: ignore[call-arg, arg-type]


def test_with_no_threat_intel_key_every_keyed_lookup_is_unavailable() -> None:
    assert unavailable_tools(_settings()) == frozenset(VT_TOOLS | ABUSEIPDB_TOOLS)


def test_a_virustotal_key_makes_only_the_virustotal_tools_available() -> None:
    assert unavailable_tools(_settings(vt_api_key="k")) == frozenset(ABUSEIPDB_TOOLS)


def test_an_abuseipdb_key_makes_only_that_tool_available() -> None:
    assert unavailable_tools(_settings(abuseipdb_api_key="k")) == frozenset(VT_TOOLS)


def test_with_both_keys_nothing_is_unavailable() -> None:
    assert unavailable_tools(_settings(vt_api_key="k", abuseipdb_api_key="k")) == frozenset()


def test_the_local_threat_intel_lookup_is_never_reported_unavailable() -> None:
    # `intel.local_ti` reads a fixture file and needs no key
    assert "intel.local_ti" not in unavailable_tools(_settings())


def test_every_unavailable_tool_is_a_real_tool() -> None:
    # a typo here would silently hide nothing and leave the blocked-backlog bug in place
    assert unavailable_tools(_settings()) <= set(TOOL_ARGS)


def test_the_answer_follows_the_same_key_rule_as_the_intel_server_environment() -> None:
    paths = get_paths()
    for keys in ({}, {"vt_api_key": "k"}, {"abuseipdb_api_key": "k"}):
        settings = _settings(**keys)
        env = _servers(paths, settings)["intel"].env
        hidden = unavailable_tools(settings)
        assert ("VT_API_KEY" in env) == VT_TOOLS.isdisjoint(hidden)
        assert ("ABUSEIPDB_API_KEY" in env) == ABUSEIPDB_TOOLS.isdisjoint(hidden)


def test_the_run_configuration_carries_the_set_to_the_planner() -> None:
    dummy = cast("Any", object())
    config = _configurable(
        get_paths(),
        "case-1",
        store=dummy,
        ledger=dummy,
        broker=dummy,
        router=dummy,
        playbooks={},
        policy=dummy,
        kb_chunks={},
        unavailable_tools=frozenset({"intel.virustotal_ip"}),
    )

    assert config["configurable"]["unavailable_tools"] == frozenset({"intel.virustotal_ip"})
