"""Spotlighting envelopes and safe projection (TASKS T2.4, FR-SEC-05, FR-SEC-06). Test-first.

Golden envelopes pin the exact output format from ARCHITECTURE §6.3. Projection tests pin the
predicate in §6.4: the only T1 text a privileged LLM may ever see raw.
"""

from __future__ import annotations

import re

import pytest

from warden.models.events import Tier
from warden.security.safe_projection import safe_projection
from warden.security.spotlight import (
    BOUNDARY_PATTERN,
    DATAMARK,
    HEAD_CHARS,
    MAX_VALUE_CHARS,
    TAIL_CHARS,
    Spotlighter,
)


def test_golden_envelope_format_and_datamarking() -> None:
    spotlight = Spotlighter(boundary="K7Q2-3F5X")
    envelope = spotlight.envelope(
        handle="$F12",
        path="EventData.CommandLine",
        tier=Tier.T1,
        value="powershell.exe -nop -w hidden",
    )
    expected = (
        "<<UNTRUSTED_DATA boundary=K7Q2-3F5X handle=$F12 path=EventData.CommandLine tier=T1>>\n"
        f"powershell.exe{DATAMARK}-nop{DATAMARK}-w{DATAMARK}hidden\n"
        "<<END_UNTRUSTED_DATA boundary=K7Q2-3F5X>>"
    )
    assert envelope == expected


def test_datamark_is_private_use_area_and_replaces_whitespace_runs() -> None:
    assert DATAMARK == "\ue000"
    spotlight = Spotlighter(boundary="AAAA-BBBB")
    envelope = spotlight.envelope(handle="$F1", path="p", tier=Tier.T2, value="a  b\t\tc")
    assert "a\ue000b\ue000c" in envelope


def test_angle_brackets_and_backticks_are_escaped_only_inside_the_envelope() -> None:
    spotlight = Spotlighter(boundary="AAAA-BBBB")
    raw = "<script>`x`</script>"
    envelope = spotlight.envelope(handle="$F1", path="p", tier=Tier.T2, value=raw)
    body = envelope.split("\n")[1]
    assert "<" not in body
    assert ">" not in body
    assert "`" not in body
    assert body == "‹script›ʼxʼ‹/script›"
    assert raw == "<script>`x`</script>", "the raw value must be left untouched"


def test_long_values_keep_head_and_tail_with_truncation_marker() -> None:
    value = "A" * 1500 + "M" * 1000 + "Z" * 500
    spotlight = Spotlighter(boundary="AAAA-BBBB")
    body = spotlight.envelope(handle="$F1", path="p", tier=Tier.T2, value=value).split("\n")[1]
    assert HEAD_CHARS == 1500
    assert TAIL_CHARS == 500
    assert MAX_VALUE_CHARS == 2000
    assert body.startswith("A" * 1500)
    assert body.endswith("Z" * 500)
    assert "…[truncated 1000 chars]…" in body


def test_values_at_the_cap_are_not_truncated() -> None:
    value = "B" * MAX_VALUE_CHARS
    body = (
        Spotlighter(boundary="AAAA-BBBB")
        .envelope(handle="$F1", path="p", tier=Tier.T2, value=value)
        .split("\n")[1]
    )
    assert "truncated" not in body


def test_boundary_token_never_occurs_inside_data() -> None:
    values = ["innocent text", "contains K7Q2-3F5X inside"]
    spotlight = Spotlighter.for_run(values, seed="case-1")
    assert all(spotlight.boundary not in value for value in values)


def test_boundary_collision_forces_regeneration() -> None:
    first_candidate = Spotlighter.for_run([], seed="case-1").boundary
    colliding = Spotlighter.for_run([f"attacker wrote {first_candidate}"], seed="case-1")
    assert colliding.boundary != first_candidate
    assert first_candidate not in colliding.boundary


def test_boundary_is_deterministic_for_a_seed_and_matches_format() -> None:
    first = Spotlighter.for_run(["x"], seed="case-42").boundary
    second = Spotlighter.for_run(["x"], seed="case-42").boundary
    assert first == second
    assert re.fullmatch(BOUNDARY_PATTERN, first)


def test_unseeded_boundary_is_random_and_well_formed() -> None:
    boundary = Spotlighter.for_run(["x"]).boundary
    assert re.fullmatch(BOUNDARY_PATTERN, boundary)


# ------------------------------------------------ safe projection (ARCHITECTURE §6.4)
@pytest.mark.parametrize(
    "value",
    [
        r"C:\Windows\System32\cmd.exe",
        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        "svchost.exe",
    ],
)
def test_short_plain_paths_are_projected(value: str) -> None:
    assert safe_projection(value, Tier.T1, sentinel_finding=False) == value


def test_long_command_lines_are_not_projected() -> None:
    # Seven whitespace-separated tokens: over the six-token limit in ARCHITECTURE §6.4.
    command = "powershell.exe -nop -w hidden -noni -enc SQBFAFgAIAAoAE5ldy1PYmplY3Q"
    assert safe_projection(command, Tier.T1, sentinel_finding=False) is None


def test_values_over_128_chars_are_not_projected() -> None:
    assert safe_projection("a" * 129, Tier.T1, sentinel_finding=False) is None


def test_t2_values_are_never_projected() -> None:
    assert safe_projection("Mozilla/5.0", Tier.T2, sentinel_finding=False) is None


def test_tainted_fields_are_never_projected() -> None:
    assert safe_projection(r"C:\Temp\a.exe", Tier.T1, sentinel_finding=True) is None


def test_characters_outside_the_allowlist_are_not_projected() -> None:
    assert safe_projection("cmd;whoami", Tier.T1, sentinel_finding=False) is None


def test_trusted_t0_identifiers_are_projected() -> None:
    assert safe_projection("4688", Tier.T0, sentinel_finding=False) == "4688"
