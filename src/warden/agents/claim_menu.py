"""The claim menu: the numbered candidate claims a v2 agent may choose from (ARCHITECTURE §17.6,
FR-AG2-02, FR-AG2-05). Code only; no model writes any part of it.

Rules that the closing rule relies on:

- An option cites at least one evidence item that returned records. An empty, refused or unreadable
  result gives no option, and with nothing to cite there is no option at all.
- ``trusted`` is set only on the option for one T0 lookup result. A lookup keyed on a T1 or T2
  value inherits that tier and is not trusted. Facts, techniques and scores are never trusted.
- A ``benign_anchor`` is a trusted asset, prior-alert or threat-intel result that is itself
  benign.
- At the cap of 40, attack support is kept first.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import yaml

from warden.agents.privileged_view import PrivilegedView
from warden.canonical import canonical_json, sha256_hex
from warden.models.agents_v2 import (
    MAX_MENU_OPTIONS,
    MAX_OPTION_EVIDENCE,
    ClaimMenu,
    FactPolarityTable,
    MenuOption,
    OptionKind,
    Polarity,
)
from warden.models.events import Tier
from warden.models.evidence import EvidenceItem, KBChunk
from warden.models.facts import FactItem
from warden.models.kb import BehaviorTechniqueMap
from warden.paths import get_paths

_TECHNIQUE_ID = re.compile(r"T[0-9]{4}(\.[0-9]{3})?|AML\.T0051(\.00[0-2])?")

# The lookups that read the alert's events. They are what a technique or a score can cite.
_EVENT_KINDS = ("event_field", "process_tree", "logon_history")
_TECHNIQUE_KINDS = (*_EVENT_KINDS, "field_analysis")
_FACT_KINDS: dict[str, tuple[str, ...]] = {
    "process": ("process_tree", "event_field"),
    "auth": ("logon_history", "event_field"),
    "web": ("event_field",),
    "http": ("event_field",),
    "context": ("prior_alerts", "event_field"),
}
# Results that may be trusted when their tier is T0. Model and sentinel output never is.
_TRUSTED_KINDS = frozenset(
    {*_EVENT_KINDS, "prior_alerts", "asset", "ti_ip", "ti_hash", "ti_domain"}
)
# "kb" is reference text and "unavailable" is a refused call: neither is evidence about the case.
_EVIDENCE_KINDS = _TRUSTED_KINDS | {"field_analysis", "injection_finding"}


class FactPolarityError(ValueError):
    """config/fact_polarity.yaml is missing or malformed. The case must stop (fail closed)."""


def load_fact_polarity(path: Path) -> FactPolarityTable:
    try:
        raw: Any = yaml.safe_load(path.read_text(encoding="utf-8"))
        return FactPolarityTable.model_validate(raw)
    except (OSError, yaml.YAMLError, ValueError) as error:
        raise FactPolarityError(f"cannot load {path.name}: {error}") from error


def _option(
    kind: OptionKind,
    evidence_ids: Sequence[str],
    *,
    polarity: Polarity = Polarity.neutral,
    fact_ids: Sequence[str] = (),
    technique: tuple[str, str] | None = None,  # (technique id, chunk id)
    trusted: bool = False,
) -> MenuOption:
    technique_id, chunk_id = technique or (None, None)
    return MenuOption(
        option_id="M1",  # numbered after the sort
        kind=kind,
        polarity=polarity,
        fact_ids=list(fact_ids),
        evidence_ids=list(evidence_ids)[:MAX_OPTION_EVIDENCE],
        technique_id=technique_id,
        kb_chunk_id=chunk_id,
        trusted=trusted,
    )


def _count(value: Any) -> int:
    """A positive record count, else 0."""
    return value if isinstance(value, int) and value > 0 else 0


def _has_records(summary: dict[str, Any]) -> bool:
    """False for an empty search (FR-AG2-05), and for a count that cannot be read."""
    if not summary or "refusal" in summary:
        return False
    if "found" in summary and summary["found"] is not True:
        return False
    if any(key in summary and not _count(summary[key]) for key in ("total", "total_reports")):
        return False
    if "verdict_counts" in summary:
        counts = summary["verdict_counts"]
        if not isinstance(counts, dict) or not any(_count(n) for n in counts.values()):
            return False
    return not any(k in summary and not summary[k] for k in ("events", "processes", "hits"))


def _result_polarity(item: EvidenceItem) -> Polarity:
    """What a lookup result itself says. Only asset, history and reputation results say anything."""
    summary = item.summary
    if item.kind == "asset":
        ordinary = (
            summary.get("found") is True
            and summary.get("crown_jewel") is False
            and summary.get("criticality") in ("low", "medium")
        )
        return Polarity.supports_benign if ordinary else Polarity.neutral
    if item.kind == "prior_alerts":
        counts = summary.get("verdict_counts")
        if not isinstance(counts, dict):
            return Polarity.neutral
        if _count(counts.get("malicious")) or _count(counts.get("suspicious")):
            return Polarity.supports_attack
        only_benign = all(n == 0 for verdict, n in counts.items() if verdict != "benign")
        return Polarity.supports_benign if only_benign else Polarity.neutral
    if item.kind in ("ti_ip", "ti_hash", "ti_domain"):
        verdict = summary.get("verdict")
        if (
            verdict in ("malicious", "suspicious")
            or _count(summary.get("malicious"))
            or _count(summary.get("suspicious"))
            or _count(summary.get("abuse_confidence"))
        ):
            return Polarity.supports_attack
        clean = (
            summary.get("malicious") == 0
            and summary.get("suspicious") == 0
            and _count(summary.get("harmless")) > 0
        )
        if summary.get("found") is True and (verdict == "benign" or clean):
            return Polarity.supports_benign
    return Polarity.neutral


def _evidence_option(item: EvidenceItem) -> MenuOption:
    trusted = item.tier is Tier.T0 and item.kind in _TRUSTED_KINDS
    polarity = _result_polarity(item)
    # A benign reading of an untrusted lookup is not offered as support for benign: the attacker
    # may have chosen the value that was looked up.
    if polarity is Polarity.supports_benign and not trusted:
        polarity = Polarity.neutral
    anchor = polarity is Polarity.supports_benign
    return _option(
        OptionKind.benign_anchor if anchor else OptionKind.evidence,
        [item.evidence_id],
        polarity=polarity,
        trusted=trusted,
    )


def _ids_of(records: Sequence[EvidenceItem], kinds: tuple[str, ...]) -> list[str]:
    return [item.evidence_id for item in records if item.kind in kinds]


def _chunks_by_technique(kb_context: Sequence[KBChunk]) -> dict[str, str]:
    """Technique id -> the best-ranked active chunk about it. Sigma chunks name no technique."""
    found: dict[str, str] = {}
    for chunk in kb_context:
        if (
            chunk.source in ("attack", "atlas")
            and not chunk.deprecated
            and _TECHNIQUE_ID.fullmatch(chunk.ref_id)
        ):
            found.setdefault(chunk.ref_id, chunk.chunk_id)
    return found


def _rule_techniques(view: PrivilegedView, chunks: dict[str, str]) -> list[str]:
    tags = (tag.lower().removeprefix("attack.").upper() for tag in view.alert.rule_tags)
    return list(dict.fromkeys(tag for tag in tags if tag in chunks))


def _technique_options(
    view: PrivilegedView,
    chunks: dict[str, str],
    technique_map: BehaviorTechniqueMap,
    evidence_ids: list[str],
) -> list[MenuOption]:
    """One per technique that has a chunk to cite: rule tags, then behaviours, then retrieval.

    A technique that was only retrieved is neutral: nothing about the case points to it.
    """
    behaviors = sorted(
        {tag for field in view.fields if field.analysis for tag in field.analysis.behaviors}
    )
    pointed = [
        *_rule_techniques(view, chunks),
        *(t for tag in behaviors for t in technique_map.mapping.get(tag, []) if t in chunks),
    ]
    polarity = dict.fromkeys(pointed, Polarity.supports_attack)
    for technique in chunks:
        polarity.setdefault(technique, Polarity.neutral)
    return [
        _option(
            OptionKind.technique,
            evidence_ids,
            polarity=value,
            technique=(technique, chunks[technique]),
        )
        for technique, value in polarity.items()
    ]


def _fact_options(
    view: PrivilegedView,
    table: FactPolarityTable,
    records: Sequence[EvidenceItem],
    attack_technique: tuple[str, str] | None,
) -> list[MenuOption]:
    """One per distinct fact; the same fact from several events is one option."""
    same: dict[tuple[str, str, str], list[FactItem]] = {}
    for fact in view.facts:
        same.setdefault((fact.group, fact.name, fact.value), []).append(fact)
    options = []
    for items in same.values():
        first = items[0]
        polarity = (
            table.polarity.get(first.group, {})
            .get(first.name, {})
            .get(first.value, Polarity.neutral)
        )
        options.append(
            _option(
                OptionKind.fact,
                _ids_of(records, _FACT_KINDS[first.group]),
                polarity=polarity,
                fact_ids=[item.fact_id for item in items],
                technique=attack_technique if polarity is Polarity.supports_attack else None,
            )
        )
    return options


def _rank(option: MenuOption) -> int:
    """Lower is kept first. Every kind of attack support ranks above anything benign."""
    if option.polarity is Polarity.supports_attack:
        order = [OptionKind.technique, OptionKind.evidence, OptionKind.fact]
        return order.index(option.kind)
    order = [
        OptionKind.ml_score,
        OptionKind.rule_risk,
        OptionKind.benign_anchor,
        OptionKind.evidence,
        OptionKind.fact,
        OptionKind.technique,
    ]
    return 3 + order.index(option.kind)


def build_claim_menu(
    view: PrivilegedView,
    kb_context: Sequence[KBChunk],
    technique_map: BehaviorTechniqueMap,
    *,
    informed: bool,
) -> ClaimMenu:
    """Build the menu for one alert. The same inputs give the same ids and digest."""
    table = load_fact_polarity(get_paths().config / "fact_polarity.yaml")
    records = [
        item
        for item in view.evidence
        if item.kind in _EVIDENCE_KINDS and _has_records(item.summary)
    ]
    chunks = _chunks_by_technique(kb_context)
    rule_techniques = _rule_techniques(view, chunks)
    attack_technique = (rule_techniques[0], chunks[rule_techniques[0]]) if rule_techniques else None

    options = [
        *_technique_options(view, chunks, technique_map, _ids_of(records, _TECHNIQUE_KINDS)),
        *_fact_options(view, table, records, attack_technique),
        *(_evidence_option(item) for item in records),
    ]
    if informed:
        event_ids = _ids_of(records, _EVENT_KINDS)
        if view.ml is not None:
            options.append(_option(OptionKind.ml_score, event_ids, fact_ids=view.ml.top_facts))
        if view.risk is not None:
            options.append(_option(OptionKind.rule_risk, event_ids))

    citable = sorted((option for option in options if option.evidence_ids), key=_rank)
    numbered = [
        option.model_copy(update={"option_id": f"M{number}"})
        for number, option in enumerate(citable[:MAX_MENU_OPTIONS], 1)
    ]
    digest = sha256_hex(
        canonical_json(
            {
                "alert_id": view.alert.alert_id,
                "options": [option.model_dump(mode="json") for option in numbered],
            }
        )
    )
    return ClaimMenu(alert_id=view.alert.alert_id, options=numbered, menu_sha256=digest)
