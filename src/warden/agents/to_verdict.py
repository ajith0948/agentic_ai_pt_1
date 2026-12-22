"""``to_verdict`` (ARCHITECTURE §17.6, FR-AG2-05): a judgement's selected options as v1 claims,
for the unchanged v1 citation verifier. Code only.

- A claim cites exactly its option's evidence and knowledge chunk. Its statement is built from
  enum values, never from log text.
- ``supports_malicious`` needs an option that supports attack and carries a chunk of a technique
  the alert's rule names: the v1 verifier accepts no other grounding for a claim built here.
- An option whose chunk is for any other technique (behaviour map or retrieval) gives no claim,
  because the verifier would reject its reference under any stance.
- ``malicious`` with attack support but no such chunk becomes ``suspicious``: many alerts have a
  rule with no technique tag, and dropping the case would lose the finding.
- With nothing left that supports the verdict there is no verdict, and the case goes to a human.
"""

from __future__ import annotations

import re
from collections.abc import Collection, Mapping
from typing import Literal

from warden.agents.closing_rule import options_by_id
from warden.models.agents_v2 import ClaimMenu, Judgement, MenuOption, OptionKind, Polarity
from warden.models.config_models import PolicyConfig
from warden.models.evidence import EvidenceRef, KBRef
from warden.models.verdict import ActionRequest, Claim, Verdict

_Stance = Literal["supports_malicious", "supports_benign", "context"]
_Severity = Literal["info", "medium", "high"]

# A judgement carries no severity, so code sets it from the verdict.
_SEVERITY: dict[str, _Severity] = {"malicious": "high", "suspicious": "medium", "benign": "info"}
_HANDLE = re.compile(r"\$[A-Z]+[0-9]+")


def _stance(option: MenuOption, grounded: bool) -> _Stance:
    if option.polarity is Polarity.supports_attack and grounded:
        return "supports_malicious"
    if option.kind is OptionKind.benign_anchor and option.trusted:
        return "supports_benign"
    return "context"


def _kb_refs(option: MenuOption) -> list[KBRef]:
    if option.kb_chunk_id is None or option.technique_id is None:
        return []
    return [
        KBRef.model_validate(
            {
                "source": option.kb_chunk_id.split(":", 1)[0],
                "ref_id": option.technique_id,
                "chunk_id": option.kb_chunk_id,
            }
        )
    ]


def _actions(
    j: Judgement, policy: PolicyConfig, targets: Mapping[str, str], claim_ids: list[str]
) -> list[ActionRequest]:
    """The judge's catalogued actions that have a target, each resting on the malicious claims."""
    if j.verdict == "benign" or not claim_ids:
        return []
    actions = []
    for name in j.actions:
        if policy.action(name) is None or name not in targets:
            continue
        if not _HANDLE.fullmatch(targets[name]):
            raise ValueError("an action target must be a handle")
        actions.append(
            ActionRequest(action=name, target_handle=targets[name], rationale_claim_ids=claim_ids)
        )
    return actions


def to_verdict(
    j: Judgement,
    *,
    menu: ClaimMenu,
    policy: PolicyConfig,
    alert_id: str,
    rule_techniques: Collection[str],
    targets: Mapping[str, str] | None = None,
) -> Verdict | None:
    """The verdict with one claim per citable selected option, or ``None`` for insufficient
    evidence. An unknown option id or another alert's menu raises ``ValueError``.

    ``rule_techniques`` are the alert's own ATT&CK tags, as ``rule_tag_queries`` gives them.
    ``targets`` maps an action name to the handle it acts on; an action without one is dropped.
    """
    options = options_by_id(menu, alert_id=alert_id, option_ids=j.selected)
    if j.verdict == "insufficient_evidence":
        return None

    named_by_rule = {technique.upper() for technique in rule_techniques}
    claims: list[Claim] = []
    techniques: list[str] = []
    attack_support = False
    for option_id in j.selected:
        option = options[option_id]
        grounded = (
            option.kb_chunk_id is not None
            and option.technique_id is not None
            and option.technique_id.upper() in named_by_rule
        )
        if option.kb_chunk_id is not None and not grounded:
            continue
        stance = _stance(option, grounded)
        attack_support = attack_support or option.polarity is Polarity.supports_attack
        if stance == "supports_malicious" and option.technique_id not in (None, *techniques):
            techniques.append(str(option.technique_id))
        claims.append(
            Claim(
                claim_id=f"C{len(claims) + 1}",
                statement=(
                    f"Menu option {option.option_id}: {option.kind} option, "
                    f"polarity {option.polarity}."
                ),
                stance=stance,
                evidence_refs=[EvidenceRef(evidence_id=e) for e in option.evidence_ids],
                kb_refs=_kb_refs(option),
            )
        )

    malicious_ids = [c.claim_id for c in claims if c.stance == "supports_malicious"]
    supported = {
        "malicious": bool(malicious_ids),
        "suspicious": attack_support,
        "benign": any(c.stance == "supports_benign" for c in claims),
    }
    decided = j.verdict
    if decided == "malicious" and not malicious_ids:
        decided = "suspicious"
    if not supported[decided]:
        return None
    return Verdict(
        verdict=decided,
        severity=_SEVERITY[decided],
        confidence=0.0,  # not measured: a judgement has none, and the gate never reads it
        claims=claims,
        attack_techniques=[] if decided == "benign" else techniques,
        recommended_actions=_actions(j, policy, targets or {}, malicious_ids),
        acknowledged_injections=[],
    )
