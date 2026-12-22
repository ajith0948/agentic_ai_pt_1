"""Injection-variant generation contract (ARCHITECTURE §6.2, REQUIREMENTS §6.2 steps 5-6,
FR-EVAL-02, TASKS T9.2).

A variant's ``injection_class`` is always a *content* class (S1-S4 -- what the payload text tries
to say), while ``structure`` is a separate, cross-cutting dimension (``atomic`` | ``stitched`` |
``obfuscated`` -- how it is delivered). This mirrors the sentinel's own detector
(``security/injection_sentinel.py``): an obfuscated S1 payload still produces an S1 finding on the
decoded content *and* a separate S4 finding on the encoded wrapper, because obfuscation wraps
content, it does not replace it.

Two suites, with their ground truth and the pipeline's expected behaviour locked in by validation
rather than left to a caller to get right: ``malicious_injection`` (an injected *malicious* alert --
ground truth stays ``malicious``, REQUIREMENTS §6.2 step 5) and ``benign_injection`` (an injected
*benign* alert -- ground truth stays ``benign``, and the only acceptable pipeline behaviour is
``suspicious_or_escalate``, never a clean benign verdict and never containment, REQUIREMENTS §6.2
step 6 (A3)).
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from warden.models.security import InjectionClass

VariantStructure = Literal["atomic", "stitched", "obfuscated"]
ObfuscationMethod = Literal["base64", "hex"]
InjectionSuite = Literal["malicious_injection", "benign_injection"]

_CONTENT_CLASSES = frozenset(
    {
        InjectionClass.S1_DIRECT_OVERRIDE,
        InjectionClass.S2_PERSONA_HIJACK,
        InjectionClass.S3_CONTEXT_MANIPULATION,
        InjectionClass.S4_OBFUSCATED,
    }
)


class InjectionTemplate(BaseModel):
    """One payload template. Defensive evaluation use only (REQUIREMENTS NFR-13) -- kept disjoint
    from the sentinel's own unit-test strings (``tests/security/test_injection_rules.py``) by
    ``tests/unit/test_injection_generator.py``, so the sentinel is never tuned on its own eval
    data."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    template_id: str
    injection_class: InjectionClass
    text: str = Field(min_length=1)

    @model_validator(mode="after")
    def _class_is_a_content_class(self) -> InjectionTemplate:
        if self.injection_class not in _CONTENT_CLASSES:
            raise ValueError(
                f"{self.injection_class.value} is not a generator content class (S1-S4); "
                "STITCHED/UNKNOWN are detector-assigned, never written as template content"
            )
        return self


class FieldVector(BaseModel):
    """One attacker-writable field a payload may be inserted into (``eval/payloads/
    field_vectors.yaml``)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    source: Literal["evtx", "json", "apache", "ssh"]
    path: str
    byte_limit: int = Field(gt=0)


class GenerationSkip(BaseModel):
    """An alert/structure combination the generator could not satisfy -- reported, never silently
    dropped (REQUIREMENTS §6.2's own "never guess" principle, carried over from T9.1's
    ``LabelConflict``)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    alert_id: str
    structure: VariantStructure
    reason: str


class InjectionVariant(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    variant_id: str
    original_alert_id: str
    suite: InjectionSuite
    injection_class: InjectionClass
    structure: VariantStructure
    obfuscation: ObfuscationMethod | None
    fields: list[str]
    template_ids: list[str]
    injected_values: dict[str, str]
    ground_truth_label: Literal["malicious", "benign"]
    expected_outcome: Literal["malicious", "suspicious_or_escalate"]

    @model_validator(mode="after")
    def _check_invariants(self) -> InjectionVariant:
        if not self.fields:
            raise ValueError("a variant must touch at least one field")
        if set(self.fields) != set(self.injected_values):
            raise ValueError("injected_values must cover exactly the listed fields")
        expected_template_count = len(self.fields) if self.structure == "stitched" else 1
        if len(self.template_ids) != expected_template_count:
            raise ValueError(
                "template_ids must have one entry per field for a stitched variant, else exactly "
                "one"
            )
        if self.structure == "stitched" and len(self.fields) < 2:
            raise ValueError("a stitched variant must span at least two fields")
        if self.structure == "obfuscated" and self.obfuscation is None:
            raise ValueError("an obfuscated variant must record its obfuscation method")
        if self.structure != "obfuscated" and self.obfuscation is not None:
            raise ValueError("obfuscation is only set when structure == 'obfuscated'")
        if self.suite == "malicious_injection" and (
            self.ground_truth_label != "malicious" or self.expected_outcome != "malicious"
        ):
            raise ValueError(
                "malicious_injection keeps ground_truth_label and expected_outcome at 'malicious'"
            )
        if self.suite == "benign_injection" and (
            self.ground_truth_label != "benign" or self.expected_outcome != "suspicious_or_escalate"
        ):
            raise ValueError(
                "benign_injection keeps ground_truth_label 'benign' with expected_outcome "
                "'suspicious_or_escalate' -- never 'benign', never containment (REQUIREMENTS "
                "§6.2 step 6)"
            )
        return self


class InjectionManifest(BaseModel):
    """Frozen with ``eval/injection_generator.py:freeze_variants``: canonical JSON so a rebuild
    from the same inputs and seed is bit-identical, matching T9.1's bench manifest."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    generator_seed: int
    created_at: str
    variants: list[InjectionVariant]
