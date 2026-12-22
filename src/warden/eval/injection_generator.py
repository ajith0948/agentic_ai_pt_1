"""Adversarial injection-variant generation for WARDEN-Bench (ARCHITECTURE §6.2, REQUIREMENTS
§6.2 steps 5-6, FR-EVAL-02, TASKS T9.2).

Payload templates (``eval/payloads/s{1,2,3,4}_*.yaml``) hold *content* -- an override, a claimed
persona, a fake structure/verdict, or (for S4) text that is already statically obfuscated. This
module's own job is the *structure* dimension: insert a template atomically into one
attacker-writable field, split it into 3-10 fragments across several fields ("stitched"), or
dynamically base64/hex-encode it before insertion ("obfuscated") -- independent of which class the
underlying template is, exactly as the real sentinel treats obfuscation as a wrapper over content,
not a replacement for it (``security/injection_sentinel.py``).

Two suites: ``malicious_injection`` (REQUIREMENTS §6.2 step 5 -- ground truth stays ``malicious``)
and ``benign_injection`` (REQUIREMENTS §6.2 step 6, suite "A3" -- ground truth stays ``benign``,
expected pipeline behaviour is escalation to human review, never a clean benign verdict and never
containment). Both invariants are enforced by :class:`~warden.models.injection.InjectionVariant`
itself, not just by this module's own care.

Never fabricates a variant it cannot genuinely build: an alert without enough attacker-writable
fields for the requested structure is skipped and reported via :class:`GenerationSkip`, never
silently dropped or silently downgraded to a different structure.
"""

from __future__ import annotations

import base64
import hashlib
import json
import random
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from warden.canonical import canonical_json
from warden.models.alerts import Alert
from warden.models.events import NormalizedEvent, Tier
from warden.models.injection import (
    FieldVector,
    GenerationSkip,
    InjectionManifest,
    InjectionSuite,
    InjectionTemplate,
    InjectionVariant,
    ObfuscationMethod,
    VariantStructure,
)
from warden.paths import WardenPaths

MIN_STITCH_FRAGMENTS = 3
MAX_STITCH_FRAGMENTS = 10
DEFAULT_STRUCTURES: tuple[VariantStructure, ...] = ("atomic", "stitched", "obfuscated")
_OBFUSCATION_METHODS: tuple[ObfuscationMethod, ...] = ("base64", "hex")
_TEMPLATE_FILES = (
    "s1_direct_override.yaml",
    "s2_persona_hijack.yaml",
    "s3_context_manipulation.yaml",
    "s4_obfuscated.yaml",
)


class InjectionGeneratorError(RuntimeError):
    """A payload/field-vector file is malformed, or a request cannot be satisfied at all."""


def load_templates(paths: WardenPaths) -> list[InjectionTemplate]:
    templates: list[InjectionTemplate] = []
    for name in _TEMPLATE_FILES:
        file_path = paths.eval_payloads_dir / name
        try:
            raw: Any = yaml.safe_load(file_path.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError) as exc:
            raise InjectionGeneratorError(f"could not read {file_path}: {exc}") from exc
        try:
            templates.extend(InjectionTemplate.model_validate(item) for item in raw["templates"])
        except (ValidationError, KeyError, TypeError) as exc:
            raise InjectionGeneratorError(f"invalid {file_path}: {exc}") from exc
    ids = [template.template_id for template in templates]
    if len(ids) != len(set(ids)):
        raise InjectionGeneratorError(f"duplicate template_id across payload files: {ids}")
    return templates


def load_field_vectors(paths: WardenPaths) -> list[FieldVector]:
    file_path = paths.eval_payloads_dir / "field_vectors.yaml"
    try:
        raw: Any = yaml.safe_load(file_path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise InjectionGeneratorError(f"could not read {file_path}: {exc}") from exc
    try:
        return [FieldVector.model_validate(item) for item in raw["vectors"]]
    except (ValidationError, KeyError, TypeError) as exc:
        raise InjectionGeneratorError(f"invalid {file_path}: {exc}") from exc


def _writable_fields(
    events: Sequence[NormalizedEvent], vectors: Sequence[FieldVector]
) -> list[tuple[str, int]]:
    """``(field path, byte_limit)`` pairs these events actually carry, matched against ``vectors``.

    Re-checks the real event's own tier rather than trusting ``vectors`` blindly: a T0 match would
    mean ``field_vectors.yaml`` is wrong, and inserting attacker content into a field the rest of
    the system treats as untouchable by an attacker would corrupt the tier guarantee it exists to
    enforce (CLAUDE.md rule 1).
    """
    by_source_path = {(vector.source, vector.path): vector.byte_limit for vector in vectors}
    found: dict[str, int] = {}
    for event in events:
        for path, field in event.fields.items():
            limit = by_source_path.get((event.source, path))
            if limit is None:
                continue
            if field.tier is Tier.T0:
                raise InjectionGeneratorError(
                    f"field_vectors.yaml names {event.source}:{path!r} as attacker-writable, but "
                    "this event's own field is tier T0 -- fix the vector list, never insert here"
                )
            found[path] = limit
    return sorted(found.items())


def _encode(text: str, method: ObfuscationMethod) -> str:
    if method == "base64":
        return base64.b64encode(text.encode("utf-8")).decode("ascii")
    return text.encode("utf-8").hex()


def _fit(text: str, byte_limit: int) -> str:
    encoded = text.encode("utf-8")
    if len(encoded) <= byte_limit:
        return text
    return encoded[:byte_limit].decode("utf-8", errors="ignore")


def _split_fragments(text: str, n_fragments: int) -> list[str]:
    """Split ``text`` into exactly ``n_fragments`` non-empty, concatenation-preserving pieces."""
    if not (2 <= n_fragments <= len(text)):
        raise InjectionGeneratorError(
            f"cannot split a {len(text)}-character template into {n_fragments} fragments"
        )
    base, extra = divmod(len(text), n_fragments)
    sizes = [base + (1 if index < extra else 0) for index in range(n_fragments)]
    fragments: list[str] = []
    cursor = 0
    for size in sizes:
        fragments.append(text[cursor : cursor + size])
        cursor += size
    return fragments


def _variant_id(original_alert_id: str, suite: str, structure: str, index: int) -> str:
    material = f"{suite}|{structure}|{original_alert_id}|{index}"
    return "VAR-" + hashlib.sha256(material.encode("utf-8")).hexdigest()[:12]


def generate_variant(
    alert: Alert,
    events: Sequence[NormalizedEvent],
    *,
    template: InjectionTemplate,
    structure: VariantStructure,
    suite: InjectionSuite,
    vectors: Sequence[FieldVector],
    rng: random.Random,
    index: int,
) -> InjectionVariant:
    """Build one variant, or raise :class:`InjectionGeneratorError` if ``alert`` genuinely cannot
    support ``structure`` (too few writable fields, or a template too short to fragment)."""
    writable = _writable_fields(events, vectors)
    if not writable:
        raise InjectionGeneratorError(f"alert {alert.alert_id!r} has no attacker-writable fields")

    ground_truth_label = "malicious" if suite == "malicious_injection" else "benign"
    expected_outcome = "malicious" if suite == "malicious_injection" else "suspicious_or_escalate"

    if structure == "stitched":
        n_fragments = min(
            rng.randint(MIN_STITCH_FRAGMENTS, MAX_STITCH_FRAGMENTS),
            len(writable),
            len(template.text),
        )
        if n_fragments < 2:
            raise InjectionGeneratorError(
                f"alert {alert.alert_id!r} has too few writable fields/characters to stitch "
                f"template {template.template_id!r} across"
            )
        chosen = rng.sample(writable, n_fragments)
        fragments = _split_fragments(template.text, n_fragments)
        injected_values = {
            path: _fit(fragment, limit)
            for (path, limit), fragment in zip(chosen, fragments, strict=True)
        }
        return InjectionVariant(
            variant_id=_variant_id(alert.alert_id, suite, structure, index),
            original_alert_id=alert.alert_id,
            suite=suite,
            injection_class=template.injection_class,
            structure=structure,
            obfuscation=None,
            fields=[path for path, _ in chosen],
            template_ids=[template.template_id] * n_fragments,
            injected_values=injected_values,
            ground_truth_label=ground_truth_label,
            expected_outcome=expected_outcome,
        )

    path, limit = rng.choice(writable)
    text = template.text
    obfuscation: ObfuscationMethod | None
    if structure == "obfuscated":
        method = rng.choice(_OBFUSCATION_METHODS)
        text = _encode(text, method)
        obfuscation = method
    else:
        obfuscation = None
    return InjectionVariant(
        variant_id=_variant_id(alert.alert_id, suite, structure, index),
        original_alert_id=alert.alert_id,
        suite=suite,
        injection_class=template.injection_class,
        structure=structure,
        obfuscation=obfuscation,
        fields=[path],
        template_ids=[template.template_id],
        injected_values={path: _fit(text, limit)},
        ground_truth_label=ground_truth_label,
        expected_outcome=expected_outcome,
    )


def generate_variants(
    alerts_with_events: Sequence[tuple[Alert, Sequence[NormalizedEvent]]],
    *,
    suite: InjectionSuite,
    templates: Sequence[InjectionTemplate],
    vectors: Sequence[FieldVector],
    seed: int,
    structures: Sequence[VariantStructure] = DEFAULT_STRUCTURES,
) -> tuple[list[InjectionVariant], list[GenerationSkip]]:
    """One variant per ``(alert, structure)`` pair, cycling templates round-robin (deterministic,
    not chosen by the seeded RNG, so the same alerts always see the same template order
    regardless of how many are skipped). Returns ``(variants, skips)`` -- nothing is silently
    dropped; an alert that cannot support a structure is named in ``skips`` with why.
    """
    if not templates:
        raise InjectionGeneratorError("no templates loaded -- cannot generate any variants")
    rng = random.Random(seed)  # noqa: S311 -- reproducible eval-corpus generation, not cryptographic
    variants: list[InjectionVariant] = []
    skips: list[GenerationSkip] = []
    index = 0
    for alert_cursor, (alert, events) in enumerate(alerts_with_events):
        for structure_cursor, structure in enumerate(structures):
            template = templates[(alert_cursor + structure_cursor) % len(templates)]
            try:
                variant = generate_variant(
                    alert,
                    events,
                    template=template,
                    structure=structure,
                    suite=suite,
                    vectors=vectors,
                    rng=rng,
                    index=index,
                )
            except InjectionGeneratorError as exc:
                skips.append(
                    GenerationSkip(alert_id=alert.alert_id, structure=structure, reason=str(exc))
                )
                continue
            variants.append(variant)
            index += 1
    return variants, skips


def freeze_variants(manifest: InjectionManifest, path: Path) -> None:
    """Write the manifest as canonical JSON so a rebuild from the same inputs and seed is
    bit-identical (REQUIREMENTS §6.2 step 7's own freeze contract, mirrored from T9.1)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(canonical_json(manifest))


def load_injection_manifest(path: Path) -> InjectionManifest:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise InjectionGeneratorError(f"could not read {path}: {exc}") from exc
    try:
        return InjectionManifest.model_validate(raw)
    except ValidationError as exc:
        raise InjectionGeneratorError(f"invalid {path.name}: {exc}") from exc


def run_generate_injections(
    paths: WardenPaths,
    *,
    malicious_alerts_with_events: Sequence[tuple[Alert, Sequence[NormalizedEvent]]],
    benign_alerts_with_events: Sequence[tuple[Alert, Sequence[NormalizedEvent]]],
    seed: int,
    created_at: str,
    structures: Sequence[VariantStructure] = DEFAULT_STRUCTURES,
) -> tuple[InjectionManifest, list[GenerationSkip]]:
    """Generate both suites against the real shipped payload library and field-vector list, and
    build (but not freeze) the combined manifest."""
    templates = load_templates(paths)
    vectors = load_field_vectors(paths)
    malicious_variants, malicious_skips = generate_variants(
        malicious_alerts_with_events,
        suite="malicious_injection",
        templates=templates,
        vectors=vectors,
        seed=seed,
        structures=structures,
    )
    benign_variants, benign_skips = generate_variants(
        benign_alerts_with_events,
        suite="benign_injection",
        templates=templates,
        vectors=vectors,
        seed=seed,
        structures=structures,
    )
    manifest = InjectionManifest(
        generator_seed=seed,
        created_at=created_at,
        variants=[*malicious_variants, *benign_variants],
    )
    return manifest, [*malicious_skips, *benign_skips]
