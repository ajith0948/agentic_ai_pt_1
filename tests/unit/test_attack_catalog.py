"""ATT&CK loader and technique catalogue (TASKS T4.1, ARCHITECTURE §9). Test-first.

Most tests use a small synthetic v19.2-shaped bundle written to ``tmp_path`` so every rule is
checked deterministically. The last block reads the real bundle when it is present locally.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from pathlib import Path
from typing import Any

import pytest

from warden.kb.attack_loader import CatalogError, load_attack_catalog
from warden.kb.catalog import (
    DESCRIPTION_LIMIT,
    DETECTION_LIMIT,
    attack_chunks,
    load_chunk_index,
    write_chunks,
)
from warden.models.evidence import KBChunk
from warden.models.kb import AttackCatalog
from warden.paths import get_paths

CREATED = "2026-01-01T00:00:00.000Z"


def _sid(kind: str, key: str) -> str:
    """A deterministic STIX id. STIX 2.1 domain objects need a version-4 UUID shape."""
    return f"{kind}--{uuid.UUID(bytes=hashlib.sha256(key.encode()).digest()[:16], version=4)}"


def _refs(attack_id: str) -> list[dict[str, str]]:
    path = attack_id.replace(".", "/")
    return [
        {
            "source_name": "mitre-attack",
            "external_id": attack_id,
            "url": f"https://attack.mitre.org/techniques/{path}/",
        }
    ]


def _tactic(attack_id: str, name: str, shortname: str) -> dict[str, Any]:
    return {
        "type": "x-mitre-tactic",
        "spec_version": "2.1",
        "id": _sid("x-mitre-tactic", attack_id),
        "created": CREATED,
        "modified": CREATED,
        "name": name,
        "x_mitre_shortname": shortname,
        "external_references": _refs(attack_id),
        "revoked": False,
        "x_mitre_deprecated": False,
    }


def _technique(
    attack_id: str,
    name: str,
    *,
    tactic: str = "execution",
    description: str = "A plain description.",
    sub: bool = False,
    revoked: bool = False,
    deprecated: bool = False,
) -> dict[str, Any]:
    return {
        "type": "attack-pattern",
        "spec_version": "2.1",
        "id": _sid("attack-pattern", attack_id),
        "created": CREATED,
        "modified": CREATED,
        "name": name,
        "description": description,
        "external_references": _refs(attack_id),
        "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": tactic}],
        "x_mitre_is_subtechnique": sub,
        "x_mitre_deprecated": deprecated,
        "revoked": revoked,
        "x_mitre_version": "1.0",
        "x_mitre_domains": ["enterprise-attack"],
        "x_mitre_platforms": ["Windows"],
    }


def _relationship(kind: str, source: str, target: str) -> dict[str, Any]:
    return {
        "type": "relationship",
        "spec_version": "2.1",
        "id": _sid("relationship", f"{kind}|{source}|{target}"),
        "created": CREATED,
        "modified": CREATED,
        "relationship_type": kind,
        "source_ref": source,
        "target_ref": target,
    }


def _bundle_objects(*, long_description: str, analytic_text: str) -> list[dict[str, Any]]:
    stealth = _tactic("TA0005", "Stealth", "stealth")
    impair = _tactic("TA0112", "Defense Impairment", "defense-impairment")
    execution = _tactic("TA0002", "Execution", "execution")
    parent = _technique("T1059", "Command and Scripting Interpreter", description="Parent.")
    child = _technique(
        "T1059.001",
        "PowerShell",
        sub=True,
        description=(
            "PowerShell is used to run commands (Citation: Microsoft Docs). See "
            "[Software Packing](https://attack.mitre.org/software/S0001) too.\n\n"
            + long_description
        ),
    )
    revoked = _technique("T9001", "Old Technique", tactic="stealth", revoked=True)
    replacement = _technique("T9002", "New Technique", tactic="stealth")
    deprecated = _technique("T9003", "Retired Technique", deprecated=True)
    strategy = {
        "type": "x-mitre-detection-strategy",
        "spec_version": "2.1",
        "id": _sid("x-mitre-detection-strategy", "DET0001"),
        "created": CREATED,
        "modified": CREATED,
        "name": "Behavioral Detection of Encoded PowerShell",
        "external_references": [
            {"source_name": "mitre-attack", "external_id": "DET0001", "url": "https://x"}
        ],
        "x_mitre_analytic_refs": [_sid("x-mitre-analytic", "AN1")],
        "x_mitre_domains": ["enterprise-attack"],
        "x_mitre_version": "1.0",
        "revoked": False,
        "x_mitre_deprecated": False,
    }
    analytic = {
        "type": "x-mitre-analytic",
        "spec_version": "2.1",
        "id": _sid("x-mitre-analytic", "AN1"),
        "created": CREATED,
        "modified": CREATED,
        "name": "Analytic 1",
        "description": analytic_text,
        "x_mitre_platforms": ["Windows"],
        "x_mitre_log_source_references": [],
        "x_mitre_mutable_elements": [],
        "x_mitre_domains": ["enterprise-attack"],
        "x_mitre_version": "1.0",
    }
    collection = {
        "type": "x-mitre-collection",
        "spec_version": "2.1",
        "id": _sid("x-mitre-collection", "enterprise"),
        "created": CREATED,
        "modified": CREATED,
        "name": "Enterprise ATT&CK",
        "x_mitre_version": "19.2",
    }
    objects = [stealth, impair, execution, parent, child, revoked, replacement, deprecated]
    objects += [strategy, analytic, collection]
    objects += [
        _relationship("subtechnique-of", child["id"], parent["id"]),
        _relationship("revoked-by", revoked["id"], replacement["id"]),
        _relationship("detects", strategy["id"], child["id"]),
    ]
    return objects


def _write_bundle(
    path: Path,
    *,
    long_description: str = "x",
    analytic_text: str = "Short analytic.",
    version: str = "19.2",
) -> Path:
    objects = _bundle_objects(long_description=long_description, analytic_text=analytic_text)
    for obj in objects:
        if obj["type"] == "x-mitre-collection":
            obj["x_mitre_version"] = version
    bundle = {"type": "bundle", "id": _sid("bundle", "test"), "objects": objects}
    path.write_text(json.dumps(bundle), encoding="utf-8")
    return path


@pytest.fixture
def bundle(tmp_path: Path) -> Path:
    paragraph_a = "A" * 700 + " end of the first paragraph."
    paragraph_b = "B" * 700 + " end of the second paragraph."
    paragraph_c = "C" * 300 + " end of the third paragraph."
    long = f"{paragraph_a}\n\n{paragraph_b}\n\n{paragraph_c}"
    return _write_bundle(tmp_path / "bundle.json", long_description=long)


@pytest.fixture
def catalog(bundle: Path) -> AttackCatalog:
    return load_attack_catalog(bundle)


def _chunks_by_ref(catalog: AttackCatalog, ref_id: str) -> list[KBChunk]:
    return [chunk for chunk in attack_chunks(catalog) if chunk.ref_id == ref_id]


def _body(chunk: KBChunk) -> str:
    """The chunk text after the three card-header lines, without the detection line."""
    lines = chunk.text.split("\n")[3:]
    return "\n".join(line for line in lines if not line.startswith("Detection: "))


def test_stealth_and_defense_impairment_are_in_the_catalog(catalog: AttackCatalog) -> None:
    assert catalog.tactics["TA0005"].name == "Stealth"
    assert catalog.tactics["TA0112"].name == "Defense Impairment"


def test_a_subtechnique_resolves_with_its_parent_and_tactic(catalog: AttackCatalog) -> None:
    technique = catalog.techniques["T1059.001"]
    assert technique.name == "PowerShell"
    assert technique.is_subtechnique is True
    assert technique.parent_id == "T1059"
    assert technique.status == "active"
    assert technique.tactic_ids == ["TA0002"]
    assert technique.tactic_names == ["Execution"]
    assert technique.url == "https://attack.mitre.org/techniques/T1059/001/"


def test_a_revoked_technique_is_kept_in_the_catalog_as_revoked(catalog: AttackCatalog) -> None:
    revoked = catalog.techniques["T9001"]
    assert revoked.status == "revoked"
    assert revoked.replaced_by == "T9002"


def test_a_deprecated_technique_is_kept_in_the_catalog_as_deprecated(
    catalog: AttackCatalog,
) -> None:
    assert catalog.techniques["T9003"].status == "deprecated"


def test_only_active_techniques_become_chunks(catalog: AttackCatalog) -> None:
    # Revoked and deprecated techniques are never chunked; the active T9002 replacement is.
    refs = {chunk.ref_id for chunk in attack_chunks(catalog)}
    assert refs == {"T1059", "T1059.001", "T9002"}  # T9002 replaces the revoked T9001


def test_chunk_ids_follow_the_source_ref_and_index_pattern(catalog: AttackCatalog) -> None:
    chunks = _chunks_by_ref(catalog, "T1059.001")
    assert [chunk.chunk_id for chunk in chunks] == [
        f"attack:T1059.001:{n}" for n in range(len(chunks))
    ]
    assert all(chunk.source == "attack" for chunk in chunks)
    assert chunks[0].title == "T1059.001 PowerShell"
    assert chunks[0].tactics == ["TA0002"]


def test_a_chunk_card_names_the_id_the_tactics_and_the_parent(catalog: AttackCatalog) -> None:
    first = _chunks_by_ref(catalog, "T1059.001")[0]
    assert first.text.startswith("T1059.001 PowerShell\nTactics: Execution\nSub-technique of T1059")


def test_long_descriptions_split_at_paragraph_boundaries(catalog: AttackCatalog) -> None:
    chunks = _chunks_by_ref(catalog, "T1059.001")
    assert len(chunks) == 2
    first_body = _body(chunks[0])
    second_body = _body(chunks[1])
    assert first_body.startswith("PowerShell is used")
    assert "A" * 700 in first_body
    assert "B" not in first_body
    assert "B" * 700 in second_body
    assert "C" * 300 in second_body
    for chunk in chunks:
        assert len(chunk.text) <= 2400


def test_a_paragraph_longer_than_the_limit_is_split_on_whitespace(tmp_path: Path) -> None:
    words = " ".join(f"word{n}" for n in range(400))
    path = _write_bundle(tmp_path / "wide.json", long_description=words)
    catalog = load_attack_catalog(path)
    body = [_body(chunk) for chunk in _chunks_by_ref(catalog, "T1059.001")]
    assert body
    assert all(len(part) <= DESCRIPTION_LIMIT for part in body)
    rebuilt = " ".join(" ".join(body).split())
    assert rebuilt.startswith("PowerShell is used to run commands")
    assert "word399" in rebuilt


def test_citation_markers_are_removed_and_links_keep_their_text(catalog: AttackCatalog) -> None:
    text = _chunks_by_ref(catalog, "T1059.001")[0].text
    assert "(Citation" not in text
    assert "https://attack.mitre.org/software" not in text
    assert "Software Packing" in text


def test_inline_html_markup_is_removed_from_card_text(tmp_path: Path) -> None:
    path = _write_bundle(
        tmp_path / "html.json",
        long_description="Run <code>pubprn.vbs</code> with <i>care</i> in <b>bold</b> text.",
    )
    text = _chunks_by_ref(load_attack_catalog(path), "T1059.001")[0].text
    assert "pubprn.vbs" in text
    assert "with care in bold text." in text
    assert "<code>" not in text
    assert "<i>" not in text
    assert "<b>" not in text


def test_detection_text_is_bounded_and_appears_only_on_the_last_chunk(tmp_path: Path) -> None:
    path = _write_bundle(tmp_path / "det.json", analytic_text="z" * 2000)
    catalog = load_attack_catalog(path)
    chunks = _chunks_by_ref(catalog, "T1059.001")
    assert all("Detection:" not in chunk.text for chunk in chunks[:-1])
    detection_line = chunks[-1].text.split("Detection: ", 1)[1]
    assert "Behavioral Detection of Encoded PowerShell" in detection_line
    assert len(detection_line) <= DETECTION_LIMIT
    assert len(chunks[-1].text) <= 2400


def test_chunks_are_written_as_deterministic_jsonl_that_round_trips(
    catalog: AttackCatalog, tmp_path: Path
) -> None:
    chunks = attack_chunks(catalog)
    first = tmp_path / "a.jsonl"
    second = tmp_path / "b.jsonl"
    write_chunks(chunks, first)
    write_chunks(chunks, second)
    assert first.read_bytes() == second.read_bytes()
    lines = first.read_text(encoding="utf-8").splitlines()
    assert [KBChunk.model_validate_json(line) for line in lines] == chunks


def test_load_chunk_index_reads_a_written_file_back_keyed_by_chunk_id(
    catalog: AttackCatalog, tmp_path: Path
) -> None:
    chunks = attack_chunks(catalog)
    path = write_chunks(chunks, tmp_path / "chunks.jsonl")
    index = load_chunk_index(path)
    assert index == {chunk.chunk_id: chunk for chunk in chunks}


def test_load_chunk_index_refuses_a_duplicate_chunk_id(tmp_path: Path) -> None:
    chunk = KBChunk(
        chunk_id="attack:T1059.001:0",
        source="attack",
        ref_id="T1059.001",
        title="t",
        text="t",
        tactics=[],
        deprecated=False,
    )
    path = write_chunks([chunk, chunk], tmp_path / "dup.jsonl")
    with pytest.raises(ValueError, match="duplicate chunk id"):
        load_chunk_index(path)


def test_a_bundle_for_another_version_is_refused(tmp_path: Path) -> None:
    path = _write_bundle(tmp_path / "old.json", version="18.1")
    with pytest.raises(CatalogError, match=r"19\.2"):
        load_attack_catalog(path)


def test_a_missing_bundle_is_refused(tmp_path: Path) -> None:
    with pytest.raises(CatalogError):
        load_attack_catalog(tmp_path / "does-not-exist.json")


# --- the real v19.2 bundle, when it is present locally ----------------------------------------

REAL_BUNDLE = get_paths().attack_bundle
needs_real_bundle = pytest.mark.skipif(
    not REAL_BUNDLE.exists(), reason="ATT&CK v19.2 bundle not downloaded to data/raw"
)


@pytest.fixture(scope="module")
def real_catalog() -> AttackCatalog:
    return load_attack_catalog(REAL_BUNDLE)


@needs_real_bundle
def test_the_real_catalog_has_stealth_and_defense_impairment(real_catalog: AttackCatalog) -> None:
    assert real_catalog.version == "19.2"
    assert real_catalog.tactics["TA0005"].name == "Stealth"
    assert real_catalog.tactics["TA0112"].name == "Defense Impairment"


@needs_real_bundle
def test_the_real_catalog_resolves_t1059_001(real_catalog: AttackCatalog) -> None:
    technique = real_catalog.techniques["T1059.001"]
    assert technique.name == "PowerShell"
    assert technique.parent_id == "T1059"
    assert technique.status == "active"


@needs_real_bundle
def test_a_real_revoked_id_is_reported_as_revoked(real_catalog: AttackCatalog) -> None:
    revoked = real_catalog.techniques["T1066"]
    assert revoked.status == "revoked"
    assert revoked.replaced_by is not None
    assert "T1066" not in {chunk.ref_id for chunk in attack_chunks(real_catalog)}


@needs_real_bundle
def test_the_real_chunks_cover_every_active_technique(real_catalog: AttackCatalog) -> None:
    active = {tid for tid, t in real_catalog.techniques.items() if t.status == "active"}
    chunked = {chunk.ref_id for chunk in attack_chunks(real_catalog)}
    assert chunked == active
    assert len(active) > 600
    assert all(len(chunk.text) <= 2400 for chunk in attack_chunks(real_catalog))
