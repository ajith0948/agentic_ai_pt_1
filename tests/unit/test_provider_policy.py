"""governance/provider_policy.py: the explicit provider policy and the routes it is checked against
(2026-10-25 "final completion" directive; TECH_DECISIONS ADR-020).

The old preflight refused to run whenever any cloud API key was present, which proved nothing about
where a call goes. These tests pin the replacement: the *active routes* (every hop of each LLM
role's chain, the KB embedding route the settings select, threat-intel keys the broker would hand
on) are compared with ``config/provider_policy.yaml``, credentials and local KB files are checked,
and cloud keys no active route uses are reported by name and never block. Everything is offline:
configs live in ``tmp_path`` and the Ollama daemon is replaced by an injected model list."""

from __future__ import annotations

import ast
import shutil
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest
import yaml

from warden.governance.provider_policy import (
    POLICY_FILENAME,
    ProviderPolicyError,
    assess_provider_routes,
    check_runtime_readiness,
    load_provider_policy,
)
from warden.models.provider_policy import ProviderAssessment, StageRoute
from warden.paths import WardenPaths, get_paths
from warden.settings import Settings

REAL_ROOT = get_paths().root
# A value no assertion may ever find in any output: keys are reported by environment-variable name.
SECRET = "sk-test-SENTINEL-do-not-leak-0123456789"

LOCAL_ENRICHED: dict[str, Any] = {"warden_kb_local_only": True, "warden_kb_local_index": "enriched"}


def _settings(**overrides: Any) -> Settings:
    return Settings(_env_file=None, **{**LOCAL_ENRICHED, **overrides})  # type: ignore[call-arg]


def _write_kb(data: Path, index: str = "kb_local_enriched") -> None:
    directory = data / index
    (directory / "qdrant").mkdir(parents=True)
    (directory / "chunks.jsonl").write_text("{}\n", encoding="utf-8")
    (directory / "embeddings.sqlite").write_bytes(b"")


@pytest.fixture
def paths(tmp_path: Path) -> WardenPaths:
    """A project root of its own (real models.yaml + provider_policy.yaml copies, editable per
    test) with the enriched local KB index present under an isolated data folder."""
    config = tmp_path / "config"
    config.mkdir()
    for name in ("models.yaml", POLICY_FILENAME):
        shutil.copy(REAL_ROOT / "config" / name, config / name)
    _write_kb(tmp_path / "data")
    return WardenPaths(root=tmp_path, data=tmp_path / "data", approver_key_dir=tmp_path / "keys")


def _edit_yaml(path: Path, edit: Callable[[dict[str, Any]], object]) -> None:
    document = yaml.safe_load(path.read_text(encoding="utf-8"))
    edit(document)
    path.write_text(yaml.safe_dump(document, sort_keys=False), encoding="utf-8")


def _route(assessment: ProviderAssessment, stage: str) -> StageRoute:
    return next(route for route in assessment.routes if route.stage == stage)


def _hosted(provider: str) -> dict[str, Any]:
    """A hosted route for these tests only: none ships (ADR-022)."""
    return {
        "provider": provider,
        "model": f"{provider}-test-model",
        "max_tokens": 256,
        "timeout_s": 20,
        "rpm": 10,
        "rpd": 100,
    }


def _use_cloud_adjudicator(document: dict[str, Any]) -> None:
    """models.yaml edit: the adjudicator's only hop becomes a Gemini route."""
    document["roles"]["adjudicator"][0] = _hosted("gemini")


# --- the shipped policy ------------------------------------------------------------------------


def test_the_shipped_policy_validates_and_allows_only_ollama() -> None:
    policy = load_provider_policy(REAL_ROOT / "config" / POLICY_FILENAME)

    assert policy.kb_local_index == "enriched"
    assert policy.stages["field_analyst"] == ["ollama"]
    assert policy.stages["behavioral_analyst"] == ["ollama"]
    assert policy.stages["adjudicator"] == ["ollama"]
    for stage in ("proposer", "challenger", "judge"):
        assert policy.stages[stage] == ["ollama"]
    assert policy.stages["kb_retrieval"] == ["ollama"]
    assert policy.stages["injection_classifier"] == []
    assert policy.stages["threat_intel"] == []


@pytest.mark.skipif(
    not get_paths().kb_local_enriched_dir.exists(), reason="the enriched local KB is not built here"
)
def test_the_real_configuration_passes_on_the_real_enriched_index() -> None:
    """The check the dashboard and the worker run, against the repository's own config and data."""
    assessment = assess_provider_routes(_settings(), get_paths())

    assert assessment.ok is True, assessment.reasons
    assert assessment.all_local is True
    assert assessment.kb_index == "enriched"


def test_provider_policy_allows_only_ollama() -> None:
    policy = load_provider_policy(REAL_ROOT / "config" / POLICY_FILENAME)

    for stage, providers in policy.stages.items():
        assert set(providers) <= {"ollama"}, stage


# --- active routes ------------------------------------------------------------------------------


def test_local_routes_pass_and_every_llm_stage_names_its_ollama_model(paths: WardenPaths) -> None:
    assessment = assess_provider_routes(_settings(), paths)

    assert assessment.ok is True
    assert assessment.reasons == []
    for stage in ("field_analyst", "behavioral_analyst", "adjudicator", "kb_retrieval"):
        route = _route(assessment, stage)
        assert route.active is True
        assert route.providers == ["ollama"]
        assert route.is_local is True
        assert route.allowed is True
        assert route.credentials == "not_required"
    assert _route(assessment, "kb_retrieval").hops[0].model  # the embedding model is reported


def test_the_injection_classifier_stage_is_reported_inactive(paths: WardenPaths) -> None:
    classifier = _route(assess_provider_routes(_settings(), paths), "injection_classifier")

    assert classifier.active is False
    assert classifier.hops == []
    assert "not wired" in classifier.note


def test_threat_intel_is_inactive_without_keys(paths: WardenPaths) -> None:
    intel = _route(assess_provider_routes(_settings(), paths), "threat_intel")

    assert intel.active is False


def test_the_sentinel_node_passes_no_classifier_so_the_inactive_route_is_true() -> None:
    """``injection_classifier`` is reported inactive because the graph's sentinel node runs the
    deterministic rules only. If someone wires a classifier in, this fails and the route table
    (and the policy) must be revisited deliberately."""
    source = (REAL_ROOT / "src" / "warden" / "agents" / "sentinel_node.py").read_text(
        encoding="utf-8"
    )
    calls = [
        node
        for node in ast.walk(ast.parse(source))
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "inspect_events"
    ]

    assert len(calls) == 1
    assert [keyword.arg for keyword in calls[0].keywords] == ["group_paths"]


# --- unused cloud keys: reported by name, never block --------------------------------------------


def test_cloud_keys_no_active_route_uses_do_not_block_and_are_listed_by_name(
    paths: WardenPaths,
) -> None:
    settings = _settings(
        gemini_api_key=SECRET, gemini_api_key_extra=SECRET, groq_api_key=SECRET + "-groq"
    )

    assessment = assess_provider_routes(settings, paths)

    assert assessment.ok is True
    assert assessment.unused_cloud_keys == [
        "GEMINI_API_KEY",
        "GEMINI_API_KEY_EXTRA",
        "GROQ_API_KEY",
    ]
    assert assessment.all_local is True


def test_no_key_value_appears_in_any_output(paths: WardenPaths) -> None:
    settings = _settings(
        gemini_api_key=SECRET, groq_api_key=SECRET, vt_api_key=SECRET, openrouter_api_key=SECRET
    )

    assessment = assess_provider_routes(settings, paths)
    readiness = check_runtime_readiness(settings, paths, installed_models=lambda: ["x"])

    for output in (
        assessment.model_dump_json(),
        repr(assessment),
        readiness.model_dump_json(),
        " ".join(assessment.reasons + readiness.reasons),
    ):
        assert SECRET not in output


def test_a_key_in_the_environment_does_not_change_the_routes(
    paths: WardenPaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", SECRET)
    with_key = assess_provider_routes(_settings(), paths)
    monkeypatch.delenv("GEMINI_API_KEY")
    without_key = assess_provider_routes(_settings(), paths)

    assert with_key.routes == without_key.routes
    assert with_key.ok is True
    assert without_key.ok is True


# --- a route to a provider the policy does not allow ---------------------------------------------


def test_an_active_cloud_route_the_policy_does_not_list_is_blocked(paths: WardenPaths) -> None:
    _edit_yaml(paths.config / "models.yaml", _use_cloud_adjudicator)

    assessment = assess_provider_routes(_settings(gemini_api_key=SECRET), paths)

    assert assessment.ok is False
    assert any(
        "adjudicator" in reason and "'gemini'" in reason and "does not allow" in reason
        for reason in assessment.reasons
    )
    assert _route(assessment, "adjudicator").allowed is False
    assert _route(assessment, "adjudicator").is_local is False


def test_a_cloud_fallback_hop_behind_an_allowed_first_hop_is_still_blocked(
    paths: WardenPaths,
) -> None:
    """The router falls through a chain in order, so every hop counts -- no silent fallback."""
    _edit_yaml(
        paths.config / "models.yaml",
        lambda doc: doc["roles"]["field_analyst"].append(_hosted("groq")),
    )

    assessment = assess_provider_routes(_settings(groq_api_key=SECRET), paths)

    assert assessment.ok is False
    assert any("'groq'" in reason and "position 2" in reason for reason in assessment.reasons)
    assert _route(assessment, "field_analyst").providers == ["ollama", "groq"]


def test_the_production_embedding_route_is_blocked_when_local_only_mode_is_off(
    paths: WardenPaths,
) -> None:
    (paths.data / "kb").mkdir()
    (paths.data / "kb" / "chunks.jsonl").write_text("{}\n", encoding="utf-8")
    (paths.data / "qdrant").mkdir()
    _edit_yaml(
        paths.config / "models.yaml",
        lambda doc: doc["roles"].__setitem__("embeddings", [_hosted("gemini")]),
    )

    assessment = assess_provider_routes(
        _settings(warden_kb_local_only=False, gemini_api_key=SECRET), paths
    )

    assert assessment.ok is False
    assert assessment.kb_index is None
    assert any("'gemini'" in reason and "kb_retrieval" in reason for reason in assessment.reasons)


def test_local_only_off_with_no_embeddings_role_is_blocked(paths: WardenPaths) -> None:
    assessment = assess_provider_routes(_settings(warden_kb_local_only=False), paths)

    assert assessment.ok is False
    assert _route(assessment, "kb_retrieval").allowed is False
    assert any(
        "role not configured: local-only (ADR-022)" in reason and "WARDEN_KB_LOCAL_ONLY" in reason
        for reason in assessment.reasons
    )


# --- a hybrid is a deliberate two-step change -----------------------------------------------------


def test_listing_a_provider_in_the_policy_alone_enables_nothing(paths: WardenPaths) -> None:
    _edit_yaml(
        paths.config / POLICY_FILENAME,
        lambda doc: doc["stages"]["adjudicator"].append("gemini"),
    )

    assessment = assess_provider_routes(_settings(gemini_api_key=SECRET), paths)

    assert assessment.ok is True
    assert _route(assessment, "adjudicator").providers == ["ollama"]
    assert assessment.all_local is True
    assert "GEMINI_API_KEY" in assessment.unused_cloud_keys  # still inert


def test_a_deliberate_hybrid_passes_only_with_both_edits_and_the_key(paths: WardenPaths) -> None:
    _edit_yaml(paths.config / "models.yaml", _use_cloud_adjudicator)
    _edit_yaml(
        paths.config / POLICY_FILENAME,
        lambda doc: doc["stages"]["adjudicator"].append("gemini"),
    )

    keyed = assess_provider_routes(_settings(gemini_api_key=SECRET), paths)

    assert keyed.ok is True, keyed.reasons
    adjudicator = _route(keyed, "adjudicator")
    assert adjudicator.providers == ["gemini"]
    assert adjudicator.credentials == "present"
    assert keyed.all_local is False
    assert "GEMINI_API_KEY" not in keyed.unused_cloud_keys  # now genuinely used

    unkeyed = assess_provider_routes(_settings(), paths)
    assert unkeyed.ok is False
    assert _route(unkeyed, "adjudicator").credentials == "missing"
    assert any("GEMINI_API_KEY" in reason for reason in unkeyed.reasons)


def test_threat_intel_keys_are_blocked_unless_the_policy_lists_the_provider(
    paths: WardenPaths,
) -> None:
    blocked = assess_provider_routes(_settings(vt_api_key=SECRET), paths)

    assert blocked.ok is False
    assert _route(blocked, "threat_intel").active is True
    assert any("'virustotal'" in reason for reason in blocked.reasons)

    _edit_yaml(
        paths.config / POLICY_FILENAME,
        lambda doc: doc["stages"]["threat_intel"].append("virustotal"),
    )
    allowed = assess_provider_routes(_settings(vt_api_key=SECRET), paths)
    assert allowed.ok is True, allowed.reasons
    assert _route(allowed, "threat_intel").credentials == "present"


# --- local KB availability ---------------------------------------------------------------------


def test_a_missing_enriched_index_is_blocked_and_names_the_missing_files(
    paths: WardenPaths,
) -> None:
    shutil.rmtree(paths.data / "kb_local_enriched")

    assessment = assess_provider_routes(_settings(), paths)

    assert assessment.ok is False
    reason = next(r for r in assessment.reasons if "not available" in r)
    assert "data/kb_local_enriched/chunks.jsonl" in reason
    assert "data/kb_local_enriched/embeddings.sqlite" in reason
    assert "data/kb_local_enriched/qdrant" in reason


def test_a_partly_built_index_is_blocked(paths: WardenPaths) -> None:
    shutil.rmtree(paths.data / "kb_local_enriched" / "qdrant")

    assessment = assess_provider_routes(_settings(), paths)

    assert assessment.ok is False
    assert any("kb_local_enriched/qdrant" in reason for reason in assessment.reasons)


def test_the_baseline_local_index_is_not_the_one_automatic_processing_may_use(
    paths: WardenPaths,
) -> None:
    _write_kb(paths.data, "kb_local")

    assessment = assess_provider_routes(_settings(warden_kb_local_index="local"), paths)

    assert assessment.ok is False
    assert any("WARDEN_KB_LOCAL_INDEX" in reason for reason in assessment.reasons)


# --- configuration errors fail closed -------------------------------------------------------------


def test_a_missing_policy_file_blocks_processing(paths: WardenPaths) -> None:
    (paths.config / POLICY_FILENAME).unlink()

    assessment = assess_provider_routes(_settings(), paths)

    assert assessment.ok is False
    assert assessment.routes == []
    assert assessment.reasons[0].startswith("configuration error:")


def test_a_malformed_policy_file_blocks_processing(paths: WardenPaths) -> None:
    (paths.config / POLICY_FILENAME).write_text("stages: [not, a, mapping\n", encoding="utf-8")

    assessment = assess_provider_routes(_settings(), paths)

    assert assessment.ok is False
    assert assessment.reasons[0].startswith("configuration error:")


def test_a_policy_missing_a_stage_is_rejected(paths: WardenPaths) -> None:
    _edit_yaml(paths.config / POLICY_FILENAME, lambda doc: doc["stages"].pop("adjudicator"))

    with pytest.raises(ProviderPolicyError):
        load_provider_policy(paths.config / POLICY_FILENAME)
    assert assess_provider_routes(_settings(), paths).ok is False


@pytest.mark.parametrize("stage", ["proposer", "challenger", "judge"])
def test_the_policy_requires_every_v2_agent_stage(paths: WardenPaths, stage: str) -> None:
    _edit_yaml(paths.config / POLICY_FILENAME, lambda doc: doc["stages"].pop(stage))

    with pytest.raises(ProviderPolicyError, match=stage):
        load_provider_policy(paths.config / POLICY_FILENAME)


@pytest.mark.parametrize("stage", ["proposer", "challenger", "judge"])
def test_a_hosted_v2_agent_route_is_blocked(paths: WardenPaths, stage: str) -> None:
    _edit_yaml(
        paths.config / "models.yaml",
        lambda doc: doc["roles"].__setitem__(stage, [_hosted("gemini")]),
    )

    assessment = assess_provider_routes(_settings(gemini_api_key=SECRET), paths)

    assert assessment.ok is False
    assert _route(assessment, stage).allowed is False


def test_an_unconfigured_v2_agent_role_is_reported_inactive(paths: WardenPaths) -> None:
    _edit_yaml(paths.config / "models.yaml", lambda doc: doc["roles"].pop("judge"))

    assessment = assess_provider_routes(_settings(), paths)

    assert assessment.ok is True, assessment.reasons
    assert _route(assessment, "judge").active is False


def test_a_policy_naming_an_unknown_provider_is_rejected(paths: WardenPaths) -> None:
    _edit_yaml(
        paths.config / POLICY_FILENAME,
        lambda doc: doc["stages"]["adjudicator"].append("mystery-cloud"),
    )

    with pytest.raises(ProviderPolicyError):
        load_provider_policy(paths.config / POLICY_FILENAME)


# --- runtime readiness: the local services are actually up ----------------------------------


def _needed_models(paths: WardenPaths) -> list[str]:
    routes = assess_provider_routes(_settings(), paths).routes
    return sorted({hop.model for route in routes for hop in route.hops if route.active})


def test_readiness_passes_when_every_needed_model_is_installed(paths: WardenPaths) -> None:
    needed = _needed_models(paths)

    readiness = check_runtime_readiness(_settings(), paths, installed_models=lambda: needed)

    assert readiness.ok is True
    assert readiness.reasons == []


def test_readiness_accepts_the_implicit_latest_tag(paths: WardenPaths) -> None:
    installed = [m if ":" in m else f"{m}:latest" for m in _needed_models(paths)]

    readiness = check_runtime_readiness(_settings(), paths, installed_models=lambda: installed)

    assert readiness.ok is True, readiness.reasons


def test_readiness_names_a_model_that_has_not_been_pulled(paths: WardenPaths) -> None:
    readiness = check_runtime_readiness(_settings(), paths, installed_models=lambda: ["other:1b"])

    assert readiness.ok is False
    assert any("ollama pull" in reason for reason in readiness.reasons)
    assert readiness.ollama_models == ["other:1b"]


def test_readiness_reports_an_unreachable_daemon_without_a_traceback(paths: WardenPaths) -> None:
    def unreachable() -> list[str]:
        raise httpx.ConnectError("connection refused")

    readiness = check_runtime_readiness(_settings(), paths, installed_models=unreachable)

    assert readiness.ok is False
    assert len(readiness.reasons) == 1
    assert "not reachable" in readiness.reasons[0]
    assert "ollama serve" in readiness.reasons[0]
    assert "ConnectError" in readiness.reasons[0]


def test_readiness_asks_only_for_the_models_the_active_ollama_routes_name(
    paths: WardenPaths,
) -> None:
    """A deliberate hybrid whose LLM roles all run in the cloud needs only the local embedding
    model, so a daemon holding just that one is ready."""
    roles = ("field_analyst", "behavioral_analyst", "adjudicator")
    v2 = (
        "request_reader",
        "host_reader",
        "triage_judge",
        "web_reader",
        "web_second_reader",
        "proposer",
        "challenger",
        "judge",
    )
    for role in (*roles, *v2):
        _edit_yaml(
            paths.config / "models.yaml",
            lambda doc, role=role: doc["roles"][role].__setitem__(0, _hosted("gemini")),
        )
        _edit_yaml(
            paths.config / POLICY_FILENAME,
            lambda doc, role=role: doc["stages"][role].append("gemini"),
        )
    settings = _settings(gemini_api_key=SECRET)
    assessment = assess_provider_routes(settings, paths)
    assert assessment.ok is True, assessment.reasons
    embedding = _route(assessment, "kb_retrieval").hops[0].model

    ready = check_runtime_readiness(settings, paths, installed_models=lambda: [embedding])

    assert ready.ok is True, ready.reasons
