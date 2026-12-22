"""Canonical filesystem locations (FILE_STRUCTURE "Notes for Claude Code" §4).

Every data, config and report path comes from here. Modules must not hard-code ``data/...``.
Directories are created lazily by :meth:`WardenPaths.ensure_dir`, never on import.
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from warden.settings import get_settings, reset_settings_cache

_PROJECT_MARKER = 'name = "warden"'


def find_project_root() -> Path:
    """Locate the repository root by walking up from the working directory, then from this file.

    The first ``pyproject.toml`` that declares the ``warden`` package wins. Falls back to the
    working directory so an installed wheel without a checkout still gets a predictable root.
    """
    starts = [Path.cwd(), Path(__file__).resolve().parent]
    for start in starts:
        for candidate in (start, *start.parents):
            pyproject = candidate / "pyproject.toml"
            if pyproject.is_file() and _PROJECT_MARKER in pyproject.read_text(encoding="utf-8"):
                return candidate
    return Path.cwd()


@dataclass(frozen=True)
class WardenPaths:
    """All paths WARDEN reads or writes. Build via :func:`get_paths`."""

    root: Path
    data: Path
    approver_key_dir: Path

    # --- repository-tracked locations -------------------------------------------------
    @property
    def config(self) -> Path:
        return self.root / "config"

    @property
    def prompts(self) -> Path:
        return self.root / "prompts"

    @property
    def reports(self) -> Path:
        return self.root / "reports"

    @property
    def final_reports(self) -> Path:
        return self.reports / "final"

    @property
    def runs_dir(self) -> Path:
        return self.reports / "runs"

    @property
    def eval_configs_dir(self) -> Path:
        return self.config / "eval"

    @property
    def sigma_dir(self) -> Path:
        return self.config / "sigma"

    @property
    def atlas_entries_file(self) -> Path:
        return self.config / "atlas" / "aml_t0051.yaml"

    @property
    def fixtures(self) -> Path:
        return self.root / "tests" / "fixtures"

    @property
    def eval_payloads_dir(self) -> Path:
        return self.root / "src" / "warden" / "eval" / "payloads"

    # --- generated data (git-ignored) -------------------------------------------------
    @property
    def raw(self) -> Path:
        return self.data / "raw"

    @property
    def lab(self) -> Path:
        return self.data / "lab"

    @property
    def processed(self) -> Path:
        return self.data / "processed"

    @property
    def warden_db(self) -> Path:
        return self.data / "warden.sqlite"

    @property
    def llm_db(self) -> Path:
        return self.data / "llm.sqlite"

    @property
    def checkpoints_db(self) -> Path:
        return self.data / "checkpoints.sqlite"

    @property
    def qdrant_dir(self) -> Path:
        return self.data / "qdrant"

    @property
    def kb_dir(self) -> Path:
        return self.data / "kb"

    @property
    def kb_embeddings_db(self) -> Path:
        return self.kb_dir / "embeddings.sqlite"

    @property
    def kb_chunks_file(self) -> Path:
        return self.kb_dir / "chunks.jsonl"

    @property
    def kb_local_dir(self) -> Path:
        """Isolated local-only KB artifacts (2026-10-24 follow-on directive): its own chunk file,
        embedding cache and Qdrant directory, entirely separate from ``kb_dir``/``qdrant_dir`` so
        ``kb build-local`` can never read or write anything the production ``kb build`` owns."""
        return self.data / "kb_local"

    @property
    def kb_local_chunks_file(self) -> Path:
        return self.kb_local_dir / "chunks.jsonl"

    @property
    def kb_local_embeddings_db(self) -> Path:
        return self.kb_local_dir / "embeddings.sqlite"

    @property
    def kb_local_qdrant_dir(self) -> Path:
        return self.kb_local_dir / "qdrant"

    @property
    def kb_local_enriched_dir(self) -> Path:
        """Persistent, reviewable content-enrichment experiment (2026-10-25 "adopt the validated
        local KB enrichment" directive): its own chunk file, embedding cache and Qdrant directory,
        entirely separate from ``kb_local_dir``/``kb_dir``/``qdrant_dir`` -- never read or written
        by `kb build`/`kb build-local` or any production code path. Unlike the disposable
        scratchpad experiments in earlier rounds, this one is meant to persist for human review
        before any decision to adopt it into ``kb_local`` or production."""
        return self.data / "kb_local_enriched"

    @property
    def kb_local_enriched_chunks_file(self) -> Path:
        return self.kb_local_enriched_dir / "chunks.jsonl"

    @property
    def kb_local_enriched_embeddings_db(self) -> Path:
        return self.kb_local_enriched_dir / "embeddings.sqlite"

    @property
    def kb_local_enriched_qdrant_dir(self) -> Path:
        return self.kb_local_enriched_dir / "qdrant"

    @property
    def attack_bundle(self) -> Path:
        return self.raw / "mitre-attack-stix" / "enterprise-attack-19.2.json"

    @property
    def ti_fixture(self) -> Path:
        return self.data / "ti" / "local_ti.json"

    @property
    def bench_dir(self) -> Path:
        return self.data / "bench"

    @property
    def bench_v2_root(self) -> Path:
        """Parent of the isolated WARDEN-Bench v2 suite roots (ARCHITECTURE §17.2)."""
        return self.data / "bench_v2"

    @property
    def shadow_dir(self) -> Path:
        """Parent of the own-environment shadow runs, private user data (ARCHITECTURE §17.9)."""
        return self.data / "shadow"

    @property
    def bench_manifest_file(self) -> Path:
        return self.bench_dir / "manifest.json"

    @property
    def bench_injections_file(self) -> Path:
        return self.bench_dir / "injections.json"

    @property
    def ledger_file(self) -> Path:
        return self.data / "ledger" / "ledger.jsonl"

    @property
    def run_history_file(self) -> Path:
        """Ad-hoc operational action history (triage/ingest/detect/verification-center runs) --
        append-only JSONL like the ledger, but a separate file: it is an operator-facing run log,
        not a security-relevant hash-chained record (ARCHITECTURE §12)."""
        return self.data / "run_history.jsonl"

    @property
    def final_outcomes_file(self) -> Path:
        """The persisted final outcome of each processed alert (``governance/final_outcomes.py``) --
        append-only JSONL, one line per change of outcome. Derived from the case files, ledger and
        run history, never a substitute for them (ARCHITECTURE §11.5)."""
        return self.data / "final_outcomes.jsonl"

    @property
    def human_review_file(self) -> Path:
        """Human-vs-AI case review records (ARCHITECTURE §12) -- append-only JSONL, distinct from
        both the signed Approvals record (action sign-off) and the benchmark manual-labels CSV
        (ground truth); never auto-promoted into either."""
        return self.data / "human_review.jsonl"

    @property
    def cases_dir(self) -> Path:
        return self.data / "cases"

    @property
    def detection_runs_file(self) -> Path:
        """Persisted ``warden detect`` history (``governance/detection_history.py``) -- append-only
        JSONL like ``run_history_file``, separate from the audit ledger for the same reason: rule-
        engine output, not a triage pipeline action."""
        return self.data / "detection_runs.jsonl"

    @property
    def ml_dir(self) -> Path:
        return self.data / "ml"

    @property
    def ml_model_file(self) -> Path:
        """The fitted sklearn Pipeline (projection + IsolationForest) from the most recent
        ``warden ml train``, persisted via joblib (TECH_DECISIONS.md) -- binary, so it lives
        beside ``ml_runs_file`` rather than inside it."""
        return self.ml_dir / "isolation_forest.joblib"

    @property
    def ml_runs_file(self) -> Path:
        """Persisted ``warden ml train`` history (``governance/ml_history.py``) -- append-only
        JSONL, the same pattern as ``detection_runs_file``, kept separate from it because this is
        the ML method's own training/evaluation record, not the rule engine's."""
        return self.ml_dir / "ml_runs.jsonl"

    @property
    def mock_edr_state(self) -> Path:
        return self.data / "mock_edr_state.json"

    @property
    def approval_nonces_db(self) -> Path:
        return self.data / "approval_nonces.sqlite"

    # --- helpers ----------------------------------------------------------------------
    @staticmethod
    def ensure_dir(path: Path) -> Path:
        """Create ``path`` (and parents) if missing and return it."""
        path.mkdir(parents=True, exist_ok=True)
        return path

    @staticmethod
    def ensure_parent(path: Path) -> Path:
        """Create the parent directory of ``path`` and return ``path``."""
        path.parent.mkdir(parents=True, exist_ok=True)
        return path


@lru_cache(maxsize=1)
def get_paths() -> WardenPaths:
    """Paths derived from settings. Reset with :func:`reset_caches` after changing env vars."""
    settings = get_settings()
    root = find_project_root()
    data = settings.warden_data_dir or (root / "data")
    return WardenPaths(
        root=root,
        data=data.expanduser().resolve(),
        approver_key_dir=settings.approver_key_dir().resolve(),
    )


def reset_caches() -> None:
    """Clear cached settings and paths (used by tests and after env changes)."""
    get_paths.cache_clear()
    reset_settings_cache()
