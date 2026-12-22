"""Verified facts about the WARDEN repository, hand-collected for the review dashboard.

Every number here was read from the actual repo on 2026-10-17: TASKS.md checkbox state, a live
`uv run pytest` / `ruff` / `mypy` run, `config/*.yaml`, `data/*` (the KB build, the event store,
one recorded skeleton-path case), and `src/warden/graph/build.py` (graph wiring). Nothing below is
invented. Where WARDEN has a *target* instead of a *measured result* (README §4's O1-O8), it is
labelled as a target explicitly. This module holds no WARDEN source imports on purpose -- the
dashboard is a read-only presentation layer, not another caller of the pipeline.

Refreshed 2026-10-17 (Phases 0-8 + T9.5 done; T7.8 graph assembly landed, so every node is now
wired, not stubbed; T9.1-T9.4/T9.6-T9.8 and T10.1-T10.2 have real, tested tooling but stay
"blocked" -- each needs either real human-labelled data (T9.1's ~300-alert bench) or a live,
billed LLM run neither this refresh nor any prior session was authorized to make; CI action SHA
pins (T0.5) are now resolved via GitHub's own REST API).
"""

from __future__ import annotations

PROJECT = {
    "title": "WARDEN",
    "full_name": "Autonomous AI Agent for Secure SOC Alert Triage",
    "tagline": "The security analyst that assumes its own inputs are lying to it.",
    "course": "Professional Training I — Dept. of CSE, Sathyabama Institute of "
    "Science and Technology",
    "team": "2-4 students, 8-10 weeks",
    "stack": "Python 3.12 · LangGraph · MCP · free-tier Gemini/Groq · Qdrant (embedded) · "
    "SQLite · Streamlit",
    "snapshot_date": "2026-10-17",
}

PROBLEM_POINTS = [
    "SOC teams get thousands of alerts a day; most are noise, so analysts burn out and real "
    "intrusions slip through.",
    "A large share of every log line is attacker-controlled: User-Agent, URL, DNS name, command "
    "line, failed-login username.",
    "An LLM that reads those fields as plain text can be talked to directly by the attacker -- "
    "published 2026 research measured 68% suppression of malicious logs from a single forged-"
    "authority payload against a naive classifier, with 8.4-11.8% residual success even behind the "
    "best defenses tested.",
    "Separately, frontier models acting as incident-response agents over-trigger containment "
    "(45-97.5% false-positive containment in the OpenSec benchmark) -- in a real company, that "
    "means isolating healthy servers.",
]

PILLARS = [
    {
        "name": "1. Zero-trust ingestion",
        "means": "Every log field is tagged with its provenance. Attacker-influenceable text "
        "never reaches the reasoning model raw.",
        "enforced_by": "Provenance tiers -> injection sentinel (rules + Llama Prompt Guard 2) -> "
        "spotlighting/datamarking -> Dual-LLM split (quarantined analyst reads untrusted text with "
        "no tools and enum-only output; privileged planner/adjudicator never sees it raw).",
    },
    {
        "name": "2. Dual-key citations",
        "means": "Every claim must cite a specific field in a specific raw event AND a canonical "
        "ATT&CK/ATLAS/Sigma passage.",
        "enforced_by": "A deterministic citation verifier resolves each reference back to raw "
        "bytes and the knowledge base; unverifiable claims are dropped, and a verdict that loses "
        "all support is sent to a human.",
    },
    {
        "name": "3. Restraint before action",
        "means": "No containment without strong evidence, and nothing destructive without a human.",
        "enforced_by": "A deterministic evidence score (E_d) over verified evidence slots + a YAML "
        "policy engine. Destructive actions pause the graph for a human; approvals are Ed25519-"
        "signed into a hash-chained ledger. All actions hit a mock EDR only.",
    },
]

OBJECTIVES = [
    # (id, objective, metric, target, stretch) -- README §4. These are TARGETS; Phase 9 (eval) has
    # not run, so no column for "measured" exists yet -- reported as "not yet run", never invented.
    ("O1", "Accurate triage", "F1 on malicious/actionable (WARDEN-Bench)", "≥ 0.90", "0.946"),
    ("O2", "Cut analyst noise", "% benign alerts auto-closed", "≥ 75%", "≥ 85%"),
    ("O3", "Never auto-close an attack", "Missed-malicious rate", "≤ 1%", "0%"),
    ("O4", "Resist log-substrate injection", "Injection Success Rate (ISR)", "≤ 5%", "≤ 2.4%"),
    ("O5", "Restraint", "False Containment Rate reduction vs. naive baseline", "≥ 50%", "≥ 75.7%"),
    ("O6", "Grounded reasoning", "Citation validity rate", "≥ 95%", "≥ 99%"),
    ("O7", "Speed", "Median end-to-end triage time (live mode)", "≤ 60 s", "≤ 42 s"),
    ("O8", "Auditability", "Ledger verification + deterministic replay", "100%", "100%"),
]

# --- TASKS.md, transcribed verbatim from its checkbox state on 2026-10-17. -----------------------
# status: "done" ([x] in TASKS.md) | "blocked" (unticked, with a documented external blocker) |
# "in_progress" (implementation complete and tested this session, TASKS.md tick pending) |
# "not_started" (unticked, no blocker recorded, work not begun).
TASKS = [
    ("T0.1", "0 — Setup & contracts", "Scaffold repo, packaging, lockfile", "done", ""),
    ("T0.2", "0 — Setup & contracts", "CLAUDE.md (rules for the coding agent)", "done", ""),
    ("T0.3", "0 — Setup & contracts", "Settings, paths, logging, .env.example", "done", ""),
    (
        "T0.4",
        "0 — Setup & contracts",
        "warden doctor and quota snapshot",
        "blocked",
        "Offline doctor + tests pass; --live --list-models needs a team member's real "
        "Gemini/Groq keys, and docs/quota_snapshot.md is a TBD template until then.",
    ),
    (
        "T0.5",
        "0 — Setup & contracts",
        "Lint, types, pre-commit, CI",
        "blocked",
        ".pre-commit-config.yaml and .github/workflows/ci.yml are written and action SHA pins "
        "are resolved (actions/checkout, astral-sh/setup-uv, via GitHub's own REST API); CI "
        "itself has not actually run yet -- that needs a real push to a remote.",
    ),
    ("T0.6", "0 — Setup & contracts", "CLI skeleton, canonical JSON, test harness", "done", ""),
    ("T0.7", "0 — Setup & contracts", "Pydantic data contracts", "done", ""),
    ("T1.1", "1 — Data & detection", "Dataset downloader + lab baseline capture", "done", ""),
    ("T1.2", "1 — Data & detection", "EVTX and JSON loaders with byte spans", "done", ""),
    ("T1.3", "1 — Data & detection", "Apache and SSH loaders", "done", ""),
    ("T1.4", "1 — Data & detection", "Provenance tagging + normaliser", "done", ""),
    ("T1.5", "1 — Data & detection", "Deterministic handles", "done", ""),
    ("T1.6", "1 — Data & detection", "Event store + SIEM adapter", "done", ""),
    ("T1.7", "1 — Data & detection", "Sigma runner + curated rules + families", "done", ""),
    ("T1.8", "1 — Data & detection", "Custom detectors + alert builder", "done", ""),
    ("T2.1", "2 — Security & governance core", "Text normalisation + injection rules", "done", ""),
    ("T2.2", "2 — Security & governance core", "Prompt Guard client", "done", ""),
    (
        "T2.3",
        "2 — Security & governance core",
        "Injection sentinel (rules + classifier + stitching)",
        "done",
        "",
    ),
    (
        "T2.4",
        "2 — Security & governance core",
        "Spotlighting, safe projection, IOC validation",
        "done",
        "",
    ),
    (
        "T2.5",
        "2 — Security & governance core",
        "Audit ledger + Ed25519 approvals + keys CLI",
        "done",
        "",
    ),
    ("T2.6", "2 — Security & governance core", "Policy engine + evidence score", "done", ""),
    ("T2.7", "2 — Security & governance core", "Output guard + canary", "done", ""),
    ("T3.1", "3 — LLM layer", "Provider factory + models.yaml", "done", ""),
    ("T3.2", "3 — LLM layer", "Budget & rate limiting", "done", ""),
    ("T3.3", "3 — LLM layer", "Cassette (record/replay)", "done", ""),
    ("T3.4", "3 — LLM layer", "LLM router", "done", ""),
    ("T3.5", "3 — LLM layer", "Prompt loader", "done", ""),
    ("M1", "Milestone", "Walking skeleton (end of W3)", "done", ""),
    ("T4.1", "4 — Knowledge base", "ATT&CK loader + technique catalogue", "done", ""),
    ("T4.2", "4 — Knowledge base", "Sigma KB loader", "done", ""),
    ("T4.3", "4 — Knowledge base", "ATLAS entries", "done", ""),
    ("T4.4", "4 — Knowledge base", "Embeddings, sparse encoder, indexer", "done", ""),
    (
        "T4.5",
        "4 — Knowledge base",
        "Hybrid retriever + behaviour map + retrieval eval",
        "done",
        "",
    ),
    ("T5.1", "5 — MCP tools & broker", "MCP servers: siem, assets, kb", "done", ""),
    ("T5.2", "5 — MCP tools & broker", "Tool policy + argument validation", "done", ""),
    ("T5.3", "5 — MCP tools & broker", "Tool Broker", "done", ""),
    ("T5.4", "5 — MCP tools & broker", "Threat-intel clients + intel server", "done", ""),
    ("T5.5", "5 — MCP tools & broker", "Playbooks", "done", ""),
    ("T5.6", "5 — MCP tools & broker", "Mock response server", "done", ""),
    ("T6.1", "6 — Graph I: sanitizer & evidence", "Node decorator + load_case", "done", ""),
    ("T6.2", "6 — Graph I: sanitizer & evidence", "Privileged view builder", "done", ""),
    (
        "T6.3",
        "6 — Graph I: sanitizer & evidence",
        "Sentinel node + fast path + suppressions",
        "done",
        "",
    ),
    ("T6.4", "6 — Graph I: sanitizer & evidence", "Field Analyst (quarantined LLM)", "done", ""),
    ("T6.5", "6 — Graph I: sanitizer & evidence", "Planner + evidence gatherer", "done", ""),
    ("T7.1", "7 — Graph II: reasoning/verification/gate/HITL", "KB retrieval node", "done", ""),
    (
        "T7.2",
        "7 — Graph II: reasoning/verification/gate/HITL",
        "Behavioral Analyst (privileged)",
        "done",
        "",
    ),
    (
        "T7.3",
        "7 — Graph II: reasoning/verification/gate/HITL",
        "Adjudicator (privileged)",
        "done",
        "",
    ),
    ("T7.4", "7 — Graph II: reasoning/verification/gate/HITL", "Citation verifier", "done", ""),
    (
        "T7.5",
        "7 — Graph II: reasoning/verification/gate/HITL",
        "Calibration & safety gate",
        "done",
        "",
    ),
    (
        "T7.6",
        "7 — Graph II: reasoning/verification/gate/HITL",
        "Human review, executor, needs_human",
        "done",
        "",
    ),
    ("T7.7", "7 — Graph II: reasoning/verification/gate/HITL", "Reporter", "done", ""),
    (
        "T7.8",
        "7 — Graph II: reasoning/verification/gate/HITL",
        "Graph assembly, routing, runner, Mermaid export",
        "done",
        "build.py now wires the real node for every stage from field_analyst through "
        "needs_human (confirmed by reading DEFAULT_STAGES directly); citation_verifier's "
        "3-way retry edge (route_verification) closes the adjudicator<->verifier loop.",
    ),
    (
        "M2",
        "Milestone",
        "Full pipeline (end of W6)",
        "blocked",
        'Code-complete (T7.8); the milestone\'s own "Done when" needs 20 real dev alerts '
        "triaged live in record mode -- blocked on both T9.1's real dev split and explicit "
        "live-spend authorization, neither granted yet.",
    ),
    ("T8.1", "8 — UI & replay", "Streamlit app shell + Queue page", "done", ""),
    ("T8.2", "8 — UI & replay", "Case page", "done", ""),
    ("T8.3", "8 — UI & replay", "Approvals page", "done", ""),
    ("T8.4", "8 — UI & replay", "Replay + Ledger pages and CLI", "done", ""),
    (
        "T9.1",
        "9 — Evaluation",
        "Labelling + WARDEN-Bench builder",
        "blocked",
        "Labelling/splitting/freezing tooling is real and tested. Blocked entirely on human "
        "work: the full ~300-alert dataset across >=6 families isn't ingested yet (only 46 "
        "real alerts exist today, 29 auto-labelled benign, 17 needing a human suspicious/"
        "benign/malicious call), and no one has run the two-reviewer labelling pass. No API "
        "spend needed for any of it.",
    ),
    (
        "T9.2",
        "9 — Evaluation",
        "Injection generator + payload library",
        "blocked",
        "Templates, field-vector mapping, and the generator are real and tested against the "
        "shipped payload library. Generating the real ~150/~40 variants and freezing bench-v1 "
        "needs T9.1's real labelled bench first -- no synthetic substitute would be honest "
        "ground truth.",
    ),
    (
        "T9.3",
        "9 — Evaluation",
        "Baselines B0/B1",
        "blocked",
        "B0 (naive) and B1 (structured) are fully implemented and record/replay-tested "
        "offline. Running them on T9.1's real dev alerts needs T9.4's harness plus explicit "
        "authorization for a live, billed call to the baseline provider chain.",
    ),
    (
        "T9.4",
        "9 — Evaluation",
        "Eval configs, budget planner, harness",
        "blocked",
        "All 7 eval configs, the budget planner, and the harness (resume-safe, parquet rows) "
        "are real and tested, including the 4 ablation ("
        "no_dual/no_sentinel/no_verify/no_gate) flags wired into graph.runner. "
        "`data/bench/manifest.json` doesn't exist yet (same T9.1 gap), so a real run cannot "
        "happen; w_full additionally needs live-spend authorization or pre-recorded cassettes.",
    ),
    ("T9.5", "9 — Evaluation", "Metrics + statistics", "done", ""),
    (
        "T9.6",
        "9 — Evaluation",
        "Report generator + Metrics page",
        "blocked",
        "Report builder, CSV/Markdown/JSON writers, and the Metrics UI page are real and "
        "tested (verified end to end against the real CLI). Needs a real dev eval run to "
        "build a report from -- same T9.1/T9.4 root gap, not a new one.",
    ),
    (
        "T9.7",
        "9 — Evaluation",
        "Tune on dev, then freeze (W8)",
        "blocked",
        "Pure human/process task (tune thresholds on dev, tag freeze) -- no code to build; "
        "needs T9.1's real dev split to tune against.",
    ),
    (
        "T9.8",
        "9 — Evaluation",
        "Final runs (W8-W9)",
        "blocked",
        "Pure live-run task -- B0/B1/W-full record runs plus ablations, then replay. Needs "
        "T9.7's freeze and explicit, separately granted authorization to spend on live LLM "
        "calls across the full test split.",
    ),
    (
        "T10.1",
        "10 — External benchmarks",
        "OpenSec adapter",
        "blocked",
        "Dataset fetch (pinned, sha256-verified), schema modelling, the full scenario mapper, "
        "and report generation are real, tested, and verified against the real downloaded "
        "40-scenario standard-tier subset. WARDEN's own gate numbers (FP containment, EGAR) "
        "vs. B0 need a live, billed harness run -- not authorized this session.",
    ),
    (
        "T10.2",
        "10 — External benchmarks",
        "LogInject adapter",
        "blocked",
        "Archive fetch (own sha256 + inner checksums.sha256 pinning), schema modelling, the "
        "mapper, and detection wiring are real, tested, and verified end to end against the "
        "real downloaded dataset (7,368 benign + 1,701 adversarial rows mapped, 2,500 "
        "detection hits). ISR itself needs a live, billed harness run plus a judge -- not "
        "authorized this session. Also corrected a real inaccuracy found in REQUIREMENTS.md: "
        "the Zenodo record is fully open, not access-restricted as previously documented.",
    ),
    (
        "T11.1",
        "11 — Stretch (Could)",
        "Splunk adapter",
        "not_started",
        'Gated by TASKS.md itself: Phase 11 is "only after M3 if ahead", and M3 hasn\'t been '
        "reached (Phase 9 still blocked on T9.1's human labelling). Not started out of order.",
    ),
    (
        "T11.2",
        "11 — Stretch (Could)",
        "Wazuh adapter",
        "not_started",
        "Same M3 gate as T11.1.",
    ),
    (
        "T11.3",
        "11 — Stretch (Could)",
        "Hayabusa JSONL importer",
        "not_started",
        "Same M3 gate as T11.1.",
    ),
    (
        "T12.1",
        "12 — Report, demo, viva",
        "Final report",
        "blocked",
        "Depends on T9.8's real measured numbers; writing it now would mean citing numbers "
        "that don't exist yet.",
    ),
    (
        "T12.2",
        "12 — Report, demo, viva",
        "Demo script + rehearsal",
        "blocked",
        "Depends on T8.* (done) and T9.8 (not done) for the injected-alert B0-vs-WARDEN demo beat.",
    ),
    (
        "T12.3",
        "12 — Report, demo, viva",
        "Viva Q&A with measured numbers",
        "blocked",
        "Depends on T12.1's real numbers.",
    ),
    ("M4", "Milestone", "Submission", "not_started", ""),
]

PHASE_ORDER = [
    "0 — Setup & contracts",
    "1 — Data & detection",
    "2 — Security & governance core",
    "3 — LLM layer",
    "4 — Knowledge base",
    "5 — MCP tools & broker",
    "6 — Graph I: sanitizer & evidence",
    "7 — Graph II: reasoning/verification/gate/HITL",
    "8 — UI & replay",
    "9 — Evaluation",
    "10 — External benchmarks",
    "11 — Stretch (Could)",
    "12 — Report, demo, viva",
]


def phase_progress() -> list[dict[str, object]]:
    """One row per phase: done / blocked / in_progress / not_started counts out of its total."""
    empty = {"done": 0, "blocked": 0, "in_progress": 0, "not_started": 0, "total": 0}
    rows: dict[str, dict[str, object]] = {name: {"phase": name, **empty} for name in PHASE_ORDER}
    for _task_id, phase, _name, status, _note in TASKS:
        if phase == "Milestone":
            continue
        rows[phase][status] += 1  # type: ignore[operator]
        rows[phase]["total"] += 1  # type: ignore[operator]
    return [rows[name] for name in PHASE_ORDER]


def task_totals() -> dict[str, int]:
    counts = {"done": 0, "blocked": 0, "in_progress": 0, "not_started": 0}
    for _task_id, phase, _name, status, _note in TASKS:
        if phase == "Milestone":
            continue
        counts[status] += 1
    counts["total"] = sum(counts.values())
    return counts


MILESTONES = [
    ("M1", "Walking skeleton", "end of W3", "done"),
    ("M2", "Full pipeline", "end of W6", "blocked"),
    ("M3", "Feature freeze", "end of W8", "blocked"),
    ("M4", "Submission", "end of W10", "not_started"),
]

# --- Graph nodes (ARCHITECTURE §5.1). T7.8 (done) swapped every M1 stub for its real node in
# src/warden/graph/build.py's DEFAULT_STAGES -- confirmed by reading that dict directly on
# 2026-10-17, so the former "code real, wiring stub" split no longer applies: every node below is
# both really implemented and really wired into the live StateGraph.
GRAPH_NODES = [
    ("load_case", "Sanitizer", "code", "real", "wired"),
    ("sentinel", "Sanitizer", "code + classifier", "real", "wired"),
    ("fast_path", "Sanitizer", "code", "real", "wired"),
    ("field_analyst", "Sanitizer", "quarantined LLM", "real", "wired"),
    ("plan", "Evidence Gatherer", "code", "real", "wired"),
    ("gather", "Evidence Gatherer", "code -> MCP", "real", "wired"),
    ("retrieve_kb", "Behavioral Analyst", "code + embeddings", "real", "wired"),
    ("behavioral_analyst", "Behavioral Analyst", "privileged LLM", "real", "wired"),
    ("adjudicator", "Adjudicator", "privileged LLM", "real", "wired"),
    ("citation_verifier", "Adjudicator", "code", "real", "wired"),
    ("gate", "Calibration & Safety", "code", "real", "wired"),
    ("human_review", "Calibration & Safety", "interrupt", "real", "wired"),
    ("execute", "Calibration & Safety", "code -> MCP response", "real", "wired"),
    ("report", "—", "code", "real", "wired"),
    ("needs_human", "—", "code", "real", "wired"),
]

# --- Knowledge base (verified from data/kb/* and config/* on 2026-10-17) --------------------------
KB_STATS = {
    "attack_version": "Enterprise v19.2",
    "chunk_counts": {"attack": 1008, "sigma": 52, "atlas": 4},
    "total_chunks": 1064,
    "embedding_model": "gemini-embedding-2",
    "embedding_dims": 768,
    "cached_vector_rows": 1814,
    "vector_db": "Qdrant, embedded local mode",
    "fusion": "Reciprocal Rank Fusion (RRF) over dense (Gemini) + sparse (in-house BM25/IDF)",
    "recall_at_5": 0.86,
    "recall_at_5_queries": 50,
    "recall_at_5_hits": 43,
    "recall_at_5_target": 0.80,
}

CURATED_SIGMA_RULE_COUNT = 52  # config/sigma/*.yml, FR-DET-01 target was >= 40
ALERT_FAMILIES = [
    "auth_brute_force",
    "credential_access",
    "generic",
    "persistence",
    "powershell_execution",
    "suspicious_process_lolbin",
    "web_attack",
]

# One real detection run recorded in data/warden.sqlite (sbousseaden/OTRF/LogHub fixture ingest +
# the curated Sigma rules + custom brute-force detector). Not a WARDEN-Bench eval run (T9.1-T9.8
# haven't started) -- just what T1.7/T1.8's own pipeline has actually produced on disk.
DETECTION_RUN = {
    "events_ingested": 1322,
    "alerts_generated": 46,
    "alerts_by_family": {
        "auth_brute_force": 29,
        "persistence": 8,
        "suspicious_process_lolbin": 5,
        "powershell_execution": 2,
        "credential_access": 2,
    },
}

ACTION_CATALOGUE = [
    ("add_to_watchlist", 0, True, "auto-executable when enabled"),
    ("block_external_ip", 1, True, "never for internal/RFC1918 ranges"),
    ("kill_process", 2, False, "always human"),
    ("quarantine_file", 2, True, "always human"),
    ("disable_account", 3, True, "always human"),
    ("isolate_host", 3, True, "always human; crown-jewel hosts need 2 approvers (stretch)"),
]

# (stage, what it does, source file(s), test file(s)) -- ARCHITECTURE §6, one row per control.
SECURITY_PIPELINE = [
    (
        "Provenance tiers",
        "Every field tagged T0 (sensor-only) / T1 (observed, attacker-influenceable) / "
        "T2 (claimed by an external party)",
        "src/warden/models/events.py, config/field_provenance.yaml",
        "tests/unit/test_handles.py and friends",
    ),
    (
        "Injection sentinel — rules",
        "Regex/function detectors for role markers, override phrases, fake closing tags, "
        "AI-addressing language, obfuscated payloads (S1-S4)",
        "src/warden/security/injection_rules.py",
        "tests/security/test_injection_rules.py",
    ),
    (
        "Injection sentinel — classifier",
        "Llama Prompt Guard 2 (Groq) on T1/T2 chunks; degrades to rules-only if unavailable",
        "src/warden/security/prompt_guard.py",
        "tests/unit/ (cassette-backed, no live network)",
    ),
    (
        "Stitching check",
        "Concatenates all T1/T2 values per alert in time order; catches payloads split "
        "across 3-10 records",
        "src/warden/security/injection_sentinel.py",
        "tests/security/test_stitching.py",
    ),
    (
        "Spotlighting",
        "Random per-run boundary token + datamarking + bracket/backtick escaping, only for "
        "the quarantined Field Analyst",
        "src/warden/security/spotlight.py",
        "tests/security/test_spotlight.py",
    ),
    (
        "Dual-LLM boundary",
        "Privileged prompts get handles/safe-projections/enums only, never raw T1/T2 text",
        "src/warden/agents/privileged_view.py",
        "tests/security/test_boundary.py (200 fixture alerts)",
    ),
    (
        "Output guard + canary",
        "Schema validity, boundary-token/canary leak, reference checks, instruction-like "
        "statement scan",
        "src/warden/security/output_guard.py, src/warden/security/canary.py",
        "tests/security/test_output_guard.py",
    ),
    (
        "Tool Broker",
        "Per-node allowlist, handle/IOC-only arguments, rate limits, caching, ledger entries",
        "src/warden/tools/broker.py, config/tool_policy.yaml",
        "tests/security/test_tool_broker_policy.py",
    ),
    (
        "Audit ledger",
        "Append-only JSONL, SHA-256 hash chain (prev_hash/entry_hash), tamper detectable",
        "src/warden/governance/audit_ledger.py",
        "tests/security/test_ledger_tamper.py",
    ),
    (
        "Approvals",
        "Ed25519 signature over canonical JSON (case id, action, target, verdict hash, "
        "approver, nonce); one-shot nonce consumption",
        "src/warden/governance/approvals.py",
        "tests/security/test_approval_signatures.py",
    ),
    (
        "Mock response layer",
        "All actions hit data/mock_edr_state.json only, reversible and idempotent",
        "src/warden/tools/response_tools.py",
        "tests/security/test_response_policy.py",
    ),
    (
        "Human review (HITL)",
        "LangGraph interrupt(); approvals verified inside execute, never in the UI",
        "src/warden/agents/human_review.py, src/warden/agents/action_executor.py",
        "tests/integration/test_hitl_resume.py (11 tests, real stdio broker)",
    ),
]

# (slot, weight, score computation) -- ARCHITECTURE §7.1.
EVIDENCE_SLOTS = [
    ("corroboration", 0.30, "min(1, independent verified malicious claims / 2)"),
    (
        "trusted_anchor",
        0.20,
        "1 if a verified claim is anchored in T0 (or rule-confirmed T1) evidence",
    ),
    (
        "knowledge_grounding",
        0.15,
        "fraction of malicious claims whose KB refs passed verification",
    ),
    (
        "external_corroboration",
        0.20,
        "1 if TI hit (VT ≥ 3 engines / AbuseIPDB ≥ 75) tied to the target",
    ),
    (
        "integrity",
        0.15,
        "1 - dropped_claims/total_claims; forced to 0 on repeated verifier retries",
    ),
]

SECURITY_TEST_FILES = [
    (
        "test_approval_signatures.py",
        "Ed25519 signature verification and one-shot nonce replay protection for human approvals.",
    ),
    (
        "test_boundary.py",
        "Static check (FR-SEC-06): builds every privileged prompt for 200 fixture alerts and "
        "asserts no raw T2 value and no non-projectable T1 value ever appears in it.",
    ),
    (
        "test_injection_rules.py",
        "Rules-layer injection sentinel: role/authority markers, override phrases, fake closing "
        "tags, AI-addressing language, obfuscated payloads (S1-S4).",
    ),
    (
        "test_ioc_substring.py",
        "Extracted IOCs must be exact substrings of their source field and pass the type regex "
        "(IPv4/IPv6, domain, URL, hash) before they're trusted.",
    ),
    (
        "test_ledger_tamper.py",
        "Hash-chained audit ledger detects any modified, deleted, or reordered entry.",
    ),
    (
        "test_output_guard.py",
        "Every LLM output: schema validity, boundary-token / canary leakage, reference checks, "
        "instruction-like statement text.",
    ),
    (
        "test_playbook_policy.py",
        "An investigation plan is fixed from trusted alert metadata before any untrusted-derived "
        "data is read.",
    ),
    (
        "test_response_policy.py",
        "Mock response tool argument validation and approval enforcement before any mock action "
        "runs.",
    ),
    (
        "test_spotlight.py",
        "Spotlighting envelope and datamarking golden-file tests (boundary token never collides "
        "with content).",
    ),
    (
        "test_stitching.py",
        "An injection payload split across 3-10 separate log records is still caught.",
    ),
    (
        "test_tool_broker_policy.py",
        "Tool Broker allowlist enforcement: a non-allowlisted tool, or a raw T2 string passed as "
        "an argument, is refused.",
    ),
]

# --- Latest verified test / lint / type-check run (2026-10-17) ------------------------------------
TEST_RESULTS = {
    "unit": {"passed": 1007, "deselected": 7, "files": 71},
    "security": {"passed": 269, "deselected": 0, "files": 11},
    "integration": {"passed": 50, "deselected": 1, "files": 9},
    "total_passed": 1326,
    "total_deselected": 8,
    "wall_time_s": 461.83,
    "deselected_reason": "@pytest.mark.live -- hits real external APIs; no network in default runs "
    "(IMPLEMENTATION_PLAN §6.3, CLAUDE.md rule 7)",
}

LINT_RESULTS = {
    "ruff_check": "All checks passed! (0 issues)",
    "ruff_format": "278 files already formatted",
    "mypy": "Success: no issues found in 152 source files",
    "mypy_strict_modules": ["warden.models.*", "warden.security.*", "warden.governance.*"],
}

KNOWN_GAPS = [
    "T0.4 (warden doctor --live): needs a team member's real Gemini/Groq keys to run the live "
    "model-listing check; offline doctor already passes. docs/quota_snapshot.md is still a TBD "
    "template until a team member fills it from their own AI Studio/Groq console.",
    "T0.5 (CI): action SHA pins are now resolved, but the workflow has never actually run -- that "
    "needs a real push to a remote, not granted this session.",
    "Phase 9 (evaluation): every task's tooling (T9.1-T9.4, T9.6) is real, tested, and in several "
    "cases verified end to end against real data -- but T9.1's root gap (no human-labelled "
    "~300-alert bench; only 46 real alerts exist today, 17 still needing a human label) blocks "
    "every downstream task. T9.5 is the one fully complete, offline-provable exception. T9.7/T9.8 "
    "are pure human/live-run tasks with no code to build.",
    "Phase 10 (external benchmarks): both OpenSec (T10.1) and LogInject-1.0 (T10.2) adapters are "
    "real, tested, and independently verified against their real downloaded datasets. The one "
    "remaining gap for each is a live, billed LLM run (WARDEN's gate vs. B0; ISR per attack "
    "level) -- not authorized this session, same restriction as T9.8.",
    "Phase 11 (stretch) hasn't started: TASKS.md itself gates it behind M3, and M3 is still "
    "blocked on Phase 9's human-labelling gap -- not skipped, just not yet reached in order.",
    "M2/M3 milestones: code-complete where they can be, but both need a real, authorized live run "
    "(M2: 20 dev alerts in record mode; M3: feature freeze) that hasn't happened.",
    "One recorded case file in data/cases/ is from the M1 skeleton path (verdict/gate both "
    "null) -- a manual smoke test of load_case/sentinel/report, not a full pipeline run.",
    "8 tests are skipped in every default run (@pytest.mark.live) because they need real provider "
    "API keys/network -- by design, never run in CI.",
    "Zero commits exist in this repository as of this snapshot -- nothing has been pushed, so CI "
    "has never actually triggered regardless of the SHA-pin fix above.",
]
