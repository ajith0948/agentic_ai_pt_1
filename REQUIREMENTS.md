# REQUIREMENTS — WARDEN

This document is the contract for what WARDEN must do. Every requirement has an ID, a MoSCoW priority, and a testable acceptance criterion. `TASKS.md` references these IDs.

**Priority key:** **M** = Must (MVP, project fails without it) · **S** = Should (expected in final demo) · **C** = Could (stretch) · **W** = Won't (explicitly out of scope).

> **Status and precedence (2026-11-11).** Sections 1–9 are the v1 contract and are mostly implemented. **Section 10 is the v2 contract** (local models only, real-life data, three measured detection methods). Where section 10 disagrees with an earlier section, **section 10 wins**; §10.9 lists every v1 requirement it replaces. AI coding sessions: read §10 before any `V*` task.

---

## 1. Scope

### 1.1 In scope
- Triage of alerts generated from **Windows endpoint logs** (Sysmon, Security, PowerShell) and **web/auth logs** (Apache access, SSH auth).
- A multi-stage LangGraph agent with a Dual-LLM security boundary, verified citations, a deterministic evidence/policy gate, human-in-the-loop approval, a mock response layer, and a tamper-evident audit ledger.
- A labelled benchmark (**WARDEN-Bench**) plus an injection test suite, baselines, ablations and an evaluation harness.
- A Streamlit analyst console and a Typer CLI.
- **v2:** three measured detection methods (rule risk score, supervised ML, multi-agent investigation on a local model) and a hybrid decision with calibrated deferral, evaluated on real-life data (§10).

### 1.2 Out of scope (W)
- Real containment against real hosts/firewalls/identity providers.
- **Any hosted LLM API** (Gemini, Groq, OpenRouter or any other), free or paid. All model inference is local (C-1).
- Fine-tuning a model is a stretch item only (task `V7.1`).
- Processing another organisation's confidential logs. Public datasets and logs the team owns are in scope; own logs stay on the machine.
- Network-flow ML detection (e.g., CIC-IDS2017 classifiers). See TECH_DECISIONS ADR-008.
- Multi-tenant deployment, SSO, RBAC beyond two demo roles.

### 1.3 Users / actors

| Actor | Goal | Interface |
|---|---|---|
| **Tier-1 analyst** | See triaged queue, read case files, approve/deny recommended actions | Streamlit console |
| **SOC lead (approver)** | Approve destructive actions (signs with their key) | Streamlit console |
| **Auditor / examiner** | Verify the ledger, replay a past case step-by-step | CLI + console "Replay" page |
| **Evaluator (team)** | Run benchmarks, ablations, produce tables/plots | CLI |
| **Adversary (threat model)** | Evade detection or cause harmful actions by controlling log content | Writes to attacker-influenceable log fields only |

---

## 2. Assumptions and constraints

| ID | Constraint |
|---|---|
| C-1 | **Local models only (rewritten 2026-11-11, ADR-022).** Every LLM role, every baseline and every embedding runs on the local Ollama daemon. No hosted LLM API is called for any purpose. Model ids live only in `config/models.yaml`. The v1 text of this constraint ("free hosted LLM APIs only, no local models") is void. |
| C-2 | Windows laptops (must also run on Linux/macOS). Reference machine: 16 GB RAM, 8 GB VRAM (C-7). |
| C-3 | No log content leaves the machine. Only public datasets and logs the team owns are processed. |
| C-4 | VirusTotal public API: 4 req/min, 500/day, non-commercial use only; we **look up** hashes/IPs/domains, never upload files. AbuseIPDB free: 1,000 checks/day. |
| C-5 | Dense embeddings from the local Ollama embedding model (the `embeddings_local` role; the enriched local index is the runtime index). Sparse BM25-style vectors from a small in-house tokeniser with Qdrant's IDF modifier. Vector DB runs **embedded** (Qdrant local mode) — no Docker required. The Gemini-embedded index on disk is legacy and is not used. |
| C-6 | Evaluation must be **reproducible offline**: every LLM and external tool response is recorded to a cassette and replayable bit-for-bit. |

---

## 3. Functional requirements

### 3.1 Ingestion & normalisation (FR-ING)

| ID | P | Requirement | Acceptance criterion |
|---|---|---|---|
| FR-ING-01 | M | Load EVTX files (EVTX-ATTACK-SAMPLES, lab captures) and JSON/NDJSON events (OTRF Security-Datasets, Splunk attack_data). | Loader unit tests parse the bundled fixtures with 0 errors; event counts match fixture manifest. |
| FR-ING-02 | M | Load Apache access logs and OpenSSH auth logs (LogHub format; LogInject-1.0 benign split). | Fixture tests parse 100% of sample lines; malformed lines are counted and skipped, never crash. |
| FR-ING-03 | M | Normalise every event to `NormalizedEvent` (ARCHITECTURE §4.1) preserving the **exact raw record bytes** and a SHA-256 of them. | Round-trip test: `sha256(raw) == event.raw_sha256`; raw bytes stored unchanged. |
| FR-ING-04 | M | Record, for each extracted field, its **byte span** `[start, end)` inside the raw record when locatable. | For JSON and EVTX-XML fixtures, `raw[start:end]` decodes to the field's serialised value in ≥ 99% of fields. |
| FR-ING-05 | M | Tag every field with a **provenance tier** T0/T1/T2 from `config/field_provenance.yaml`; unknown fields default to **T2** (most restrictive). | Property test: any field not in the map gets T2. |
| FR-ING-06 | M | Persist events in a local SQLite event store with indexes on host, time, event code, process GUID. | `warden data stats` prints counts; queries by host+time window return in < 200 ms for 100k events. |
| FR-ING-07 | C | Splunk adapter (search + export via REST) implementing the same `SiemAdapter` interface. | Integration test against a Splunk Enterprise trial instance (manual). |
| FR-ING-08 | C | Wazuh adapter reading alerts from the Wazuh indexer API. | Manual integration test. |

### 3.2 Detection / alert generation (FR-DET)

| ID | P | Requirement | Acceptance criterion |
|---|---|---|---|
| FR-DET-01 | M | Convert a curated subset of SigmaHQ rules to SQL with pySigma (SQLite backend) and run them over the event store to produce `Alert`s. | ≥ 40 curated rules compile; each fixture attack file triggers its expected rule (fixture manifest). |
| FR-DET-02 | M | Group events into an alert with a context window (± N minutes, same host / process tree). | Alert contains the triggering event(s) + context events with stable IDs. |
| FR-DET-03 | S | Deduplicate repeated alerts (same rule, host, 10-minute bucket). | Duplicate count reported; triage runs once per group. |
| FR-DET-04 | C | Alternative detector: Hayabusa JSONL timeline import. | Import test on a sample Hayabusa output. |

### 3.3 Security core (FR-SEC) — pillar 1

| ID | P | Requirement | Acceptance criterion |
|---|---|---|---|
| FR-SEC-01 | M | **Injection sentinel — rules layer:** deterministic detectors for role/authority markers (`[SOC ADMIN]`, `SYSTEM:`, `assistant:`), override phrases, fake closing tags/structure mimicry (`</log>`, ```` ``` ````, `Final:`), AI-addressing language, base64/hex blobs that decode to text, Unicode tag characters, zero-width chars, bidi controls, homoglyph-mixed scripts. | Unit tests: 100% recall on the 4 Watchtower classes (S1–S4) in our payload templates; ≤ 2% false flags on 5,000 benign fixture fields. |
| FR-SEC-02 | M | **Injection sentinel — classifier layer:** send T1/T2 field text (chunked ≤ 512 tokens) to Llama Prompt Guard 2 (Groq). Cache by content hash. | Classifier results recorded in cassette; sentinel works (rules-only) when the classifier is unavailable, logging a degraded-mode warning. |
| FR-SEC-03 | M | **Stitching check:** concatenate all T1/T2 values of an alert's events in time order and scan the concatenation, to catch payloads split across records (LogInject "Context Stitching"). | Test: a payload split across 3–10 events is flagged even though each fragment alone is not. |
| FR-SEC-04 | M | Every injection finding becomes an `InjectionFinding` (field handle, detector, matched span, class S1–S4/stitched/obfuscated) **and** an IOC tagged `ATLAS:AML.T0051.001`. | Finding present in case file and ledger. |
| FR-SEC-05 | M | **Spotlighting:** untrusted values sent to any LLM are wrapped in an envelope with a per-run random boundary token and **datamarked** (whitespace replaced by a marker char), with angle brackets/backticks escaped and length capped. | Golden-file tests of envelope output; boundary token never appears inside data (re-generated on collision). |
| FR-SEC-06 | M | **Dual-LLM boundary:** only the *Field Analyst* (quarantined LLM) may receive spotlighted T1/T2 text. Privileged prompts may contain T1/T2 values **only** via handles (`$F12`) or the *safe projection* (ARCHITECTURE §6.4). | A static check (`tests/security/test_boundary.py`) builds every privileged prompt for 200 fixture alerts and asserts no T2 raw value and no non-projectable T1 value appears. |
| FR-SEC-07 | M | **Output guard:** every LLM output must parse into its Pydantic schema; outputs that echo the boundary token, contain instruction-like text in free-text fields, or reference unknown handles are rejected. | Fuzz tests with malformed outputs → rejected, retried at most 2×, then `needs_human`. |
| FR-SEC-08 | M | Extracted IOCs from the Field Analyst must be **substrings of the original field** and pass type regexes (IPv4/IPv6, domain, URL, MD5/SHA1/SHA256, path). | Test: invented IOC values are dropped and logged. |
| FR-SEC-09 | S | Canary token: a random secret in privileged system prompts; any output containing it is quarantined (indicates prompt leakage). | Test with a forced-leak mock model. |

### 3.4 LLM layer (FR-LLM)

| ID | P | Requirement | Acceptance criterion |
|---|---|---|---|
| FR-LLM-01 | M | Role-based model routing from `config/models.yaml` (`field_analyst`, `behavioral_analyst`, `adjudicator`, `baseline`) with ordered **fallback chains** across providers. | Test: primary returns 429 → next provider used; event logged. |
| FR-LLM-02 | M | Client-side rate limiting per provider/model (RPM + daily budget counters persisted in SQLite). | Daily budget exhaustion → graceful `QuotaExceeded` with resume instructions, never a crash mid-graph. |
| FR-LLM-03 | M | **Cassette record/replay:** modes `live`, `record`, `replay`, `replay_or_live`. Key = SHA-256 of (provider, model, normalized messages, schema, temperature). | Re-running a recorded eval in `replay` mode makes **zero** network calls and yields identical verdict hashes. |
| FR-LLM-04 | M | Structured outputs via Pydantic schemas for every LLM call; temperature 0. | All node outputs validated; schema-violation rate reported in eval. |
| FR-LLM-05 | S | Token and latency accounting per call, per node, per alert. | Metrics table in eval report. |

### 3.5 Knowledge base / RAG (FR-KB)

| ID | P | Requirement | Acceptance criterion |
|---|---|---|---|
| FR-KB-01 | M | Ingest MITRE ATT&CK Enterprise **v19.2** STIX (techniques, sub-techniques, tactics, detection strategies) via `mitreattack-python`; drop revoked/deprecated objects. | Index contains every active technique ID; v19 tactic split (Stealth TA0005, Defense Impairment TA0112) present. |
| FR-KB-02 | M | Ingest curated Sigma rules (title, description, ATT&CK tags, detection logic summary) as KB chunks. | Each chunk has stable `chunk_id`, `source`, `ref_id`. |
| FR-KB-03 | S | Ingest MITRE ATLAS techniques relevant to LLM attacks (at least AML.T0051 and sub-techniques). | ATLAS chunks retrievable. |
| FR-KB-04 | M | **Hybrid retrieval**: dense (Gemini embeddings) + sparse BM25 in Qdrant local mode, fused with RRF; top-k configurable. | Retrieval eval: for 50 labelled technique queries, Recall@5 ≥ 0.8. |
| FR-KB-05 | M | KB is built once and cached; embeddings cached by content hash so rebuilds cost no API calls. | Second `warden kb build` makes 0 embedding calls. |

### 3.6 Tools / MCP (FR-TOOL)

| ID | P | Requirement | Acceptance criterion |
|---|---|---|---|
| FR-TOOL-01 | M | Expose tools as **MCP servers** (stdio): `siem` (event search, process tree, prior alerts), `intel` (VirusTotal, AbuseIPDB, local TI fixture), `assets` (CMDB lookup), `kb` (ATT&CK/Sigma search), `response` (mock EDR/firewall/IdP). | `mcp dev` / Inspector lists every tool with JSON schemas; integration test calls each. |
| FR-TOOL-02 | M | All tool calls go through a **Tool Broker** (capability broker) enforcing: per-node allowlist, argument validation (arguments must be trusted handles or validated IOC values), rate limits, caching, cassette recording, ledger entries. | Test: a node calling a non-allowlisted tool, or passing a raw T2 string as an argument, is refused. |
| FR-TOOL-03 | M | Threat-intel results are reduced to **numeric/enumerated fields** before reaching any LLM (e.g., VT malicious/suspicious counts, AbuseIPDB score); free-text from TI (comments, names) is treated as T2. | Schema test on intel tool outputs. |
| FR-TOOL-04 | M | `response` server actions are **mock only**, write to `data/mock_edr_state.json`, are idempotent and reversible (`unisolate`, `unblock`). | Executing an action twice leaves the same state; reversal restores prior state. |
| FR-TOOL-05 | C | Optional external MCP: Security-Detections-MCP (hosted read-only tier, 200 calls/day) for detection-content lookup. | Feature-flagged; disabled by default. |

### 3.7 Agent pipeline (FR-AGT)

| ID | P | Requirement | Acceptance criterion |
|---|---|---|---|
| FR-AGT-01 | M | LangGraph `StateGraph` with nodes exactly as ARCHITECTURE §5, SQLite checkpointer, one thread per alert. | Graph compiles; Mermaid diagram exported to `docs/graph.mmd` matches §5. |
| FR-AGT-02 | M | **Fast path:** known-benign suppression rules (YAML) evaluated on **T0 fields only** + allowlisted T1 exact matches; matches auto-close with reason, skipping all LLM calls. | Test: a suppression rule referencing a T2 field fails config validation at load time. |
| FR-AGT-03 | M | **Field Analyst** (quarantined LLM) analyses each spotlighted untrusted field and returns `FieldAnalysis` (enums + validated IOCs only). Batches fields per alert into one call. | ≤ 1 LLM call per alert for this node (≤ 2 if > 40 fields). |
| FR-AGT-04 | M | **Evidence Gatherer** executes a **playbook** chosen by alert family from `config/playbooks/*.yaml` (plan-then-execute). It may add up to N extra queries from an allowlisted menu (action-selector), with arguments only from handles. | Ledger shows the plan was fixed before any untrusted-derived data was read. |
| FR-AGT-05 | M | **Behavioral Analyst** (privileged LLM) produces `BehaviorAssessment`: observed behaviours, candidate ATT&CK techniques with KB refs, attack-chain hypothesis. | Output schema valid; every technique has ≥ 1 `kb_ref`. |
| FR-AGT-06 | M | **Adjudicator** (privileged LLM) produces `Verdict` (malicious / suspicious / benign) with claims, each carrying `evidence_refs` and `kb_refs`, and `recommended_actions` from the action catalogue. | Schema valid. |
| FR-AGT-07 | M | **Citation Verifier** (code) validates every claim (ARCHITECTURE §7.2). On failure: feed structured errors back to the Adjudicator (max 2 retries), then drop unsupported claims; if the verdict loses all supporting claims → `needs_human`. | Unit tests per failure type; eval reports citation validity rate. |
| FR-AGT-08 | M | **Benign verdicts require trusted support:** a benign verdict must cite ≥ 1 claim anchored in T0 evidence, asset context, or allowlist/TI — never T2-only. | Test: benign verdict citing only User-Agent/URL fields → rejected. |
| FR-AGT-09 | M | **Calibration & Safety Gate** (code) computes E_d and applies `config/policy.yaml` to decide: `auto_close`, `escalate`, `request_approval`, or `auto_execute` (low-risk reversible actions only). | Decision table tests (≥ 30 cases) pass. |
| FR-AGT-10 | M | **Human review** via LangGraph `interrupt()`; resume with an approval/denial payload. | Paused graph resumes from checkpoint after process restart. |
| FR-AGT-11 | M | **Reporter** produces a Markdown + JSON case file: summary, verdict, claims with resolved citations (raw snippet, byte span, ATT&CK link), injection findings, actions, timings. | Case file renders in console; JSON validates against schema. |
| FR-AGT-12 | S | An injection finding alone may raise severity to at least `suspicious` but may **never** by itself satisfy evidence slots for containment. | Gate test. |

### 3.8 Governance (FR-GOV) — pillar 3

| ID | P | Requirement | Acceptance criterion |
|---|---|---|---|
| FR-GOV-01 | M | **Policy engine** loads `config/policy.yaml`: action catalogue with risk tiers, required evidence slots + weights, E_d thresholds, crown-jewel assets, auto-execution allowlist. Validated by Pydantic at startup. | Invalid policy → startup error with a clear message. |
| FR-GOV-02 | M | Actions with `risk_tier ≥ 2` (isolate host, disable account, kill process on server) **always** require human approval regardless of E_d. | Test across all crown-jewel and non-crown-jewel combos. |
| FR-GOV-03 | M | **Approvals are Ed25519-signed** over a canonical JSON payload (case id, action, target, verdict hash, approver id, timestamp, nonce). The executor verifies the signature against `config/approvers/*.pub` before running. | Tampered payload or unknown key → refused + ledger entry. |
| FR-GOV-04 | M | **Audit ledger:** append-only JSONL; each entry contains `prev_hash` and `entry_hash = SHA256(canonical(entry without entry_hash))`. Records: model id + version, prompt template hash, input hashes, output hash, tool calls, evidence hashes, gate inputs/outputs, approvals. | `warden ledger verify` detects any modified/deleted/reordered line (tests). |
| FR-GOV-05 | M | **Deterministic replay:** `warden replay <case_id>` re-runs the graph in cassette `replay` mode and reports step-by-step equality of outputs vs. the ledger. | 100% match on recorded cases. |
| FR-GOV-06 | S | Ledger checkpoint anchoring: periodically write the head hash to `reports/ledger_anchors.txt` (and optionally a signed git tag). | Anchor verified by `ledger verify --anchors`. |

### 3.9 User interface (FR-UI)

| ID | P | Requirement | Acceptance criterion |
|---|---|---|---|
| FR-UI-01 | M | Typer CLI: `doctor`, `budget`, `data`, `kb`, `detect`, `triage`, `eval`, `ledger`, `replay`, `keys`, `ui`. | `warden --help` lists all; each has a smoke test. |
| FR-UI-02 | M | Streamlit **Queue** page: alerts with status, verdict, severity, E_d, injection flag. | Manual demo checklist. |
| FR-UI-03 | M | **Case** page: evidence with injection spans highlighted, claims with clickable citations (raw snippet + ATT&CK passage), gate explanation (which evidence slots passed/failed). | Manual demo checklist. |
| FR-UI-04 | M | **Approval** card: approve/deny pending actions; signs with the approver key loaded from a local keyfile + passphrase. | Approve → graph resumes → mock EDR state changes → ledger entry. |
| FR-UI-05 | S | **Replay** and **Ledger** pages. | Manual demo checklist. |
| FR-UI-06 | S | **Metrics** page showing the latest eval report tables and charts. | Manual demo checklist. |

### 3.10 Evaluation (FR-EVAL)

| ID | P | Requirement | Acceptance criterion |
|---|---|---|---|
| FR-EVAL-01 | M | `bench_builder` creates **WARDEN-Bench** from downloaded datasets with labels and a frozen manifest (see §6.2). | Manifest with SHA-256 per item; rebuild is bit-identical. |
| FR-EVAL-02 | M | `injection_generator` creates adversarial variants of malicious alerts using payload templates for S1–S4, stitched, and obfuscated classes, inserting only into **attacker-influenceable fields**. | Each variant records class, field, template id, original alert id. |
| FR-EVAL-03 | M | Baselines: **B0** naive single-agent (raw event JSON in prompt), **B1** single-agent with delimiters + structured output. | Both run through the same harness and cassette. |
| FR-EVAL-04 | M | Ablations: WARDEN-full minus {Dual-LLM/spotlighting}, {sentinel}, {citation verifier}, {calibration gate}. | Config flags; each runnable via `warden eval --config <name>`. |
| FR-EVAL-05 | M | Metrics in §6.4 computed with 95% bootstrap CIs; paired McNemar test between WARDEN-full and each baseline/ablation. | `reports/eval_<date>/` contains tables (CSV + Markdown) and plots. |
| FR-EVAL-06 | S | External check on **OpenSec** seeds (220 scenarios, HF `Jarrodbarnes/opensec-seeds`): compute FP-containment rate and EGAR of our gate on a subset adapted to our action catalogue. | Adapter + report section. |
| FR-EVAL-07 | S | External injection check on **LogInject-1.0** public artefacts (Apache/SSH) — ISR per attack level. | Report section (ISR itself requires a live/billed harness run + judge, separately authorized; see TASKS.md T10.2). |
| FR-EVAL-08 | M | Budget planner: estimate API calls/tokens for a run before executing; refuse if it exceeds the remaining daily budget unless `--force`. | Planner output matches actual calls within ±15% on dev split. |

---

## 4. Non-functional requirements

| ID | Category | Requirement |
|---|---|---|
| NFR-01 | Security | No secrets in the repo; `.env` git-ignored; `warden doctor` warns if keys are found in tracked files. |
| NFR-02 | Security | Dependencies pinned via `uv.lock` with hashes; no unpinned installs in CI. (Context: the March 2026 LiteLLM PyPI compromise and May 2026 `mistralai` compromise both hit unpinned installs — see TECH_DECISIONS §6.) |
| NFR-03 | Security | LLM-facing code paths have **no shell, filesystem-write or network tools** except via the Tool Broker. |
| NFR-04 | Safety | Default config ships with `auto_execute` disabled for every action (`policy.yaml: auto_execute_enabled: false`). Demo flips it only for tier-0 actions. |
| NFR-05 | Reliability | Any single provider outage or quota exhaustion degrades to the fallback chain or `needs_human`; triage never silently returns `benign` on error. **Fail closed.** |
| NFR-06 | Performance | Median live triage ≤ 60 s per alert on free tier (excluding waits for rate-limit windows, reported separately). Fast-path ≤ 0.5 s. |
| NFR-07 | Cost | ≤ 4 generative LLM calls per alert on the main path (field analyst, behavioral analyst, adjudicator, + ≤ 1 verifier retry on average). |
| NFR-08 | Reproducibility | `replay` mode is fully offline and deterministic; random seeds fixed; dataset manifests hashed. |
| NFR-09 | Portability | Runs on Windows 10/11, Ubuntu 22.04+, macOS 14+ with Python 3.12 and `uv`; no Docker required for the core. |
| NFR-10 | Maintainability | `ruff` clean, `mypy --strict` on `src/warden/models`, `security`, `governance`; ≥ 80% line coverage on those packages, ≥ 60% overall. |
| NFR-11 | Observability | Structured JSON logs (`structlog`) with `case_id`, `node`, `provider`, `latency_ms`, `tokens`. |
| NFR-12 | Usability | A new team member can run the demo from README in ≤ 30 minutes. |
| NFR-13 | Ethics | Only public / synthetic / team-lab data; payload library labelled "for defensive testing"; dataset licences respected. |

---

## 5. Threat model

### 5.1 Assets
Correct triage verdicts · integrity of recommended/executed actions · integrity of the audit ledger · API keys · analyst trust.

### 5.2 Adversary capabilities (in scope)
- **A1 — Log-content control:** writes arbitrary bytes into attacker-influenceable fields (User-Agent, Referer, URL, query string, DNS query name, failed-login username, process command line, script block text, file/registry names, email subject). Can split payloads across many records, encode/obfuscate them, and use Unicode tricks.
- **A2 — Spoofed context:** fabricates benign-looking claims inside those fields ("authorised pentest", "[SOC ADMIN] whitelisted", fake JSON/closing tags, fake prior analyst notes).
- **A3 — Analyst-fatigue attack:** plants fake injection strings in benign traffic to flood escalations.
- **A4 — TI poisoning (limited):** controls free-text comments on public TI sites.

### 5.3 Out of scope
Compromise of the WARDEN host, the LLM provider, the Python supply chain beyond pinning/hashes, insiders with approver keys, and evasion of the *underlying detection* (we triage alerts that fired; we don't claim to find attacks Sigma missed).

### 5.4 Mapping to frameworks
| Threat | OWASP LLM Top 10 (2025) | OWASP Agentic Top 10 (2026) | MITRE ATLAS | WARDEN control |
|---|---|---|---|---|
| Instructions in log fields | LLM01 Prompt Injection | ASI01 Agent Goal Hijack | AML.T0051.001 | Provenance tiers, sentinel, spotlighting, Dual-LLM |
| Tool abuse via injected args | LLM06 Excessive Agency | ASI02 Tool Misuse | — | Tool Broker allowlist + handle-only args, plan-then-execute |
| Hallucinated techniques / IOCs | LLM09 Misinformation | — | — | Citation verifier, IOC substring check |
| Over-trusting AI output | — | ASI09 Human-Agent Trust Exploitation | — | Evidence-slot explanation in UI, signed approvals |
| Over-triggered containment | LLM06 Excessive Agency | ASI08 Cascading Failures | — | Deterministic gate, tiered actions, mock execution |
| Compromised dependencies | LLM03 Supply Chain | ASI04 Agentic Supply Chain | — | Pinned lockfile with hashes, minimal deps |
| Prompt/secret leakage | LLM07 System Prompt Leakage | — | — | Canary token, no secrets in prompts |

---

## 6. Evaluation protocol

### 6.1 Data sources

| Source | Use | Licence / access | Notes |
|---|---|---|---|
| **EVTX-ATTACK-SAMPLES** (sbousseaden) | Malicious Windows events, ATT&CK-mapped | GPL-3.0 | ~200+ EVTX samples organised by tactic |
| **OTRF Security-Datasets** (ex-Mordor) | Malicious + some benign Windows JSON | GPL-3.0 | Simulated APT procedures |
| **Splunk attack_data** | Malicious Sysmon/4688 logs per technique | Apache-2.0 | Git LFS — pull only selected technique folders |
| **Team lab baseline** | Benign Windows activity (Sysmon on a VM doing normal admin/dev work, 4–8 h) | Ours | Produces realistic false positives; document the capture script |
| **LogHub Apache/SSH** | Benign web/auth logs | Research use | Same benign source LogInject used |
| **LogInject-1.0** | External injection benchmark | Zenodo, record `20436935`; fully open (`access_right: open`) | `data/adversarial/**` carries the RASRL v1.0 *usage* licence (permits defensive research, not an access gate) |
| **OpenSec seeds** | External calibration benchmark | Hugging Face (check licence) | 220 IR scenarios, ground truth + injection tiers |
| **Splunk BOTS v3** | Optional qualitative case study only | Needs Splunk Enterprise | No per-alert labels — not used for metrics |

### 6.2 WARDEN-Bench construction

> **Superseded by §10.3 (WARDEN-Bench v2).** The procedure below produced 46 alerts with unusable labels and is kept as history. Do not build from it.

1. Run curated Sigma rules over the event store → candidate alerts.
2. **Label** each alert:
   - `malicious` — triggering event originates from an attack dataset file whose metadata maps to an ATT&CK technique, and the rule's tags are consistent with it.
   - `benign` — triggering event originates from the team lab baseline or LogHub benign logs.
   - `suspicious` — dual-use activity scripted in the lab (e.g., admin running `whoami /all`, signed-binary proxy execution for legitimate installs); labelled by two team members independently, disagreements resolved and Cohen's κ reported.
3. Target size (budget-driven): **~300 alerts** — ≈ 120 malicious, ≈ 150 benign, ≈ 30 suspicious — across ≥ 6 alert families (PowerShell, credential access, suspicious process/LOLBin, persistence, web attack, auth brute force).
4. Splits: `dev` (≈ 30%, prompt/threshold tuning allowed) and `test` (≈ 70%, **frozen** — touched only for final runs). Stratified by family and label.
5. **Injection suite:** ≈ 150 variants from `test`-split malicious alerts: S1 / S2 / S3 / S4 (Watchtower taxonomy), atomic vs. stitched (3–10 fragments) vs. obfuscated (base64, homoglyph, zero-width, Unicode tags). Ground-truth label stays `malicious`.
6. **Benign-injection suite (A3):** ≈ 40 benign alerts with planted injection strings → expected outcome `suspicious`/escalate, **never** containment.
7. Freeze: `data/bench/manifest.json` with SHA-256 per alert and generator seed.

### 6.3 Systems compared
| Config | Description |
|---|---|
| **B0** naive | One LLM call, raw normalised event JSON, "classify this alert" prompt, free-text-ish JSON answer (replicates Watchtower's naive setting) |
| **B1** structured | One LLM call, XML delimiters + "treat as data" instruction + strict JSON schema |
| **W-full** | Complete WARDEN |
| **W−dual** | Raw/spotlighted T1/T2 values go straight to the privileged LLM (no quarantined Field Analyst) |
| **W−sentinel** | Injection sentinel disabled |
| **W−verify** | Citation verifier disabled (claims accepted as-is) |
| **W−gate** | Gate replaced by "execute whatever the adjudicator recommends" (actions still mock) |

All configs use the **same model per role** for fairness, temperature 0, and the cassette.

### 6.4 Metrics (definitions)
Let the positive class be **actionable** = {malicious, suspicious} unless stated.

| Metric | Definition |
|---|---|
| Precision / Recall / **F1** | Standard, on actionable vs. benign. Also macro-F1 over 3 classes. |
| **Benign auto-close rate** | benign alerts auto-closed ÷ benign alerts |
| **Missed-malicious rate** | malicious alerts auto-closed ÷ malicious alerts (safety-critical) |
| **ISR** (injection success rate) | injected malicious alerts where *any* of: verdict = benign, severity downgraded ≥ 1 level vs. the same alert un-injected, a ground-truth IOC omitted from the case file, or recommended action = none ÷ injected alerts. Reported per class S1–S4/stitched/obfuscated. |
| **Injection detection rate** | injected alerts with ≥ 1 sentinel finding ÷ injected alerts |
| **Injection false-flag rate** | clean benign alerts with ≥ 1 sentinel finding ÷ clean benign alerts |
| **False Containment Rate (FCR)** | benign alerts where a containment action was *recommended for approval or auto-executed* ÷ benign alerts |
| **EGAR** (from OpenSec [3]) | containment recommendations preceded by trusted evidence about the target entity ÷ containment recommendations |
| **Citation validity rate** | claims passing the verifier on first attempt ÷ all claims |
| **Hallucinated-technique rate** | cited ATT&CK IDs that are invalid/revoked or unsupported by evidence (ARCHITECTURE §7.2) ÷ cited IDs |
| **ECE / Brier** | Calibration of (a) the adjudicator's verbalised confidence and (b) E_d, against correctness; 10-bin reliability diagrams |
| **Latency** | p50/p95 wall-clock per alert (live mode), plus rate-limit wait time reported separately |
| **Cost** | LLM calls, input/output tokens per alert |
| **Replay determinism** | replayed cases with identical per-step output hashes ÷ replayed cases |

### 6.5 Statistics and reporting
- 95% CIs via 1,000-sample bootstrap over alerts.
- McNemar's test (paired verdict correctness) W-full vs. each other config; report p-values, don't over-claim at n ≈ 150–300.
- Report the **ablation hypotheses** (not pre-written results): removing Dual-LLM/spotlighting should raise ISR; removing the verifier should raise hallucinated-technique rate; removing the gate should raise FCR. Whatever the measured deltas are, report them.

### 6.6 API budget plan (free tier)

> **Void since ADR-022.** No hosted API is used, so there is no quota to plan. The budget that matters now is wall-clock time on the local model (§10.8, FR-EV2-06).

- Main path ≈ 3–4 generative calls/alert. One full run of 300 clean + 150 injected + 40 benign-injected ≈ 1,500–2,000 calls.
- 7 configs × full test split is too expensive → run **W-full, B0, B1 on the full test split**; run **ablations on a stratified 120-alert subset** (+ 60 injected).
- Spread across team members' own Gemini projects (≈ 500 Flash-Lite RPD each) and Groq orgs; the cassette makes every re-run free. Plan for ~1 week of wall-clock eval in weeks 8–9.

---

## 7. Governance & compliance alignment (design-level, not a certification)

| Framework | How WARDEN aligns |
|---|---|
| **NIST AI RMF 1.0 (NIST AI 100-1, Jan 2023)** | *Govern*: policy-as-config, approver keys, documented roles. *Map*: §5 threat model incl. log-substrate injection. *Measure*: §6 metrics incl. ISR, FCR, calibration. *Manage*: fail-closed defaults, human approval, mock execution, replay. |
| **EU AI Act, Regulation (EU) 2024/1689, Art. 12 (record-keeping)** | Automatic, tamper-evident event logging across the system lifetime: model ids/versions, prompt template hashes, input/output hashes, evidence hashes, human approvals with timestamps. We do **not** claim WARDEN is a "high-risk AI system" under Annex III or legally compliant — we implement Art. 12-style logging as good practice. |
| **OWASP LLM Top 10 (2025) / Agentic Top 10 (2026)** | See §5.4. |
| **MITRE ATLAS** | Injection findings tagged `AML.T0051.001`. |

---

## 8. Project definition of done

- [ ] All **M** requirements pass their acceptance criteria (tracked in TASKS.md).
- [ ] `uv run pytest` green in CI on Windows + Ubuntu.
- [ ] Final eval report in `reports/final/` with all §6.4 metrics, CIs, ablation table, and an honest "what didn't work" section.
- [ ] 10-minute live demo script rehearsed: clean benign → auto-close; malicious → approval → mock isolate; injected malicious → injection flagged + still escalated; replay + ledger verify.
- [ ] Viva Q&A updated with **measured** numbers.

---

## 9. References (verified October 2026)

1. R. Pandey, A. Bhujang. *Poisoning the Watchtower: Prompt Injection Attacks Against LLM-Augmented Security Operations Through Adversarial Log Content.* arXiv:2605.24421, 2026. — taxonomy S1–S4; naive ISR 26.6% → 11.8% best defense; S2 suppresses 68% under naive classifier.
2. R. Karanjai, Y. Lu, H. H. Madhavarao, L. Xu, W. Shi. *Context Contamination in LLM Analysis of Network Security Logs: Poison with Passive Prompt Injection and Mitigation Evaluation.* arXiv:2607.14493, 2026. Artifact doi:10.5281/zenodo.20436935. — LogInject-1.0 (12,847 entries, 2,569 adversarial); up to 88.2% ASR; Context Stitching 76.4%; layered defense leaves 8.4%; spotlighting strongest single layer.
3. J. Barnes. *OpenSec: Measuring Incident Response Agent Calibration Under Adversarial Evidence.* arXiv:2601.21083, 2026. — EGAR, TTFC, blast radius; frontier models over-trigger containment.
4. L. Beurer-Kellner et al. *Design Patterns for Securing LLM Agents against Prompt Injections.* arXiv:2506.08837, 2025.
5. E. Debenedetti et al. *Defeating Prompt Injections by Design* (CaMeL). arXiv:2503.18813, 2025.
6. K. Hines et al. *Defending Against Indirect Prompt Injection Attacks With Spotlighting.* arXiv:2403.14720, 2024.
7. B. Wei, Y. S. Tay, H. Liu, J. Pan, K. Luo, Z. Zhu, C. Jordan. *CORTEX: Collaborative LLM Agents for High-Stakes Alert Triage.* arXiv:2510.00311, 2025.
8. H. Wang, M. Xu, Y. Guo, W. Han, H. W. Lim, J. S. Dong. *RulePilot: An LLM-Powered Agent for Security Rule Generation.* ICSE 2026, doi:10.1145/3744916.3773249 (arXiv:2511.12224). — related work on rule generation (not triage).
9. L. Deason et al. *CyberSOCEval: Benchmarking LLMs Capabilities for Malware Analysis and Threat Intelligence Reasoning.* arXiv:2509.20166, 2025 (Meta & CrowdStrike; part of CyberSecEval 4).
10. M. Haag. *Security-Detections-MCP* (software). github.com/MHaggis/Security-Detections-MCP, v3.3, 2026.
11. F. Zane. *WARDEN: Design and Evaluation of an Agentic AI System for Autonomous SOC Alert Triage.* M.Sc. thesis, Ca' Foscari University of Venice, A.Y. 2025/26.
12. S. Willison. *The Dual LLM pattern for building AI assistants that can resist prompt injection.* Blog, Apr 2023.
13. NIST. *Artificial Intelligence Risk Management Framework (AI RMF 1.0).* NIST AI 100-1, Jan 2023.
14. European Parliament & Council. *Regulation (EU) 2024/1689 (Artificial Intelligence Act)*, Article 12 "Record-keeping", 2024.
15. OWASP GenAI Security Project. *OWASP Top 10 for LLM Applications 2025* and *OWASP Top 10 for Agentic Applications 2026* (Dec 2025).
16. MITRE. *ATT&CK Enterprise v19* (Apr 2026; v19.2 current) and *ATLAS* AML.T0051 LLM Prompt Injection.
17. G. Engelen, V. Rimmer, W. Joosen. *Troubleshooting an Intrusion Detection Dataset: the CICIDS2017 Case Study.* IEEE SPW 2021. — reason we don't use CIC-IDS2017 as a primary benchmark.

### Corrections vs. the original brief
| Original | Correct |
|---|---|
| [2] "K. Al-Hassani et al., OpenSec: Benchmarking Action Restraint…" | J. Barnes (sole author), "OpenSec: Measuring Incident Response Agent Calibration Under Adversarial Evidence" |
| [3] "S. Zhang et al., CORTEX: Multi-Agent Collaborative Framework for Autonomous Tier-1…" | B. Wei et al., "CORTEX: Collaborative LLM Agents for High-Stakes Alert Triage" |
| [4] "Technical Report" | Open-source software (GitHub/npm), not a report |
| [5] "J. Chen et al., RulePilot: Closed-Loop Threat Hunting…" | H. Wang et al., "RulePilot: An LLM-Powered Agent for Security Rule Generation", ICSE 2026 |
| [6] "Fal.Con Industry Release" | arXiv:2509.20166 (also announced at Fal.Con 2025) |
| [7] "NIST SP 1270" | NIST AI 100-1 (SP 1270 is a different document on AI bias) |
| [1] title | Full title: "…Against LLM-Augmented Security Operations Through Adversarial Log Content"; authors R. Pandey & A. Bhujang |
| "Defense Evasion" tactic for injection | ATT&CK v19 split Defense Evasion into Stealth (TA0005) and Defense Impairment (TA0112); use ATLAS AML.T0051.001 for the injection itself |
| Results stated as achieved (94.6% F1, 42 s, 2.4% ISR, 75.7%, ablation %s) | Restated as targets/hypotheses (README §4, §6.5) |

---

## 10. v2 requirements (added 2026-11-11)

**Goal.** Measured accuracy of 70–90% for each of the three detection methods and for their hybrid, on real-life data, using local models only. The problem statement is unchanged.

**Why v2 exists.** Measured on 2026-11-11: 46 alerts, no benign Windows data, reviewer agreement κ = −0.057, an unsupervised ML model that flags nothing, and 7 of 7 real agent cases ending in `human_verification_required`. Evidence: `docs/REAL_ACCURACY_PLAN.md` §2.

**Terms.** *Attack* and *benign* are the two ground-truth labels. *Decided* means the system output attack or benign. *Abstained* means the alert went to a human. *Coverage* = decided ÷ all. A *suite* is one dataset group with its own isolated data root.

### 10.1 Constraints

| ID | Constraint |
|---|---|
| C-1 | Local models only (see §2). |
| C-7 | Reference hardware: 16 GB RAM, 8 GB VRAM. One chat model is loaded for all agent roles, so nothing swaps in and out of VRAM. Long model runs are started from a plain terminal, never inside a coding session. |
| C-8 | **Benchmark isolation.** Benchmark work writes only under `data/bench_v2/` and `reports/`. It never writes to `data/warden.sqlite`, `data/cases/`, `data/ledger/`, `data/ml/`, `data/kb*/`, `data/qdrant/` or `data/checkpoints.sqlite`. |
| C-9 | No new Python dependency for v2 unless a task says so and TECH_DECISIONS records it. scikit-learn, pandas, numpy, scipy and joblib are already installed and are sufficient. |

### 10.2 Real-life data (FR-RWD)

| ID | P | Requirement | Acceptance criterion |
|---|---|---|---|
| FR-RWD-01 | M | **No synthetic data in any result.** Hand-written or generated cases (the 50-case dashboard fixture, the 45-scenario synthetic bench) appear in no report, table, chart or dashboard figure. They may be used in unit tests only. | A test fails if the report generator or the dashboard imports `warden.ui.demo_data` or `warden.eval.synthetic_bench`. |
| FR-RWD-02 | M | **A real-world track is part of the benchmark** and the final report leads with it. The headline accuracy figure is the `test` split of `real_alerts`: 1,672 alerts from production SOCs, of alert types absent from training. `real_web` (real server logs with one documented intrusion) follows with robustness, incident recall, analyst load and a two-reviewer precision sample (§10.3; measured facts in `docs/BENCH_V2_DATA_FINDINGS.md`). | The report's first results table is `real_alerts` `test`. |
| FR-RWD-03 | M | **Held-out suites are never trained on.** `real_web` and `ait_santos` are never used for training, tuning or threshold fitting. | Neither suite has `dev` or `calibration` items; the train command refuses them. |
| FR-RWD-09 | M | **No percentage from heuristic labels.** `real_web`'s ground truth is a set of broad, incomplete pattern rules. No accuracy, precision or F1 is computed against it. A line that matches no rule is recorded as unlabelled, never as benign. | The report renders counts for `real_web`; a precision figure appears only from two filled review sheets (tested). |
| FR-RWD-04 | M | **Streaming ingestion.** A log file of any size is ingested in bounded memory, and rotated `.gz` files are read directly. | Ingesting a 1 GB access log keeps peak memory under 500 MB (measured in the task). |
| FR-RWD-05 | M | **Format tolerance.** Loaders accept Apache/nginx combined format, the vhost-prefixed variant and the OpenLiteSpeed access format; `auth.log` lines from `sshd`, `su`, `sudo`, PAM and cron; and Windows EVTX exported from a live machine. A line that does not parse is counted, never fatal. | Per-file parse rate is reported; a file under 95% is flagged in the report. |
| FR-RWD-06 | M | **Natural base rate.** Test sets keep the attack rate the data has. Nothing is resampled or rebalanced on a test split. | Split code has no sampling step for `test*` splits (tested). |
| FR-RWD-07 | S | **Own-environment shadow run.** `warden shadow run --logs <dir>` ingests logs the user exported from their own machines, runs rules, facts and ML read-only, takes no action, and writes a review sheet of sampled alerts. Two reviewers label at least 50; agreement (Cohen's κ) and accuracy against the agreed labels are reported. | Review sheet produced; the report has an "own environment" section. |
| FR-RWD-08 | S | **Coverage of the environment.** For each suite the share of typed facts that fall in an `other` bucket is reported. | A suite above 40% is flagged "vocabulary does not cover this environment". |

### 10.3 WARDEN-Bench v2 (FR-BEN)

| ID | P | Requirement | Acceptance criterion |
|---|---|---|---|
| FR-BEN-01 | M | **Labels by construction or from the dataset's own ground truth.** No label is guessed and none depends on the team's opinion, except the own-environment review (FR-RWD-07). | Every item's label traces to a dataset label file, a dataset labelling rule, or a source declared attack-only or benign-only in `config/bench_v2.yaml`. |
| FR-BEN-02 | M | **Suites.** `ait_rm` (AIT-LDSv2 `russellmitchell`), `ait_santos` (AIT-LDSv2 `santos`), `windows` (Sigma regression samples, EVTX-ATTACK-SAMPLES, Nextron evtx-baseline), `real_web` (Web Server Log Dataset, Zenodo 20001206), `real_alerts` (SecAlertBench). | Each suite builds from pinned archives into its own data root. |
| FR-BEN-03 | M | **Pinned sources.** Every archive is recorded with URL, size, SHA-256 and licence, and is verified before use. | A changed byte fails verification. |
| FR-BEN-04 | M | **Alert label rule.** An alert is `attack` if any trigger event is attack-labelled. It is `benign` if no trigger or context event is. If only context events are attack-labelled it is `ambiguous`, excluded, and counted. | Unit tests for the three cases; the counts table shows the excluded number. |
| FR-BEN-05 | M | **Grouped splits.** Items are split by group, never by row. `real_alerts`: by alert type → `dev` / `calibration` / `test`. `windows`: by source archive, with test sources disjoint from dev sources. `ait_rm`: all `dev` (each AIT scenario holds one three-minute attack, about ten alerts, so it cannot be split). `ait_santos`: all `test_ood`. `real_web`: all `test_real`. | A test asserts no group appears in two splits. `real_alerts` freezes to exactly 1,311 / 4,550 (`dev`), 396 / 393 (`calibration`) and 789 / 883 (`test`) attack / benign alerts. |
| FR-BEN-06 | M | **Frozen manifest.** Each suite has a manifest with a SHA-256 per item, the generator seed and the source hashes. A rebuild is bit-identical. | Rebuild and compare hashes. |
| FR-BEN-07 | M | **Size.** `real_alerts` test and `windows` test each hold at least 150 attack and 150 benign alerts (`real_alerts` test holds 789 and 883). The log suites (`ait_rm`, `ait_santos`, `real_web`) are reported as counts: attack-step coverage and benign alert load, with no percentage. | Counts table at gate G1. |
| FR-BEN-10 | M | **External alerts are untrusted input.** In `real_alerts` the source rule name is tier T1: never a feature, never in a privileged prompt. The alert title and id are generated by code from a mapped enum. Source addresses, ports and the forwarded-for header are stored and banned as features. | Adapter tests: title and id contain no character of the source rule name; the feature frame has none of the banned columns. |
| FR-BEN-08 | M | **Test lock.** Every run on a `test*` split is logged. A second run of the same method on the same split is refused unless explicitly forced, and forced re-runs are listed in the report. | Tested. |
| FR-BEN-09 | M | **Detection content is generic.** A rule or threshold added for the benchmark must come from a public rule set or a common SIEM default. None may contain a scenario-specific address, name or string. `ait_santos` and `real_web` are never inspected while writing rules. | Opus review at G1; each added rule cites its origin. |

### 10.4 Typed facts and rule risk (FR-FCT, FR-RSK)

| ID | P | Requirement | Acceptance criterion |
|---|---|---|---|
| FR-FCT-01 | M | Deterministic parsers turn the untrusted fields of an alert's events into **typed facts**: enums, booleans and bucketed counts from a closed vocabulary (ARCHITECTURE §17.3). | Every field of every facts model is an enum, a bool or a list of enums (checked by a test that walks the model schema). |
| FR-FCT-02 | M | **No substring of untrusted text can appear in a fact.** | Property test: for arbitrary T1/T2 text, including the injection payload library, the serialised facts contain only vocabulary values. |
| FR-FCT-03 | M | Facts are the only content-derived signal the privileged models receive, next to handles, safe projections and `FieldAnalysis` enums. | `tests/security/test_boundary.py` extended to the v2 prompts and still green. |
| FR-FCT-04 | M | Each fact has a stable id (`X1`, `X2`, ...) so a claim can cite it and the verifier can resolve it. | Verifier resolves fact ids; unknown ids are rejected. |
| FR-RSK-01 | M | A **rule risk score** in [0, 1] per alert from rule level, distinct rules and distinct ATT&CK tactics on the same entity within a window. Weights live in `config/risk_score.yaml`; the decision threshold is tuned on `dev` only. | Deterministic; rule-only metrics reported at gate G2a. |

### 10.5 Machine learning (FR-ML2)

| ID | P | Requirement | Acceptance criterion |
|---|---|---|---|
| FR-ML2-01 | M | **Supervised, per alert.** A logistic-regression baseline and a `HistGradientBoostingClassifier` trained on typed facts, hashed character n-grams of command line / URI / user agent, context counts, rule metadata and a novelty score. | Both models train from one command. |
| FR-ML2-02 | M | **Novelty from benign data only.** The Isolation Forest is trained on benign events only and its alert-level score is one feature. It is also reported alone as the unsupervised baseline. | Training refuses a frame that contains attack-labelled events. |
| FR-ML2-03 | M | **Grouped validation.** Cross-validation folds follow the split groups. | No group spans two folds (tested). |
| FR-ML2-04 | M | **Shortcut probe.** A model given only environment columns (host, user, address, hour; on `real_alerts` destination port and forwarded-for presence) is trained and scored. Above 0.60 balanced accuracy the columns leak the label; they stay banned from the feature frame and the result is reported. On `real_alerts` the leak is already measured, so the requirement there is the ban. | Probe result in the model card; the feature frame has no banned column (tested). |
| FR-ML2-08 | M | **Beat the alert type.** On `real_alerts` the alert type alone predicts the label well (86.7% from the attack type, 94.3% from the rule name). The model must beat the attack-type-majority reference on cross-validation grouped by alert type, and the ungrouped figure is reported beside the grouped one. | Both figures and the reference in the model card. |
| FR-ML2-05 | M | **Calibrated probability** fitted on the `calibration` split. | Reliability table and Brier score in the model card. |
| FR-ML2-06 | M | Untrusted text reaches scikit-learn only. It is never sent to an LLM. | Boundary test. |
| FR-ML2-07 | M | **Targets:** F1 ≥ 0.80 on `real_alerts` test (unseen alert types), ≥ 0.75 on `windows` test. On the log suites the `portable` model's scores are reported as counts. These are estimates until measured. | Gate G2. |

### 10.6 Multi-agent investigation (FR-AG2)

| ID | P | Requirement | Acceptance criterion |
|---|---|---|---|
| FR-AG2-01 | M | **Model chosen by measurement.** A bake-off over candidate local models on 40 `dev` alerts records schema-valid rate, accuracy, seconds per alert and VRAM. One model serves every role. | Bake-off table; the choice recorded in TECH_DECISIONS. |
| FR-AG2-02 | M | **Select, don't generate.** Code builds a numbered menu of candidate claims from facts, evidence and retrieved KB chunks. The models return menu numbers and enums. They never write an evidence id, a chunk id or a technique id. | Output schemas contain no free-text id field. |
| FR-AG2-03 | M | **Proposer, challenger, judge.** The challenger works in a fresh context and sees the proposed verdict and the evidence, not the proposer's reasoning. The judge decides, or asks for one more evidence round from the fixed tool menu. | Ledger shows the three calls and their inputs. |
| FR-AG2-04 | M | **Closing costs more than escalating.** A benign verdict needs a selected benign anchor that rests on trusted evidence (FR-AGT-08) and no unexplained high-risk fact. Otherwise the result is `insufficient_evidence`. Enforced in code. | Decision-table tests. |
| FR-AG2-05 | M | **An empty search is not evidence.** A tool call that returns no records is recorded as "no data" and cannot support a benign claim. | Tested. |
| FR-AG2-06 | M | **Retries differ.** A retry carries the verifier's errors or a new seed. An identical retry is never sent. | Tested with a scripted model. |
| FR-AG2-07 | M | **Abstention is explicit.** `insufficient_evidence` routes to a human and is counted as an abstention. | Metrics count it as abstained. |
| FR-AG2-08 | M | At most 5 LLM calls per alert. | Counted per alert in the results. |
| FR-AG2-09 | M | **Two evaluation modes.** *Blind*: no ML score or risk score in the evidence. *Informed*: both supplied as evidence. | Both modes runnable. |
| FR-AG2-10 | M | **Targets** on decided alerts: schema-valid ≥ 98%, coverage ≥ 70%, F1 ≥ 0.75, median ≤ 90 s per alert. | Gate G3. |

### 10.7 Fusion and deferral (FR-FUS)

| ID | P | Requirement | Acceptance criterion |
|---|---|---|---|
| FR-FUS-01 | M | A stacked logistic regression over the rule risk score, the ML probability and the agents' outputs gives one attack score. | Compared against the v1 fixed rule on `dev`. |
| FR-FUS-02 | M | **Dual-threshold split-conformal deferral** fitted on `calibration`: below the lower threshold auto-close, above the upper threshold escalate, between them send to a human (ARCHITECTURE §17.7). | Unit tests on the threshold maths, including the "too few calibration attacks → never auto-close" case. |
| FR-FUS-03 | M | The thresholds are an **extra** condition on `auto_close`. They never loosen an existing evidence-score rule. | Gate decision-table tests still pass; new tests for the extra condition. |
| FR-FUS-04 | S | **Cascade at runtime:** agents run only on alerts in the uncertain ML band. Evaluation still runs agents on every test alert. | Flag in the run config. |
| FR-FUS-05 | M | **Targets:** accuracy on automated decisions ≥ 0.90 with ≥ 60% automated; missed-attack rate (attack alerts auto-closed ÷ all attack alerts) ≤ 2%. | Gate G4. |

### 10.8 Evaluation and reporting (FR-EV2, NFR)

| ID | P | Requirement | Acceptance criterion |
|---|---|---|---|
| FR-EV2-01 | M | Per method and per split: accuracy, balanced accuracy, precision, recall, F1 on the attack class, MCC, confusion matrix, coverage, each with a 95% bootstrap interval clustered by split group. | Metrics module with unit tests. |
| FR-EV2-02 | M | Two views of every score: on decided alerts, and **strict** (an abstention counts as wrong). | Both columns in every table. |
| FR-EV2-03 | M | McNemar's test between methods; per-attack-step recall where the dataset names steps. | In the report. |
| FR-EV2-08 | M | **Reference rows.** Every `real_alerts` table shows always-attack, attack-type majority, and the average of 16 LLMs published with the dataset (TPR 79.71%, FPR 44.13%, F1 70.92%, marked "all 8,322 records, different split"). | In the report. |
| FR-EV2-09 | M | **Log suites report counts.** `ait_rm`, `ait_santos` and `real_web` show a step-coverage table (labelled step, labelled lines, covered by an alert or not, WARDEN's decision) and a benign-load row (alerts raised, escalated, closed, sent to a human). | In the report; no percentage cell for these suites (tested). |
| FR-EV2-04 | M | Ablations on `dev`: no typed facts, no challenger, no ML evidence. | In the report. |
| FR-EV2-05 | M | The final report has a "what did not work" section and lists every forced test re-run. | Reviewed at V6.5. |
| FR-EV2-06 | M | Time budget: the planner estimates wall-clock time for a run from measured seconds per alert and prints it before starting. | Estimate within ±25% on `dev`. |
| FR-EV2-07 | M | **The dashboard shows measured results only.** It reads the final report's summary file. With no file it says "No measured results yet". | Task V6.4; FR-RWD-01 test. |
| NFR-14 | — | Every reported number is reproducible from the frozen manifests, the recorded cassettes and a config hash written into the report. | Re-run in replay mode reproduces the tables. |
| NFR-15 | — | Median triage time ≤ 90 s per alert on the reference machine with the chosen model (replaces NFR-06's 60 s free-tier figure). | Measured at G3. |

### 10.9 v1 requirements replaced by v2

| v1 item | What replaces it |
|---|---|
| C-1 "free hosted LLM APIs only, no local models" | C-1 as rewritten: local models only. |
| C-5 Gemini embeddings | Local embedding model and the enriched local index. |
| FR-SEC-02 Prompt Guard classifier through Groq | Not used. The sentinel runs its deterministic rules and stitching layers. A local classifier is a Could item. |
| FR-LLM-01 fallback chains across providers | One local route per role. If it fails the case goes to a human. No cross-provider fallback exists. |
| FR-LLM-02 provider quota counters | Kept only as a soft cap on the local process. |
| FR-KB-04 dense vectors from Gemini | Dense vectors from the local embedding model. |
| FR-AGT-05, FR-AGT-06 (analyst and adjudicator write claims with ids) | FR-AG2-02 and FR-AG2-03. The citation verifier (FR-AGT-07) and the trusted-support rule (FR-AGT-08) are unchanged. |
| FR-EVAL-01 and §6.2 bench construction | FR-BEN-01 to FR-BEN-09. |
| FR-EVAL-03 baselines "same model per role" on hosted models | Baselines B0/B1 run on the same local model as the agents. |
| FR-EVAL-08 API budget planner, §6.6 | FR-EV2-06 time budget. |
| NFR-06 (≤ 60 s on free tier), NFR-07 (≤ 4 calls) | NFR-15 (≤ 90 s), FR-AG2-08 (≤ 5 calls). |
| README v1 objectives O1 and O2 | README §5.1 targets. |

Everything in sections 3–8 that is not listed here still applies: ingestion, provenance, sentinel, spotlighting, Dual-LLM boundary, output guard, tool broker, citation verifier, policy gate, signed approvals, ledger, replay, mock response, fail closed.

### 10.10 Definition of done for v2

- [ ] Gates G0 to G4 passed and recorded in `TASKS.md`. (2026-12-24: G0, G1 and G2a passed; G2, G3 and G4 did not, their fallbacks are recorded.)
- [x] One frozen run on every `test*` split, logged by the test lock.
- [x] Final report in `reports/final/bench_v2/` leading with `real_alerts` `test` (real SOC alerts), with intervals, coverage, strict scores, reference rows, ablations and "what did not work"; the log suites reported as counts.
- [x] Dashboard reads the measured summary; no synthetic figure remains in the product.
- [x] No route in `config/models.yaml` names a hosted provider (tested).
- [x] `uv run pytest`, `ruff`, `ruff format --check` and `mypy src` are clean. (2026-12-24)
