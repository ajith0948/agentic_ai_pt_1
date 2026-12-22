# IMPLEMENTATION_PLAN — WARDEN

This file explains **sequence, gates, who does what, and risk**. Task-level detail (files, interfaces, tests, acceptance checks) lives in `TASKS.md`.

- **Part 1 is the active plan: v2** (2026-11-11). Goal: measured accuracy of 70–90% for the rule, ML and multi-agent methods and their hybrid, on real-life data, with local models only.
- **Part 2 is the v1 plan**, kept as history. v1 is built.

A reference of the form "IMPLEMENTATION_PLAN §1.x" means Part 1.

---

# Part 1 — v2 plan (active)

## 1.1 Strategy

1. **Benchmark first.** Nothing can be improved until it can be measured. Phase V1 builds a benchmark whose labels come from the datasets themselves. **The data is already on disk and has been inspected** (`docs/BENCH_V2_DATA_FINDINGS.md`, 2026-11-11). What it showed set the roles: the 8,322 real SOC alerts of `real_alerts` are the primary suite, where models are trained, calibrated and tested on alert types they never saw; `windows` gives endpoint accuracy; the real server logs of `real_web` and the AIT testbed logs exercise the whole path from raw log to decision and are reported as counts, because their labels (pattern rules, and one three-minute attack episode per scenario) cannot support a percentage.
2. **One evidence layer feeds all three methods.** Deterministic typed facts (Phase V2) give the ML model its features and give the agents real signal without any raw untrusted text.
3. **ML carries the discrimination; agents explain and handle the uncertain cases; code decides.** Published work shows supervised ML is the cheapest route to 85% or better, and that small local models fail when asked to write freely but work when asked to choose.
4. **Gates use `dev` and `calibration` data only.** Every `test*` split is opened once, in Phase V6, under a test lock.
5. **Nothing loosens a security control.** A missed target is fixed by a better method, never by relaxing fail-closed behaviour or counting an abstention as correct.

## 1.2 Phases and gates

Durations are rough working-day estimates for one person driving AI sessions.

| Phase | Name | Tasks | Lead model | Days | Gate |
|---|---|---|---|---|---|
| V0 | Local-only and a clean base | V0.1–V0.4 | Sonnet | 1 | **G0** |
| V1 | WARDEN-Bench v2, real-life data first | V1.1–V1.9 | Opus designs, Sonnet builds | 6 | **G1** |
| V2 | Typed facts, metrics, rule risk score | V2.1–V2.6 | Opus spec and security tests, Sonnet builds | 4 | **G2a** |
| V3 | Supervised ML | V3.1–V3.5 | Sonnet builds, Opus reviews leakage | 3 | **G2** |
| V4 | Multi-agent v2 | V4.1–V4.8 | Opus | 6 | **G3** |
| V5 | Fusion and deferral | V5.1–V5.4 | Opus | 3 | **G4** |
| V6 | Frozen test run, report, measured dashboard | V6.1–V6.6 | Sonnet runs, Opus writes | 3 | Definition of done (REQUIREMENTS §10.10) |
| V7 | Optional: fine-tune, injection re-run, GUIDE check, dependency cleanup | V7.1–V7.4 | — | — | — |

V3 and V4.1–V4.5 can run in parallel once G2a has passed. Everything else is sequential.

| Gate | Passes when | If it fails |
|---|---|---|
| **G0** | No route names a hosted provider (test). Full suite, ruff, format and mypy are clean. Candidate models are pulled and each returns schema-valid JSON on a one-alert smoke prompt. `docs/machine_baseline.md` is filled. | Fix before anything else. |
| **G1** | Every suite builds from pinned archives into its own root, and the measured numbers in `docs/BENCH_V2_DATA_FINDINGS.md` are reproduced. **`real_alerts`:** 8,322 alerts; `dev` 1,311 attack and 4,550 benign; `calibration` 396 and 393; `test` 789 and 883. **`ait_rm` and `ait_santos`:** access-log lines 103,337 and 210,121; labelled access events 7,695 and 7,794; at least 150 benign alerts on `ait_rm`; a step-coverage table for `ait_rm` (a step no generic rule covers is recorded as a miss). **`windows`:** test split has ≥ 150 attack and ≥ 150 benign alerts. **`real_web`:** parse rate ≥ 99.9% on access logs; labelled-line counts within 1% of the findings table. Everywhere: parse rate ≥ 95% per file or the file is flagged; the hand check in V1.9 has zero errors; manifests frozen. | `real_alerts` counts differ → the hash rule or group key is wrong; fix it. Too few benign alerts on `ait_rm` → import the published Wazuh alerts of the AIT Alert Data Set for the same scenario. Too few on `windows` → add an own-machine Sysmon capture as a benign source; if still short, report `windows` as a secondary suite. |
| **G2a** | Facts security tests green. Rule-only metrics on `dev` recorded for `windows`; rule step-coverage and benign-alert count recorded for `ait_rm`. `other` share per suite reported, including the share of `real_alerts` alerts with no payload class, by label. | An `other` share above 40% → extend the vocabulary before V3. |
| **G2** | Cross-validation on `dev`, grouped: F1 ≥ 0.80 on `real_alerts` (grouped by alert type) **and** at least 0.05 above the attack-type-majority reference; ≥ 0.75 on `windows` (leave-source-out). The ungrouped `real_alerts` number is recorded beside it. Shortcut probe ≤ 0.60 on `windows`. On `real_alerts` the probe on destination port and forwarded-for presence is expected to exceed 0.60 (the findings measured that leak); the gate there is that neither is a feature and the model card says so. Calibration table written. | Do error analysis on `dev` before adding model complexity. Check the field mapping and feature leakage first. |
| **G3** | On 200 `real_alerts` dev alerts and 100 `windows` dev alerts: schema-valid ≥ 98%, coverage ≥ 70%, F1 on decided ≥ 0.75, median ≤ 90 s per alert. For reference, the dataset's paper reports an average F1 of 0.71 for 16 LLMs given the raw alert. Boundary and injection tests no worse than before. The `ait_rm` rehearsal completes without an unhandled error. | In order: (1) drop to proposer + judge; (2) use the next model from the bake-off; (3) task V7.1, a LoRA fine-tune of a 4B model on `dev` cases. A hosted model is not an option (ADR-022). The hybrid still works with a weak agent, so V5 may proceed with the measured numbers. |
| **G4** | On `real_alerts` and on `windows`, cross-fitted on `dev` + `calibration`: accuracy on automated decisions ≥ 0.90 with ≥ 60% automated; missed-attack rate ≤ 2%. (`real_alerts` has 396 calibration attacks, well above the 49 the lower threshold needs.) | Report the trade-off curve and pick the operating point that keeps the missed-attack bound; lower automation is acceptable, a higher miss rate is not. |

## 1.3 Which model does what, and why

Three Claude models build this project. Each task in `TASKS.md` Part V has a **Model** line; that line is binding.

| Model | Gets | Why |
|---|---|---|
| **Opus 5.5** (`claude-opus-5-5`, `/model opus`) | Benchmark and label design. Leakage review. Every 🛡 task (security or governance code and its tests). Prompts, checklists and agent schemas. Conformal maths and gate integration. Model choice from the bake-off. Every gate review. The final analysis. | These are the places where a subtle mistake is invisible and costs the whole result: a leaked label, a boundary hole, a prompt a small model cannot follow, a threshold that is off by one. |
| **Sonnet 5.5** (`claude-sonnet-5-5`, `/model sonnet`) | Everything with a written interface and tests: loaders, parsers, feature frames, training code, runners, CLI commands, report generation, UI. | The task text already carries the design. Sonnet is fast and reliable at building to a spec. |
| **Haiku 5.5** (`claude-haiku-5-5`, `/model haiku`) | Mechanical steps: run a command and record its output, fill a table, sync a doc, fix lint. | No design decision is involved, so the cheapest model is the right one. |

Rules:
- Haiku never edits a file under `security/`, `governance/`, `agents/` or `fusion/`.
- If Sonnet finds a task's spec ambiguous, or believes a test in a 🛡 task is wrong, it stops and the question goes to an Opus session. It does not improvise.
- Opus reviews the diff at every gate before the gate is ticked.

## 1.4 Session protocol (every AI session follows this)

1. **Read** `CLAUDE.md`, `README.md` §0, the task in `TASKS.md` Part V, and the ARCHITECTURE §17 subsection and REQUIREMENTS ids the task names. Nothing else is required reading.
2. **Check the model.** If the session model is not the task's **Model**, stop and ask the user to switch.
3. **Check Depends.** Every task listed there must be ticked.
4. **Tests first** for 🛡 tasks: write the listed tests, run them, see them fail, then implement.
5. **Touch only the task's files** (FILE_STRUCTURE §B). A needed extra file is added to §B in the same change.
6. **Run "Done when".** Put the command and a one-line result in the task's status note, then tick the box. Never tick a box whose check did not pass.
7. **Sync docs.** Flip the row in ARCHITECTURE §17.0 and correct any v1 text the change made untrue.
8. **Hard limits.** No hosted LLM API. No write outside `data/bench_v2/`, `data/shadow/` and `reports/` for benchmark work. No run on a `test*` split before V6.2. No commit or push unless the user asks. No new dependency unless the task says so.
9. **Long local-model jobs are run by the user.** Steps marked **USER RUNS** print a command. The user runs it in a plain terminal with other applications closed; the session then reads the output files. Do not start such a job inside the session: the session kills background jobs when memory is low.
10. **When a gate fails**, stop. Record the numbers, follow the fallback in §1.2, and do not loosen a check to pass.

## 1.5 Critical path

```
V0.1 → V1.1 → V1.2 → V1.3 → V1.4 → V1.5 → V1.9 (G1)
     → V2.1 → V2.2/V2.3 → V2.4 → V2.5 → V2.6 (G2a)
     → V3.1 → V3.2 → V3.3 → V3.4 (G2)
     → V4.3 → V4.4 → V4.5 → V4.6 → V4.7 → V4.8 (G3)
     → V5.1 → V5.2 → V5.3 → V5.4 (G4) → V6.1 → V6.2 → V6.3 → V6.4 → V6.5
```

Off the critical path: V1.6 (Windows suite), V1.7 (real-world suites) and V1.8 (shadow run) must finish before V1.9; V4.1–V4.2 (bake-off) must finish before V4.6.

## 1.6 Machine and disk routine

Reference machine: Ryzen 9 9955HX, 16 GB RAM, RTX 5070 Laptop with 8 GB VRAM. Measured 2026-11-11: about 0.7 GB RAM free with normal applications open; D: 18 GB free after the dataset downloads; C: 26 GB free.

- Before any local-model run: close browsers and other heavy applications; aim for 6 GB free RAM.
- One chat model for every agent role, so nothing is reloaded between calls.
- Ollama stores models on C: by default. Pull at most two candidates at a time (each is 3–7 GB), or set `OLLAMA_MODELS` to a folder on D: after the AIT archives have been removed.
- Extract only the archive members `config/bench_v2.yaml` lists.
- A full agent run on about 300 alerts at 60–90 s each takes 5–8 hours. Run it overnight; runs resume where they stopped.

## 1.7 Risk register (v2)

| # | Risk | Effect | Mitigation | Owner |
|---|---|---|---|---|
| V-R1 | A model trained on single-request SOC alerts (`real_alerts`) does not transfer to alerts built from raw logs, which group many requests | Weak ML signal on `ait_*` and `real_web` | The `portable` variant uses only access-log fields; the transfer is measured on `ait_rm` first (V3.4) and reported as counts. The rule risk score and the agents do not depend on it. | Opus |
| V-R2 | `real_web` labels are broad, noisy, incomplete pattern rules (measured: two thirds of organisation Y's lines are labelled; real exploit attempts are not) | Any percentage against them would be meaningless | No accuracy is computed against them. The suite reports robustness, step coverage, analyst load and a two-reviewer precision sample. `real_alerts` carries the headline. | Opus |
| V-R11 | On `real_alerts` the alert type alone predicts the label 94.3% of the time, and destination port and the forwarded-for header leak it | A model looks excellent by memorising | Split by alert type; ban those columns; require the model to beat the attack-type-majority reference; report the ungrouped number separately. | Opus |
| V-R12 | Each AIT scenario holds one three-minute attack, about ten alerts | No statistics possible on the testbed suites | Used for tuning and step coverage only, as counts. Stated in the report. | Opus |
| V-R13 | The headline suite is web-facing only (IDS, IPS and WAF alerts on HTTP) | The headline does not speak for endpoint triage | `windows` reports endpoint accuracy separately; the report never merges the two. | Opus |
| V-R3 | Environment shortcuts on `windows` (attack and benign from different machines) | Inflated ML accuracy | Banned columns, leave-source-out splits, shortcut probe. | Opus |
| V-R4 | Sigma regression samples flatter rule recall | Inflated rule numbers | Rule recall from EVTX-ATTACK-SAMPLES only. | Opus |
| V-R5 | 16 GB RAM, 8 GB VRAM | Killed runs, slow agents | §1.6 routine; cascade mode; resumable runs. | User |
| V-R6 | The chosen local model is unreliable | Agents miss G3 | Bake-off, constrained outputs, G3 fallbacks. | Opus |
| V-R7 | One run of a local model is noisy | Unstable agent numbers | Fixed seeds, cassette, intervals, a repeat on a subset. | Sonnet |
| V-R8 | Tuning on test | Invalid result | Test lock; all tuning on `dev` and `calibration`. | All |
| V-R9 | Dataset licences | Redistribution limits | Download by script, never commit data; SecAlertBench used locally only until its authors state a licence. | All |
| V-R10 | Disk fills up | Failed extraction | §1.6; delete AIT archives after freezing. | User |

## 1.8 What "good" looks like at the end

- A results table that **leads with real-life data**: the 1,672 real SOC test alerts first, with intervals, coverage and strict scores for each method and the reference rows beside them; then Windows; then the real server logs and the testbed as counts of attack steps caught and false alerts raised.
- A dashboard that shows only those measured numbers.
- An honest section on what did not work.
- Every number traceable to a frozen manifest, a config hash and a recorded run.

---

# Part 2 — v1 plan (historical)

Step-by-step build order for a 2–4 person team over 8–10 weeks. v1 is built; the open v1 items and what happened to them are listed at the top of `TASKS.md`. The free-tier quota planning below no longer applies (ADR-022).

---

## 1. Strategy in five sentences

1. **Deterministic core first:** ingestion, provenance, sentinel, ledger, policy and verifier are plain code with heavy tests — they are the project's actual security guarantees and cost zero API quota.
2. **Walking skeleton by end of week 3:** the full LangGraph runs end-to-end on a fixture alert with *stub* LLM nodes, producing a case file and ledger entries; every later task replaces a stub with the real thing.
3. **Record everything from the first live call:** the cassette is built in Phase 3 so that every later test, demo and eval can replay without spending quota.
4. **Benchmark is built in parallel**, starting week 2, by the data owner — the eval set is the longest-lead item and must be frozen before any tuning on `test`.
5. **Freeze features at the end of week 8**; weeks 9–10 are for evaluation, report and demo only.

---

## 2. Phases

| Phase | Name | Weeks (10-wk plan) | Depends on | Exit criterion |
|---|---|---|---|---|
| 0 | Setup & contracts | W1 | — | `uv sync --locked` + CI green; all Pydantic models compile; `warden doctor` reports keys + models |
| 1 | Data & detection | W1–W2 | 0 | Fixture + downloaded datasets ingest; ≥ 40 Sigma rules produce alerts; `logs` table populated |
| 2 | Security & governance core | W2–W3 | 0 (1 for fixtures) | Sentinel, spotlight, safe projection, output guard, ledger, approvals, policy, E_d all green incl. `tests/security/` |
| 3 | LLM layer | W3 | 0 | Router with fallbacks, budget, cassette record/replay working against real Gemini + Groq |
| — | **Milestone M1: walking skeleton** | **end W3** | 1, 2, 3 | Graph with stub nodes triages a fixture alert end-to-end → case file + valid ledger |
| 4 | Knowledge base | W4 | 3 | ATT&CK v19.2 + Sigma + ATLAS indexed; Recall@5 ≥ 0.8 on 50 queries; rebuild = 0 API calls |
| 5 | MCP tools & broker | W4–W5 | 1, 2 | 5 MCP servers callable over stdio; broker enforces allowlist + handle-only args |
| 6 | Graph I: sanitizer & evidence | W5 | 2, 3, 5 | Real `sentinel`, `fast_path`, `field_analyst`, `planner`, `evidence_gatherer` |
| 7 | Graph II: reasoning, verification, gate, HITL | W6 | 4, 6 | Real `behavioral_analyst`, `adjudicator`, `citation_verifier`, `gate`, `human_review`, `execute`, `report` |
| — | **Milestone M2: full pipeline** | **end W6** | 1–7 | 20 `dev` alerts triaged live and recorded; boundary + replay tests green |
| 8 | UI & replay | W7 | 7 | Streamlit Queue/Case/Approvals/Replay/Ledger pages; approve → mock action → ledger |
| 9 | Evaluation | W2–W9 (parallel track) | 1 (bench), 7 (runs) | Bench frozen (W5); baselines + W-full on `test`; ablations on subset; report generated |
| — | **Milestone M3: feature freeze** | **end W8** | 1–8 | No new features; only bug fixes, eval, docs |
| 10 | External benchmarks (Should) | W8–W9 | 9 | OpenSec + LogInject sections in report (if time/access) |
| 11 | Stretch adapters (Could) | only if ahead | 1 | Splunk/Wazuh adapters, Hayabusa import |
| 12 | Report, demo, viva | W9–W10 | 9 | Final report, rehearsed demo, viva Q&A with measured numbers |
| — | **Milestone M4: submission** | **end W10** | all | Definition of done (REQUIREMENTS §8) |

### 2.1 Eight-week compressed plan
Same order, merge phases: W1 = 0 + 1 start · W2 = 1 + 2 · W3 = 2 + 3 + **M1** · W4 = 4 + 5 · W5 = 6 + 7 · W6 = 7 + 8 + **M2/M3** · W7 = 9 runs · W8 = 12. Cut: all *Should* items except FR-UI-05 replay page; ablations limited to W−dual and W−gate; OpenSec/LogInject sections dropped.

---

## 3. Critical path

```
T0.* → T1.4/T1.5 (provenance, handles) → T2.3 (sentinel) → T2.4 (spotlight/projection)
     → T3.3/T3.4 (cassette, router) → T6.2 (privileged view) → T6.4 (field analyst)
     → T7.3 (adjudicator) → T7.4 (verifier) → T7.5 (gate) → T7.8 (graph) → T9.4 (harness runs)
```
Bench construction (T9.1–T9.2) is a **parallel** critical chain: T1.1 → lab capture → T1.7/T1.8 → T9.1 → T9.2 → freeze by **end of W5**.

---

## 4. Team allocation

### 4 people
| Role | Owns | Phases |
|---|---|---|
| **P1 Data & Benchmark lead** | datasets, lab baseline capture, ingestion, detection, labelling, bench, injection generator | 1, 9.1–9.2, 10 |
| **P2 Security & Governance lead** | sentinel, spotlight, projection, output guard, ledger, approvals, policy, E_d, verifier, broker validation, all `tests/security` | 2, 5.2–5.3, 7.4–7.5 |
| **P3 Agents & LLM lead** | router, cassette, budget, prompts, all graph nodes, graph assembly, baselines | 3, 6, 7, 9.3 |
| **P4 Knowledge, Tools & UI lead** | KB/RAG, MCP servers, intel clients, Streamlit, metrics/report generation | 4, 5, 8, 9.5–9.6 |

### 3 people
P1 as above (+ KB, Phase 4) · P2 as above (+ MCP servers, Phase 5) · P3 as above (+ UI, Phase 8; metrics/report).

### 2 people
**A:** Phases 1, 4, 5, 9 (data, KB, tools, eval) · **B:** Phases 2, 3, 6, 7, 8 (security, LLM, agents, UI). Pair on T7.4–T7.5 and on the final report.

**Everyone:** creates their own Gemini project + Groq org on day 1 (quota pooling for eval week), reviews at least one PR from each other owner, and can run the demo.

---

## 5. Weekly milestones (10-week plan)

| Week | Must be true by Friday |
|---|---|
| W1 | Repo, CI, lockfile, models, settings, `doctor`; all API keys work; quota snapshot recorded; datasets downloader works; LogInject access requested; Sysmon lab VM set up |
| W2 | All loaders + provenance + handles + event store; Sigma runner producing alerts on fixtures and downloaded data; lab baseline captured (≥ 4 h); injection rules + spotlight drafted with tests |
| W3 | Sentinel (rules+classifier+stitching), ledger, approvals, policy, E_d, output guard; router + cassette + budget; **M1 walking skeleton** |
| W4 | KB built + retrieval eval; MCP servers `siem`, `assets`, `kb`; intel clients with cassette; draft labels for bench |
| W5 | Broker policy enforced; `response` mock server; real sanitizer + evidence nodes; **WARDEN-Bench + injection suite frozen** |
| W6 | Behavioral analyst, adjudicator, verifier, gate, HITL, executor, reporter; **M2: 20 dev alerts live + recorded** |
| W7 | Streamlit console complete; replay + ledger pages; baselines B0/B1 implemented; budget planner |
| W8 | Dev-split tuning done (thresholds, prompts) → **freeze**; start recording `test` runs for W-full/B0/B1 across team quotas; **M3** |
| W9 | All `test` runs + ablation subset done; metrics + CIs + McNemar; OpenSec/LogInject sections if possible; draft report |
| W10 | Final report, demo rehearsal ×2, viva Q&A with measured numbers, tag `v1.0` |

---

## 6. Working agreement (humans and Claude Code)

1. **One task = one branch = one PR**, titled with the task id (`T2.3 feat(security): injection sentinel`).
2. **Tests first for security/governance code** (sentinel, spotlight, projection, output guard, ledger, approvals, policy, E_d, verifier, broker validation). Write the failing test, then the code.
3. **No network in default test runs.** Live tests are marked `@pytest.mark.live` and run manually.
4. **Never tune on `test`.** Thresholds and prompts are tuned on `dev` only; `test` runs happen after freeze and are recorded once.
5. **Every LLM-facing change bumps the prompt `version`** in front-matter; eval reports list prompt hashes.
6. **Keep docs in sync:** if a data contract or algorithm changes, update ARCHITECTURE.md in the same PR.
7. **Definition of done per task:** acceptance check in TASKS.md passes locally and in CI; `ruff` + `mypy` clean; ledger entries produced where relevant.
8. **Quota discipline:** run live calls in `record` mode; check `warden budget` before long runs; share cassettes (they contain only public/synthetic data) via a team drive, not git (except small test fixtures).

---

## 7. Risk register

| # | Risk | Likelihood | Impact | Mitigation | Owner |
|---|---|---|---|---|---|
| R1 | Free-tier quotas reduced or models renamed | Medium | High | Fallback chains; cassette from day 1; record dev/test early; `doctor` | P3 |
| R2 | Structured output unreliable on some free models | Medium | Medium | Schema-first prompts, `json_schema` → `function_calling` fallback, output guard retries, pick models by measured schema-validity on dev | P3 |
| R3 | Benign baseline unrealistic → inflated benign auto-close | Medium | High | Script realistic admin/dev activity, include dual-use `suspicious` cases, report per-family results | P1 |
| R4 | Too few labelled alerts → wide CIs | Medium | Medium | Prioritise injection & restraint metrics (large effects); report CIs; don't over-claim | P1/P4 |
| R5 | Dual-LLM boundary loses information → lower F1 | Medium | Medium | Safe projections, richer BehaviorTag vocab (via code review), measure W−dual trade-off explicitly — a finding either way | P2/P3 |
| R6 | Verifier too strict → many `needs_human` | Medium | Medium | Track per-error-code rates on dev; fix prompts before loosening rules | P2 |
| R7 | MCP stdio quirks on Windows | Low | Medium | Integration test on Windows CI runner; broker keeps sessions alive; fallback direct-call mode behind the same interface for tests | P4 |
| R8 | Lab capture/VM time sink | Medium | Medium | Timebox to 1 day; use a pinned Sysmon config; fall back to Security-Datasets benign samples | P1 |
| R9 | Team member unavailable | Medium | High | Bus-factor ≥ 2 per area via reviews; TASKS.md is self-contained | All |
| R10 | Scope creep (Splunk, Wazuh, fancy UI) | High | Medium | Could items only after M3 and only if ahead | All |
| R11 | Name collision ("WARDEN" thesis) raised by examiners | Medium | Low | Cite it; decide name by W2 | All |
| R12 | LogInject adversarial subset not granted | Medium | Low | Own generator covers atomic/stitched/obfuscated | P1 |

---

## 8. Day-1 checklist (everyone)

- [ ] Install Python 3.12 and `uv`; clone repo; `uv sync`.
- [ ] Create **Google AI Studio** API key in your own Google Cloud project; open the Rate Limit page; screenshot your free-tier numbers into `docs/quota_snapshot.md`.
- [ ] Create a **Groq** account/org and key; note the free-plan table.
- [ ] Create **VirusTotal** and **AbuseIPDB** free accounts and keys.
- [ ] (Optional) OpenRouter account.
- [ ] Copy `.env.example` → `.env`, fill keys, run `uv run warden doctor`.
- [ ] P1: request LogInject-1.0 adversarial-subset access (Zenodo record 20436935); start the Sysmon lab VM.
- [ ] Team: decide on the project codename (README §9).

---

## 9. What "good" looks like at the viva

- A live demo where the **same injected alert** is (a) fooled in B0 and (b) caught, cited and escalated by WARDEN — then approved, mock-executed, and replayed from the ledger.
- A results table with **CIs**, an ablation table showing which layer buys what, and an honest limitations section (small benchmark, lab benign data, free-tier models, mock actions).
- Every number in the slides traceable to `reports/final/` and every claim in a case file traceable to raw bytes.
