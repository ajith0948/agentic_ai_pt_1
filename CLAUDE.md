# CLAUDE.md — WARDEN
Read README.md, ARCHITECTURE.md, TECH_DECISIONS.md before coding. Work from TASKS.md in order.
## Non-negotiable rules
1. Untrusted log text (tier T1/T2) must NEVER reach a privileged LLM prompt raw. Use handles, safe projections, FieldAnalysis enums (ARCHITECTURE §6).
2. Security code lives outside the LLM: sentinel, broker, verifier, gate, approvals are deterministic and tested.
3. Fail closed: any error → needs_human. Never default to "benign".
4. All response actions are MOCK (response_server). Never add code that touches real hosts, firewalls or accounts.
5. No model ids in Python — only in config/models.yaml. No prompts inline — only in prompts/.
6. Data crosses module boundaries only as Pydantic models from src/warden/models.
7. Tests: no network by default (respx, cassettes, fake MCP). Security/governance modules are test-first.
8. Don't add dependencies without updating TECH_DECISIONS.md. Install only via `uv add` + lockfile.
9. Paths only from warden.paths. UTF-8 everywhere. Must run on Windows.
10. Keep ARCHITECTURE.md in sync with any contract/algorithm change in the same commit.
## Commands
uv sync --locked · uv run pytest · uv run ruff check . && uv run ruff format --check . · uv run mypy src · uv run warden --help
