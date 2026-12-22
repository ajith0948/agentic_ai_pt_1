# WARDEN review dashboard

A read-only Streamlit presentation of this repository's actual state, for a project review / viva.
It is **not** part of the WARDEN package (`src/warden`), touches no WARDEN source code, and needs
no API keys or network access. Every figure it shows was read from this repo's own TASKS.md,
`config/*.yaml`, `data/*`, and a live `pytest`/`ruff`/`mypy` run on 2026-10-17 — see
`dashboard/data.py` for exactly where each number came from.

## Run it (Windows PowerShell, from the repo root)

Streamlit, pandas and altair are already pinned in this project's `pyproject.toml` / `uv.lock`, so
no new install step is needed:

```powershell
uv sync --locked
uv run streamlit run dashboard/app.py
```

Streamlit prints a local URL — open **http://localhost:8501** in your browser. Stop it with
`Ctrl+C` in the terminal.

If `uv` ever reports a missing package for the dashboard specifically (it shouldn't, since
everything it imports — `streamlit`, `pandas`, `altair` — is already a WARDEN dependency), add it
the project's own way rather than a bare `pip install`:

```powershell
uv add <package>
uv sync --locked
```

## What's here

| File | Purpose |
|---|---|
| `app.py` | Entry point / Page 1 — Executive Overview. Run this file with `streamlit run`. |
| `pages/2_System_Architecture.py` | Graph nodes, Mermaid diagram, security pillars, component status. |
| `pages/3_Knowledge_Base_and_Detection.py` | KB build stats, Recall@5, one real detection run. |
| `pages/4_Security_and_Governance.py` | Defense-in-depth pipeline, action tiers, E_d slots, fail-closed behaviour. |
| `pages/5_Testing_and_Engineering.py` | Live test/lint/type-check results, full security test list, known unrun items. |
| `pages/6_Roadmap_and_Status.py` | Full TASKS.md-derived task table, phase chart, gaps, next priorities. |
| `data.py` | Every verified fact, in one place, with a comment on where it was read. Edit this file (not the pages) to update a number. |
| `theme.py` | Shared dark SOC-console styling, status chips, page setup — used by every page. |
| `.streamlit/config.toml` | Dark theme colors for the Streamlit app itself. |

## Updating it later

This is a **snapshot dashboard**, not a live monitor: `data.py`'s docstring names the exact date
(2026-10-17) its numbers were collected. To refresh it after more WARDEN work lands:

1. Re-run `uv run pytest -q`, `uv run ruff check .`, `uv run ruff format --check .`, `uv run mypy src`.
2. Re-check TASKS.md's checkbox state and `data/kb/recall_at_5.json`.
3. Edit the constants in `data.py` to match (the `TASKS` list, `TEST_RESULTS`, `KB_STATS`, etc.).
4. Re-run the app and click through all six pages once.

## Demo mode

Nothing here calls a live API, a real SIEM, or a real response tool — it only reads static facts
that were already collected and written into `data.py`. This is intentional: the dashboard must
run offline, with no secrets, for a reviewer who has only this repo.

This dashboard is a **project demonstration tool**, not a live SOC monitoring console — it says so
in a banner on every page.
