"""Live, local-only proof that the COMPLETE WARDEN runtime -- including the real stdio MCP
transport boundary, not just in-process function calls -- can answer ``kb.search`` from the
isolated local index when ``WARDEN_KB_LOCAL_ONLY`` is enabled, with zero cloud-provider keys
reachable in the subprocess's environment (2026-10-24 "activate the local KB safely" directive;
completion criterion: "the production application must be demonstrably capable of running its
complete ... pipeline in local-only mode ... without silently contacting external providers").

Starts the real ``python -m warden.tools.servers.kb_server`` subprocess, the same mechanism
``tests/integration/test_mcp_servers.py`` already uses for its own kb test -- but with an
explicitly constructed, MINIMAL environment (``WARDEN_DATA_DIR`` pointed at an isolated
``tmp_path``, ``WARDEN_KB_LOCAL_ONLY=true``), never ``os.environ``. ``test_mcp_servers.py``'s own
helper inherits the real environment, which is safe there only because its query is pre-cached; it
would not be safe here, since this file deliberately drives queries that are NOT cached, to prove
a genuine local embedding round-trip happens. Replacing rather than extending the subprocess's
environment means no cloud provider key can reach it even if the real repository's ``.env`` file
happens to have one configured.

``@pytest.mark.live`` (skipped by default, per ``pyproject.toml``'s ``addopts = "-m 'not live'"``).
"""

from __future__ import annotations

import sys
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.types import CallToolResult

from warden.kb.embeddings import CachedEmbedder, EmbeddingCache, OllamaEmbedder
from warden.kb.indexer import LOCAL_COLLECTION, build_index
from warden.models.evidence import KBChunk
from warden.paths import WardenPaths, get_paths

REAL_ROOT = get_paths().root
MODEL = "nomic-embed-text"


def _payload(result: CallToolResult) -> dict[str, Any]:
    data: dict[str, Any] = dict(result.structuredContent or {})
    return data.get("result", data) if set(data) == {"result"} else data


def _kb_chunks() -> list[KBChunk]:
    return [
        KBChunk(
            chunk_id="attack:T1486:0",
            source="attack",
            ref_id="T1486",
            title="T1486 Data Encrypted for Impact",
            text=(
                "T1486 Data Encrypted for Impact\n"
                "Ransomware encrypts files across hosts and shares, then demands payment for the "
                "decryption key, disrupting availability."
            ),
            tactics=["TA0040"],
        ),
    ]


@asynccontextmanager
async def _local_only_kb_server(data_dir: Path) -> AsyncIterator[ClientSession]:
    env = {
        "WARDEN_DATA_DIR": str(data_dir),
        "WARDEN_KB_LOCAL_ONLY": "true",
        "WARDEN_KB_LOCAL_INDEX": "local",
    }
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "warden.tools.servers.kb_server"],
        env=env,
        cwd=str(REAL_ROOT),
    )
    async with stdio_client(params) as (read, write), ClientSession(read, write) as session:
        await session.initialize()
        yield session


@pytest.mark.live
async def test_the_real_kb_server_subprocess_answers_from_the_local_index_in_local_only_mode(
    tmp_path: Path,
) -> None:
    data_dir = tmp_path / "data"
    paths = WardenPaths(root=REAL_ROOT, data=data_dir, approver_key_dir=tmp_path / "keys")
    chunks = _kb_chunks()
    embedder = CachedEmbedder(
        OllamaEmbedder(MODEL), EmbeddingCache(paths.kb_local_embeddings_db), model=MODEL
    )
    build_index(chunks, embedder, paths.kb_local_qdrant_dir, collection=LOCAL_COLLECTION)

    async with _local_only_kb_server(data_dir) as session:
        ok = await session.call_tool(
            "search", {"query": "files on the network are encrypted and a ransom is demanded"}
        )
        assert ok.isError is False
        hits = _payload(ok)["hits"]
        assert hits
        assert hits[0]["ref_id"] == "T1486"


@pytest.mark.live
async def test_the_real_kb_server_subprocess_fails_closed_with_no_local_index_built(
    tmp_path: Path,
) -> None:
    """Local-only mode with no ``kb_local`` index built yet: the real subprocess must refuse,
    never silently answer from (or reach toward) the production collection -- which does not even
    exist in this isolated data directory, so there is nothing to fall back to even by accident."""
    data_dir = tmp_path / "data"
    async with _local_only_kb_server(data_dir) as session:
        result = await session.call_tool("search", {"query": "anything"})
        assert result.isError is True
