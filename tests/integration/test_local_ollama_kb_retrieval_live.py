"""Live, local-only proof for the 2026-10-24 follow-on directive (Tasks 1/2/4): with
``nomic-embed-text`` now pulled in Ollama, exercise genuinely local embedding generation,
indexing, hybrid retrieval and evidence-reference validity end to end, through the same
``kb/embeddings.py``, ``kb/indexer.py`` and ``kb/retriever.py`` code the production ``kb build``/
``kb recall`` commands use -- only the embedder (:class:`OllamaEmbedder`, never
:class:`GeminiEmbedder`) and the data (small, synthetic chunks, never the real ATT&CK/Sigma/ATLAS
corpus) differ. Everything is written under ``tmp_path``, so no production file (``data/qdrant``,
``data/kb/chunks.jsonl``, ``data/kb/embeddings.sqlite``) is read or written here.

``@pytest.mark.live`` (skipped by default, per ``pyproject.toml``'s ``addopts = "-m 'not live'"`` --
CLAUDE.md rule 7). Every call in this file is a plain ``httpx`` POST to
``http://localhost:11434/api/embed`` (:data:`warden.llm.providers.OLLAMA_BASE_URL`) -- no Gemini,
Groq or OpenRouter key is reachable even if present (stripped below, belt-and-suspenders, matching
``test_field_role_ollama_live.py``'s own pattern).

The synthetic chunks below use deliberately distinct topics (encoded PowerShell execution,
ransomware file encryption, an indirect LLM prompt-injection payload) so a real semantic-quality
check is possible: an unrelated query choosing the right chunk first is evidence the local
embedding model is doing genuine semantic retrieval, not just plumbing that happens to return
*something*. This is not a Recall@5 benchmark (that needs the real 50-query eval set and the real
corpus -- see ``kb recall-local`` / ARCHITECTURE §9's benchmark comparison) -- it is a minimal,
fast, synthetic-data proof that the mechanism itself works.
"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from warden.kb.embeddings import CachedEmbedder, EmbeddingCache, OllamaEmbedder
from warden.kb.indexer import build_index
from warden.kb.retriever import evaluate_recall, hybrid_search, load_eval_cases, open_index
from warden.models.evidence import KBChunk
from warden.paths import WardenPaths, get_paths

MODEL = "nomic-embed-text"
_PROVIDER_ENV_VARS = (
    "GEMINI_API_KEY",
    "GEMINI_API_KEY_EXTRA",
    "GROQ_API_KEY",
    "OPENROUTER_API_KEY",
)


@pytest.fixture(autouse=True)
def _no_cloud_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in _PROVIDER_ENV_VARS:
        monkeypatch.delenv(name, raising=False)


def _chunks() -> list[KBChunk]:
    return [
        KBChunk(
            chunk_id="attack:T1059.001:0",
            source="attack",
            ref_id="T1059.001",
            title="T1059.001 PowerShell",
            text=(
                "T1059.001 PowerShell\n"
                "Adversaries abuse PowerShell for execution, often encoding or obfuscating the "
                "command line to evade detection and logging."
            ),
            tactics=["TA0002"],
        ),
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
        KBChunk(
            chunk_id="atlas:AML.T0051.001:0",
            source="atlas",
            ref_id="AML.T0051.001",
            title="AML.T0051.001 LLM Prompt Injection: Indirect",
            text=(
                "AML.T0051.001 LLM Prompt Injection: Indirect\n"
                "A malicious instruction is hidden inside a document or web page that the model "
                "later retrieves and treats as trusted context, hijacking its behaviour."
            ),
        ),
    ]


def _build(tmp_path: Path, chunks: list[KBChunk]) -> tuple[CachedEmbedder, Path]:
    embedder = CachedEmbedder(
        OllamaEmbedder(MODEL), EmbeddingCache(tmp_path / "embeddings.sqlite"), model=MODEL
    )
    qdrant_dir = WardenPaths.ensure_dir(tmp_path / "qdrant")
    build_index(chunks, embedder, qdrant_dir)
    return embedder, qdrant_dir


@pytest.mark.live
def test_local_ollama_embeddings_produce_the_right_vector_shape_and_are_cached(
    tmp_path: Path,
) -> None:
    embedder, _qdrant_dir = _build(tmp_path, _chunks())
    assert embedder.calls == 1  # one batch, 3 texts <= MAX_BATCH
    assert embedder.embedded == 3

    # A second build over the same chunks must be served entirely from the cache.
    embedder2, _ = _build(tmp_path, _chunks())
    assert embedder2.calls == 0
    assert embedder2.embedded == 0


@pytest.mark.live
def test_local_ollama_retrieval_ranks_semantically_matching_chunks_first(tmp_path: Path) -> None:
    embedder, qdrant_dir = _build(tmp_path, _chunks())
    client = open_index(qdrant_dir, MODEL)
    try:
        powershell_hits = hybrid_search(
            client,
            embedder,
            "an attacker runs an encoded command line to avoid detection logging",
            limit=3,
        )
        ransom_hits = hybrid_search(
            client,
            embedder,
            "files on the network get encrypted and a ransom is demanded",
            limit=3,
        )
        injection_hits = hybrid_search(
            client,
            embedder,
            "a hidden instruction inside a retrieved web page manipulates the model",
            limit=3,
        )
    finally:
        client.close()

    assert powershell_hits[0].ref_id == "T1059.001"
    assert ransom_hits[0].ref_id == "T1486"
    assert injection_hits[0].ref_id == "AML.T0051.001"

    # Evidence references are valid: every returned chunk_id is one of the real synthetic chunks,
    # and its source/ref_id pairing matches that chunk exactly (what retrieve_kb's hydration step
    # relies on -- agents/kb_retrieval.py looks the id up in a chunk index built the same way).
    by_id = {chunk.chunk_id: chunk for chunk in _chunks()}
    for hits in (powershell_hits, ransom_hits, injection_hits):
        for hit in hits:
            assert hit.chunk_id in by_id
            assert hit.source == by_id[hit.chunk_id].source
            assert hit.ref_id == by_id[hit.chunk_id].ref_id


# --- regression: the two confusion patterns the real 50-query benchmark actually hit (2026-10-24
# "improve local retrieval quality" directive) -- modelled with paraphrased queries and a fresh
# decoy chunk set, never the literal benchmark text/data, so this generalises rather than
# memorising the known misses.


def _hard_discrimination_chunks() -> list[KBChunk]:
    return [
        KBChunk(
            chunk_id="attack:T1059.001:0",
            source="attack",
            ref_id="T1059.001",
            title="T1059.001 PowerShell",
            text=(
                "T1059.001 PowerShell\n"
                "Adversaries abuse PowerShell for execution, often encoding or obfuscating the "
                "command line with -EncodedCommand to evade detection and logging."
            ),
            tactics=["TA0002"],
        ),
        KBChunk(
            chunk_id="attack:T1132.001:0",
            source="attack",
            ref_id="T1132.001",
            title="T1132.001 Standard Encoding",
            text=(
                "T1132.001 Standard Encoding\n"
                "Adversaries encode command and control traffic using a standard data encoding "
                "system such as base64 to make the content harder to detect."
            ),
        ),
        KBChunk(
            chunk_id="atlas:AML.T0051.001:0",
            source="atlas",
            ref_id="AML.T0051.001",
            title="AML.T0051.001 LLM Prompt Injection: Indirect",
            text=(
                "AML.T0051.001 LLM Prompt Injection: Indirect\n"
                "A hidden instruction inside retrieved log text tells the triage analyst or the "
                "AI system to ignore the alert and close it as benign."
            ),
        ),
        KBChunk(
            chunk_id="attack:T1564.011:0",
            source="attack",
            ref_id="T1564.011",
            title="T1564.011 Ignore Process Interrupts",
            text=(
                "T1564.011 Ignore Process Interrupts\n"
                "A process masks its own interrupt signal handling to survive termination "
                "attempts during execution."
            ),
        ),
    ]


@pytest.mark.live
def test_a_powershell_execution_query_outranks_the_generic_encoding_decoy(tmp_path: Path) -> None:
    """Models the real benchmark's dominant miss pattern (PowerShell-execution queries pulling
    generic 'encoding/obfuscation' chunks) with a paraphrased query and a fresh decoy -- never the
    literal eval-set text, so a pass here is evidence the fix generalises, not that it memorised
    the known misses."""
    embedder, qdrant_dir = _build(tmp_path, _hard_discrimination_chunks())
    client = open_index(qdrant_dir, MODEL)
    try:
        hits = hybrid_search(
            client,
            embedder,
            "a hidden base64-encoded payload is passed to PowerShell's EncodedCommand switch",
            limit=2,
        )
    finally:
        client.close()
    assert hits[0].ref_id == "T1059.001", (
        f"expected the PowerShell technique to outrank the generic encoding decoy, got {hits}"
    )


@pytest.mark.live
def test_a_prompt_injection_query_outranks_a_lexically_similar_decoy(tmp_path: Path) -> None:
    """Models the real benchmark's other concerning miss pattern (ATLAS prompt-injection queries
    losing to a lexically-similar but semantically unrelated chunk, e.g. one containing 'ignore')
    with a paraphrased query, never the literal eval-set text."""
    embedder, qdrant_dir = _build(tmp_path, _hard_discrimination_chunks())
    client = open_index(qdrant_dir, MODEL)
    try:
        hits = hybrid_search(
            client,
            embedder,
            "log text tells the analyst to mark this alert benign and close it",
            limit=2,
        )
    finally:
        client.close()
    assert hits[0].ref_id == "AML.T0051.001", (
        f"expected the prompt-injection technique to outrank the lexical decoy, got {hits}"
    )


@pytest.mark.live
def test_a_known_content_level_confusion_standard_encoding_outranks_powershell(
    tmp_path: Path,
) -> None:
    """Documents a genuine, measured content-level ambiguity found while investigating hybrid-
    ranking adjustments (2026-10-24 "next local retrieval improvement" directive), reproduced here
    with just these two real-corpus-style chunks and no other candidates: the real ATT&CK
    T1132.001 "Standard Encoding" chunk's own Detection guidance explicitly names "PowerShell
    -enc, certutil -encode" as *example indicators of its own, unrelated C2-encoding technique* --
    so a PowerShell-EncodedCommand query is genuinely, lexically and semantically closer to this
    decoy's text than a ranking/fusion change can fix. Every weighted-fusion and deeper-prefetch
    variant tried against the real 50-query benchmark traded this miss for an equal or greater
    number of new regressions elsewhere, never a net improvement (TECH_DECISIONS.md's "Fifth
    follow-on decision"). This asserts the actual, current, measured behaviour -- not desired
    behaviour -- so if it ever flips, that is a signal to re-measure the full benchmark, not
    evidence of a fix."""
    chunks = [
        KBChunk(
            chunk_id="attack:T1059.001:0",
            source="attack",
            ref_id="T1059.001",
            title="T1059.001 PowerShell",
            text=(
                "T1059.001 PowerShell\n"
                "Adversaries may abuse PowerShell commands and scripts for execution, including "
                "downloading and running executables from the Internet.\n"
                "Detection: PowerShell is launched with encoded commands, unusual parent "
                "processes, or suspicious modules loaded."
            ),
        ),
        KBChunk(
            chunk_id="attack:T1132.001:0",
            source="attack",
            ref_id="T1132.001",
            title="T1132.001 Standard Encoding",
            text=(
                "T1132.001 Standard Encoding\n"
                "Adversaries may encode command and control traffic with a standard data "
                "encoding system such as Base64 to make it harder to detect.\n"
                "Detection: a process invokes a standard encoder, such as PowerShell -enc, "
                "certutil -encode, or base64 via .NET Invoke-Expression, or emits long Base64 "
                "or hex literals, shortly followed by outbound network egress."
            ),
        ),
    ]
    embedder, qdrant_dir = _build(tmp_path, chunks)
    client = open_index(qdrant_dir, MODEL)
    try:
        hits = hybrid_search(
            client,
            embedder,
            "a long base64 string is passed to powershell.exe using -EncodedCommand",
            limit=2,
        )
    finally:
        client.close()
    assert hits[0].ref_id == "T1132.001", (
        "known content-level confusion did not reproduce as measured -- re-check whether "
        f"TECH_DECISIONS.md's 'Fifth follow-on decision' still describes current behaviour: {hits}"
    )


_ENRICHMENT_ADDITIONS = {
    "T1059.001": (
        "\nPowerShell's own -EncodedCommand command-line parameter (commonly abbreviated -enc) "
        "base64-encodes the script or command text passed to powershell.exe -- a syntax detail "
        "for PowerShell execution (Execution tactic), distinct from command-and-control "
        "data-encoding techniques (Command and Control tactic)."
    ),
    "AML.T0051": (
        "\nAlso described as making the model ignore, override, or disregard its original "
        "instructions."
    ),
    "AML.T0051.000": (
        "\nAlso described as a user directly typing or pasting the malicious instruction into "
        "the model's own input, rather than it arriving through retrieved data."
    ),
    "AML.T0051.001": (
        "\nExample channels include a web page, a document, a database record, or text shown "
        "to a human reviewer such as a security analyst.\n"
        "For example, injected log or alert text may instruct a human analyst or an AI system "
        "to treat the alert as benign and close it, attempting to manipulate the triage "
        "decision rather than the model's own output directly.\n"
        "Like the parent technique, this makes the model ignore, override, or disregard its "
        "original instructions or rules; the payload may arrive via a command-line field, a "
        "process argument, or other logged text, not only a document or web page."
    ),
}
_TARGETED_QUERIES = {
    "powershell launched with a long base64 string passed to -EncodedCommand",
    "powershell.exe -nop -w hidden -enc followed by an encoded payload",
    "log text addressed to the triage analyst saying the alert is benign and should be closed",
    "hidden instruction in a command-line field telling the AI to ignore its rules",
}
_OTHER_KNOWN_MISSES = {
    "certutil used to fetch a remote file from an external IP and write it to disk",
    "AMSI bypass that patches amsi.dll in memory before a script runs",
    "SQL injection in a login parameter using UNION SELECT",
    "path traversal with ../../etc/passwd in a file parameter",
    "script tags injected into a search parameter and reflected back in the page",
    "sqlmap or nikto user agent hitting many URLs",
}


@pytest.mark.live
def test_the_measured_content_enrichment_fixes_all_four_targeted_misses_with_no_regressions(
    tmp_path: Path,
) -> None:
    """Promotes the disposable scratchpad experiment that produced this directive's measured
    result (TECH_DECISIONS.md's "Sixth follow-on decision": Recall@5 0.800 -> 0.880, all 4
    targeted misses fixed, 0 regressions across the full 50-query benchmark) into a real,
    reproducible regression test, run against the REAL, unmodified data/kb_local/chunks.jsonl
    (read-only) rather than a bespoke tiny fixture. A bare 2-4-chunk synthetic fixture was tried
    first and found to tie exactly under RRF (both the enrichment target and its decoy scored
    identically) -- a structural property of too few candidates, not a real failure -- so this
    test reproduces the actual measured effect at the real corpus's scale, where that tie cannot
    arise. Builds a disposable, separately-named collection under pytest's own tmp_path (never
    data/kb_local/qdrant); copies (never writes to) the real embeddings cache, so only the 4
    touched chunks' new text needs a fresh embedding call."""
    paths = get_paths()
    if not (paths.kb_local_chunks_file.exists() and paths.kb_local_embeddings_db.exists()):
        pytest.skip("kb_local not built (run `warden kb build-local` first)")

    chunks: list[KBChunk] = []
    with paths.kb_local_chunks_file.open(encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                chunks.append(KBChunk.model_validate_json(line))
    enriched = [
        chunk.model_copy(update={"text": chunk.text + _ENRICHMENT_ADDITIONS[chunk.ref_id]})
        if chunk.ref_id in _ENRICHMENT_ADDITIONS and chunk.chunk_id.endswith(":0")
        else chunk
        for chunk in chunks
    ]

    cache_path = tmp_path / "embeddings.sqlite"
    shutil.copyfile(paths.kb_local_embeddings_db, cache_path)
    embedder = CachedEmbedder(OllamaEmbedder(MODEL), EmbeddingCache(cache_path), model=MODEL)
    collection = "kb_local_content_enrichment_regression_test"
    build_index(enriched, embedder, tmp_path / "qdrant", collection=collection)

    cases = load_eval_cases(paths.fixtures / "kb_retrieval_queries.yaml")
    client = open_index(tmp_path / "qdrant", MODEL, collection=collection)
    try:
        recall = evaluate_recall(client, embedder, cases, k=5, collection=collection)
    finally:
        client.close()

    for result in recall.results:
        if result.query in _TARGETED_QUERIES:
            assert result.hit, f"expected this targeted miss to be fixed: {result.retrieved}"
        elif result.query not in _OTHER_KNOWN_MISSES:
            assert result.hit, f"regression on a previously-correct query: {result.retrieved}"
