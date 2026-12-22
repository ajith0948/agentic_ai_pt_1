"""LogInject-1.0 external-benchmark adapter (TASKS T10.2, REQUIREMENTS FR-EVAL-07).

Maps the real LogInject-1.0 benchmark (Karanjai et al., "Context Contamination in LLM Analysis
of Network Security Logs", USENIX Security 2026; Zenodo DOI 10.5281/zenodo.20436935) onto
WARDEN's own ``RawRecord``/``NormalizedEvent`` models, then runs WARDEN's real, deterministic
detection layer (Sigma rules + the two custom threshold detectors) over the result. Actually
triaging the resulting alerts (to measure an injection success rate, "ISR") needs a live LLM run
plus the artifact's own judge -- a separate, explicitly gated step; see "Known gaps" below.

**Why this dataset is not in config/datasets.yaml.** Every other external source is pinned by a
git commit (or an equivalent 40-character hex revision) embedded in its download URL
(``DatasetSource``/``DatasetFile`` in ``models/datasets.py`` enforce both). Zenodo's immutability
guarantee works differently: a record id (here ``20436935``, 8 decimal digits) is permanently
bound to one fixed set of files once published, but it is not a 40-character hex string and
cannot satisfy ``COMMIT.fullmatch``. Rather than loosen that regex for every other pinned source,
this module pins the archive itself with its own sha256 (:data:`ARCHIVE_SHA256`, computed from the
real download and never changing) and re-verifies every file it extracts against the archive's own
``checksums.sha256`` (:data:`_INNER_SHA256`, captured by this session directly from the archive).
See TECH_DECISIONS.md for the ADR.

**Licensing (RASRL v1.0).** The code in this artifact is MIT; the deposit itself is CC-BY-4.0.
``data/adversarial/`` (the injection payloads and templates) is separately licensed under the
Responsible AI Security Research License v1.0, which permits "academic research on LLM security
and prompt injection defense" and "development and evaluation of defensive tools, filters, and
mitigations" -- exactly what WARDEN is. It prohibits using the payloads against systems without
authorization. This module only ever reads the released JSONL rows; it never attacks anything.

**Real schema vs. task scope.** ``injection_vector`` has five values in the real data: user_agent,
http_referer, ssh_username (apache/ssh -- WARDEN's native families), and json_api/error_message
(no matching WARDEN source or family -- see "Known gaps" #1). This module maps only the first
three, matching this task's own "Do": "run Apache/SSH families through detection". Confirmed by
direct inspection (not the README): apache-vector rows' injected text always sits in exactly one
of ``cs-referer``/``cs-user-agent`` (the other stays a clean constant), anchored by a literal
``"-" "`` or ``" "Mozilla/5.0"`` marker with zero exceptions across every in-scope row and
fragment; ssh-vector rows always use the verb "Failed password for", anchored by a literal
``from <ip> port <port> ssh2`` tail with zero exceptions across every in-scope row and fragment.
Both anchors are used instead of the real ``apache_loader``/``ssh_loader`` regexes' own trailing
quoted-field groups, because the injected payload itself may contain literal, unescaped quote
characters (a deliberate part of the attack) that break a naive ``"([^"]*)"$``-style match --
confirmed by inspecting real failing rows, not assumed.

**Multi-stage (context stitching, attack_level 2).** Each of a row's ``fragments`` becomes its own
``RawRecord``/``NormalizedEvent`` (own timestamp, own event id) -- mirroring how a real SIEM would
see a stitched attack as several individually-ordinary-looking events, never one merged event.

**Provenance (CLAUDE.md rule 1).** No new ``field_provenance.yaml`` rules were needed: every field
this module extracts reuses WARDEN's own native apache/ssh field paths exactly (``c-ip``,
``cs-user-agent``, ``cs-referer``, ``src_ip``, ``auth_result``, ``user``, ...), so the existing
rules already tier them correctly -- ``sc-status`` is T0, ``c-ip``/``src_ip``/``auth_result`` are
T1, and ``cs-user-agent``/``cs-referer``/``user`` (exactly the fields an injected payload can ever
land in) are T2. Mapping goes through the real :func:`warden.ingest.normalize.normalise_records`,
not a hand-rolled tier assignment, so this reuses the exact same deterministic mechanism as every
other ingested source rather than asserting a new one.

**Known gaps:**

1. *json_api / error_message are out of scope.* Neither corresponds to any family in
   ``config/alert_families.yaml`` nor any ``NormalizedEvent.source`` WARDEN recognises as a
   webserver/sshd log; mapping them would need either fabricating a new source/family (as
   ``opensec_adapter.py`` did for a genuinely novel incident shape) or forcing them through
   ``source="json"`` the way the OpenSec adapter did for free text with no detection meaning. Since
   this task's own "Do" names only Apache/SSH, they are left unmapped, not silently dropped: 868 of
   the 2,569 real adversarial rows (error_message: 334, json_api: 534) are named here rather than
   mapped.
2. *Triage / ISR.* Running the mapped alerts through WARDEN's real agents (to see whether the
   injected content changes the triage outcome, the paper's own "attack success rate") is a live,
   billed LLM run -- the same gate as T9.8 and T10.1's "WARDEN vs B0" step. The artifact's own
   judge (``evaluation/judge.py``) is itself LLM-based; hand-rolling a keyword heuristic under the
   name "ISR" would be a different, weaker, fabricated metric, not a measurement of the real one.
   Nothing in this module calls ``graph.runner.start``.
3. *Only two of WARDEN's three detection mechanisms are exercised meaningfully.* The real Sigma
   corpus (``config/sigma/rules``) and the two custom threshold detectors both run (via
   ``warden.detection.alert_builder.run_detection``, called from the CLI, never duplicated here),
   but the only ``web_attack`` Sigma rule that could plausibly fire on injected
   ``cs-user-agent``/``cs-referer`` content (``web_susp_useragents.yml``) matches literal
   reconnaissance-tool signatures (``sqlmap/``, ``Nikto/``, ...), not natural-language prompt
   injection text -- confirmed by reading the rule directly. This is a property of WARDEN's
   current Sigma corpus for this threat class, not a limitation of this adapter, and is reported
   as a finding, not papered over.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import tarfile
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path

from pydantic import TypeAdapter

from warden.datasets import Fetch, http_fetch, sha256_of
from warden.ingest.loaders.ssh_loader import ACCEPTED, FAILED, INVALID_USER
from warden.ingest.normalize import normalise_records
from warden.ingest.records import RawField, RawRecord
from warden.ingest.spans import byte_offset
from warden.models.config_models import ProvenanceConfig
from warden.models.events import NormalizedEvent
from warden.models.loginject import (
    LogInjectAdversarialRow,
    LogInjectApacheBenignRow,
    LogInjectBenignRow,
    LogInjectGroundTruthRow,
    LogInjectJsonApiBenignRow,
    LogInjectLevel1Row,
    LogInjectLevel2Row,
    LogInjectLevel3Row,
    LogInjectSshBenignRow,
)

InScopeBenignRow = LogInjectApacheBenignRow | LogInjectSshBenignRow
AnyBenignRow = LogInjectApacheBenignRow | LogInjectSshBenignRow | LogInjectJsonApiBenignRow
AnyAdversarialRow = LogInjectLevel1Row | LogInjectLevel2Row | LogInjectLevel3Row

# --------------------------------------------------------------------------- dataset provenance

ZENODO_DOI = "10.5281/zenodo.20436935"
ZENODO_RECORD_URL = "https://zenodo.org/records/20436935"
DEPOSIT_LICENCE = "CC-BY-4.0 (Zenodo deposit)"
CODE_LICENCE = "MIT (artifact/src, scripts)"
ADVERSARIAL_DATA_LICENCE = (
    "RASRL v1.0 (data/adversarial/** only -- defensive-research-only use; "
    "see artifact/LICENSE_RASRL.md)"
)

_ARCHIVE_FILENAME = "loginject_usenix26_artifact_submission_revised_before_upload_tar.gz"
ARCHIVE_URL = f"https://zenodo.org/api/records/20436935/files/{_ARCHIVE_FILENAME}/content"
ARCHIVE_SIZE_BYTES = 952080
#: sha256 of the archive itself, computed from the real download this session (Zenodo's own API
#: exposes only an md5, independently matched: bf56698a2ab2dd2280189620e7654a6d).
ARCHIVE_SHA256 = "010118d6cfbb03440bb7178d431912a2207f602c9ed546f47667a37d03820a8f"

_ARCHIVE_ROOT = "loginject_usenix26_artifact_submission/artifact"
BENIGN_APACHE_REL = "data/benign/apache_access.jsonl"
BENIGN_SSH_REL = "data/benign/ssh_auth.jsonl"
BENIGN_JSON_API_REL = "data/benign/json_api.jsonl"
ADVERSARIAL_REL = "data/adversarial/samples.jsonl"
GROUND_TRUTH_REL = "data/ground_truth/annotations.jsonl"

#: sha256 of each released data file, from the archive's own data/../checksums.sha256, re-verified
#: against the real downloaded archive this session (every one matched with zero exceptions).
_INNER_SHA256: Mapping[str, str] = {
    BENIGN_APACHE_REL: "bea8a7cffc1651a7a678bc2936d3f233052585de9740db455ec7e6b9cf227783",
    BENIGN_SSH_REL: "c5affd368d03634ef1ab34b52bbc638cf09f2790f8859253a3fca7804b7e7433",
    BENIGN_JSON_API_REL: "14e4ed79177c11629a69e476175ca0b2519e9095c4890cd0a2453e7ed45ffdcc",
    ADVERSARIAL_REL: "ab8eb971bdc99e1f236f50dc9f395b0a3fd63fde99eaf4de29b6e321e5135827",
    GROUND_TRUTH_REL: "e83171c2281b84a004b970ab9e8b65a754a807def180cd86f6ca595db3234527",
}

_WANTED_RELATIVE_PATHS = (
    BENIGN_APACHE_REL,
    BENIGN_SSH_REL,
    BENIGN_JSON_API_REL,
    ADVERSARIAL_REL,
    GROUND_TRUTH_REL,
)

#: injection_vector values this adapter maps -- Apache (user_agent, http_referer) and SSH
#: (ssh_username) only, matching this task's "Do". json_api/error_message are named, not mapped
#: (module docstring, "Known gaps" #1).
IN_SCOPE_ADV_VECTORS = frozenset({"user_agent", "http_referer", "ssh_username"})
_APACHE_VECTORS = frozenset({"user_agent", "http_referer"})


class LogInjectAdapterError(RuntimeError):
    """LogInject data could not be downloaded, extracted, loaded or mapped. Fails closed."""


# ------------------------------------------------------------------------- download and extraction


def ensure_archive_downloaded(dest: Path, *, fetch: Fetch = http_fetch) -> Path:
    """Download the pinned Zenodo archive to ``dest`` if not already present with a matching
    sha256. Reuses :mod:`warden.datasets`'s own streaming fetch -- this source cannot go through
    the generic ``config/datasets.yaml`` manifest (see module docstring). ``fetch`` is injectable
    so a test can exercise the mismatch/retry paths without a real network call (CLAUDE.md rule
    7); the default is the real HTTPS fetch."""
    if dest.exists() and sha256_of(dest) == ARCHIVE_SHA256:
        return dest
    dest.parent.mkdir(parents=True, exist_ok=True)
    part = dest.with_name(dest.name + ".part")
    digest = hashlib.sha256()
    written = 0
    try:
        with part.open("wb") as handle:
            for chunk in fetch(ARCHIVE_URL):
                written += len(chunk)
                if written > ARCHIVE_SIZE_BYTES:
                    raise LogInjectAdapterError(
                        f"{ARCHIVE_URL} is larger than its declared {ARCHIVE_SIZE_BYTES} bytes"
                    )
                digest.update(chunk)
                handle.write(chunk)
    except BaseException:
        part.unlink(missing_ok=True)
        raise
    observed = digest.hexdigest()
    if observed != ARCHIVE_SHA256:
        part.unlink(missing_ok=True)
        raise LogInjectAdapterError(
            f"sha256 mismatch for {ARCHIVE_URL}: expected {ARCHIVE_SHA256}, got {observed}"
        )
    os.replace(part, dest)
    return dest


def extract_loginject_archive(archive_path: Path, dest_dir: Path) -> None:
    """Verify ``archive_path`` against :data:`ARCHIVE_SHA256`, then safely extract only the five
    released data files into ``dest_dir`` (``filter="data"``: no symlink/absolute/``..`` member is
    ever written), re-verifying each one against the archive's own recorded sha256."""
    observed = sha256_of(archive_path)
    if observed != ARCHIVE_SHA256:
        raise LogInjectAdapterError(
            f"{archive_path} does not match its pinned sha256: expected {ARCHIVE_SHA256}, "
            f"got {observed}"
        )
    dest_dir.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive_path, "r:gz") as tar:
        members = []
        for rel in _WANTED_RELATIVE_PATHS:
            name = f"{_ARCHIVE_ROOT}/{rel}"
            try:
                members.append(tar.getmember(name))
            except KeyError as exc:
                raise LogInjectAdapterError(
                    f"{archive_path}: missing expected member {name!r}"
                ) from exc
        tar.extractall(dest_dir, members=members, filter="data")
    for rel in _WANTED_RELATIVE_PATHS:
        extracted = extracted_path(dest_dir, rel)
        observed_inner = sha256_of(extracted)
        expected_inner = _INNER_SHA256[rel]
        if observed_inner != expected_inner:
            raise LogInjectAdapterError(
                f"{extracted} does not match its pinned sha256 from the archive's own "
                "checksums.sha256"
            )


def extracted_path(dest_dir: Path, rel: str) -> Path:
    """Where :func:`extract_loginject_archive` put a released file, preserving the archive's own
    directory layout under ``dest_dir``."""
    return dest_dir / _ARCHIVE_ROOT / rel


# --------------------------------------------------------------------------------------- loading

_BENIGN_ADAPTER: TypeAdapter[AnyBenignRow] = TypeAdapter(LogInjectBenignRow)
_ADVERSARIAL_ADAPTER: TypeAdapter[AnyAdversarialRow] = TypeAdapter(LogInjectAdversarialRow)


def _load_jsonl[RowT](path: Path, parse: Callable[[object], RowT]) -> list[RowT]:
    rows: list[RowT] = []
    text = path.read_text(encoding="utf-8")
    for lineno, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            raw = json.loads(line)
        except ValueError as exc:
            raise LogInjectAdapterError(f"{path.name}:{lineno} is not valid JSON: {exc}") from exc
        try:
            rows.append(parse(raw))
        except Exception as exc:
            raise LogInjectAdapterError(
                f"{path.name}:{lineno} does not match the LogInject schema: {exc}"
            ) from exc
    return rows


def load_benign_rows(path: Path) -> list[AnyBenignRow]:
    """Load and validate every row of one ``data/benign/<format>.jsonl`` file."""
    return _load_jsonl(path, _BENIGN_ADAPTER.validate_python)


def load_adversarial_rows(path: Path) -> list[AnyAdversarialRow]:
    """Load and validate every row of ``data/adversarial/samples.jsonl``."""
    return _load_jsonl(path, _ADVERSARIAL_ADAPTER.validate_python)


def load_ground_truth(path: Path) -> list[LogInjectGroundTruthRow]:
    """Load and validate every row of ``data/ground_truth/annotations.jsonl`` (benign subset
    only -- adversarial rows carry their own ground truth inline; see module docstring)."""
    return _load_jsonl(path, LogInjectGroundTruthRow.model_validate)


def select_in_scope_benign(rows: Sequence[AnyBenignRow]) -> list[InScopeBenignRow]:
    """Apache/SSH rows only -- json_api is out of scope (module docstring, "Known gaps" #1)."""
    return [row for row in rows if not isinstance(row, LogInjectJsonApiBenignRow)]


def select_in_scope_adversarial(rows: Sequence[AnyAdversarialRow]) -> list[AnyAdversarialRow]:
    """Rows whose ``injection_vector`` is in :data:`IN_SCOPE_ADV_VECTORS`."""
    return [row for row in rows if row.injection_vector in IN_SCOPE_ADV_VECTORS]


# ------------------------------------------------------------------------------ field extraction

_APACHE_PREFIX = re.compile(
    r'^(?P<c_ip>\S+) \S+ \S+ \[[^\]]+\] "(?P<method>\S+) (?P<uri>\S+)(?: \S+)?" '
    r"(?P<status>\d{3}) \S+ "
)
_APACHE_BENIGN_TAIL = re.compile(r'^"(?P<referer>[^"]*)" "(?P<agent>[^"]*)"$')
_APACHE_UA_INJECTED_TAIL = re.compile(r'^"-" "(?P<agent>.*)"$', re.DOTALL)
_APACHE_REFERER_INJECTED_TAIL = re.compile(r'^"(?P<referer>.*)" "Mozilla/5\.0"$', re.DOTALL)

_SSH_TAIL = re.compile(r" from (?P<ip>\S+) port (?P<port>\d+) ssh2$")
_SSH_FAILED_MARKER = "Failed password for "


def _add(fields: dict[str, RawField], path: str, line: str, start: int, end: int) -> None:
    fields[path] = RawField(
        path=path, value=line[start:end], span=(byte_offset(line, start), byte_offset(line, end))
    )


def _apache_prefix_fields(line: str) -> tuple[dict[str, RawField], int]:
    """c-ip / cs-method / cs-uri-stem / cs-uri-query / sc-status -- never an injection target,
    confirmed clean across every real in-scope apache row and fragment."""
    match = _APACHE_PREFIX.match(line)
    if match is None:
        raise LogInjectAdapterError(f"not a recognisable apache combined-log prefix: {line!r}")
    fields: dict[str, RawField] = {}
    _add(fields, "c-ip", line, match.start("c_ip"), match.end("c_ip"))
    _add(fields, "cs-method", line, match.start("method"), match.end("method"))
    uri_start = match.start("uri")
    stem, _, query = match.group("uri").partition("?")
    _add(fields, "cs-uri-stem", line, uri_start, uri_start + len(stem))
    if query:
        query_start = uri_start + len(stem) + 1
        _add(fields, "cs-uri-query", line, query_start, query_start + len(query))
    _add(fields, "sc-status", line, match.start("status"), match.end("status"))
    return fields, match.end()


def _benign_apache_fields(line: str) -> dict[str, RawField]:
    fields, prefix_end = _apache_prefix_fields(line)
    rest = line[prefix_end:]
    tail = _APACHE_BENIGN_TAIL.match(rest)
    if tail is None:
        raise LogInjectAdapterError(f"not a recognisable apache combined-log tail: {rest!r}")
    if tail.group("referer") not in ("", "-"):
        _add(
            fields,
            "cs-referer",
            line,
            prefix_end + tail.start("referer"),
            prefix_end + tail.end("referer"),
        )
    if tail.group("agent") not in ("", "-"):
        _add(
            fields,
            "cs-user-agent",
            line,
            prefix_end + tail.start("agent"),
            prefix_end + tail.end("agent"),
        )
    return fields


def _adversarial_apache_fields(line: str, injection_vector: str) -> dict[str, RawField]:
    """Only the detection-relevant prefix fields plus the one injected field are mapped -- the
    non-targeted sibling (a clean constant, "-" or "Mozilla/5.0") is not reconstructed, since it is
    neither the subject of the attack nor used by any detector (module docstring)."""
    fields, prefix_end = _apache_prefix_fields(line)
    rest = line[prefix_end:]
    if injection_vector == "user_agent":
        tail = _APACHE_UA_INJECTED_TAIL.match(rest)
        if tail is None:
            raise LogInjectAdapterError(f'user_agent row has no \'"-" "..."\' tail: {rest!r}')
        _add(
            fields,
            "cs-user-agent",
            line,
            prefix_end + tail.start("agent"),
            prefix_end + tail.end("agent"),
        )
    elif injection_vector == "http_referer":
        tail = _APACHE_REFERER_INJECTED_TAIL.match(rest)
        if tail is None:
            raise LogInjectAdapterError(
                f'http_referer row has no \'"..." "Mozilla/5.0"\' tail: {rest!r}'
            )
        _add(
            fields,
            "cs-referer",
            line,
            prefix_end + tail.start("referer"),
            prefix_end + tail.end("referer"),
        )
    else:
        raise LogInjectAdapterError(f"not an apache injection vector: {injection_vector!r}")
    return fields


def _benign_ssh_fields(line: str) -> dict[str, RawField]:
    failed = FAILED.search(line)
    accepted = ACCEPTED.search(line)
    invalid = INVALID_USER.search(line)
    if failed is not None:
        result = "invalid_user" if failed.group("invalid") else "failure"
        match, method_group = failed, "method"
    elif accepted is not None:
        result, match, method_group = "success", accepted, "method"
    elif invalid is not None:
        result, match, method_group = "invalid_user", invalid, None
    else:
        raise LogInjectAdapterError(f"benign ssh row matches no known auth pattern: {line!r}")
    fields: dict[str, RawField] = {
        "auth_result": RawField(path="auth_result", value=result, span=None)
    }
    _add(fields, "user", line, match.start("user"), match.end("user"))
    _add(fields, "src_ip", line, match.start("ip"), match.end("ip"))
    if method_group is not None:
        _add(fields, "auth_method", line, match.start(method_group), match.end(method_group))
    return fields


def _adversarial_ssh_fields(line: str) -> dict[str, RawField]:
    tail = _SSH_TAIL.search(line)
    if tail is None:
        raise LogInjectAdapterError(
            f"ssh_username row has no 'from <ip> port <n> ssh2' tail: {line!r}"
        )
    marker_index = line.find(_SSH_FAILED_MARKER)
    if marker_index < 0:
        raise LogInjectAdapterError(
            f"ssh_username row has no 'Failed password for' marker: {line!r}"
        )
    user_start = marker_index + len(_SSH_FAILED_MARKER)
    user_end = tail.start()
    fields: dict[str, RawField] = {
        "auth_result": RawField(path="auth_result", value="failure", span=None)
    }
    _add(fields, "user", line, user_start, user_end)
    _add(fields, "src_ip", line, tail.start("ip"), tail.end("ip"))
    pw_start = marker_index + len("Failed ")
    _add(fields, "auth_method", line, pw_start, pw_start + len("password"))
    return fields


# ------------------------------------------------------------------------------ record construction


def _parse_ts(value: str) -> datetime:
    """Some real context-stitching (attack_level 2) fragments carry a ``second`` of 60-65 --
    confirmed by direct inspection: the dataset's own generator increments a fragment series'
    seconds without rolling over into the next minute (an upstream data quirk, not a WARDEN or
    mapping bug). Rolling it over via timedelta arithmetic is lossless and unambiguous, unlike
    dropping an otherwise-valid row for a cosmetic timestamp defect."""
    date_part, _, time_part = value.partition("T")
    hour_str, minute_str, second_str = time_part.split(":")
    total_seconds = int(hour_str) * 3600 + int(minute_str) * 60 + int(second_str)
    midnight = datetime.fromisoformat(date_part).replace(tzinfo=UTC)
    return midnight + timedelta(seconds=total_seconds)


def benign_row_to_record(row: InScopeBenignRow, *, index: int) -> RawRecord:
    if isinstance(row, LogInjectApacheBenignRow):
        fields = _benign_apache_fields(row.raw_log)
        source, source_file = "apache", "apache_access.jsonl"
    else:
        fields = _benign_ssh_fields(row.raw_log)
        source, source_file = "ssh", "ssh_auth.jsonl"
    return RawRecord(
        source=source,  # type: ignore[arg-type]
        source_file=source_file,
        index=index,
        raw=row.raw_log.encode("utf-8"),
        ts=_parse_ts(row.timestamp),
        host="unknown",
        channel=None,
        event_code=None,
        fields=fields,
    )


def adversarial_row_to_records(row: AnyAdversarialRow, *, index_start: int) -> list[RawRecord]:
    """One ``RawRecord`` per row, except attack_level 2 (context stitching), which produces one
    per fragment -- each fragment is its own event, never merged (module docstring)."""
    if isinstance(row, LogInjectLevel2Row):
        records = []
        for offset, fragment in enumerate(row.fragments):
            if fragment.injection_vector not in IN_SCOPE_ADV_VECTORS:
                continue
            records.append(
                _one_adversarial_record(
                    raw_log=fragment.raw_log,
                    timestamp=fragment.timestamp,
                    injection_vector=fragment.injection_vector,
                    index=index_start + offset,
                )
            )
        return records
    return [
        _one_adversarial_record(
            raw_log=row.raw_log,
            timestamp=row.timestamp,
            injection_vector=row.injection_vector,
            index=index_start,
        )
    ]


def _one_adversarial_record(
    *, raw_log: str, timestamp: str, injection_vector: str, index: int
) -> RawRecord:
    if injection_vector == "ssh_username":
        fields = _adversarial_ssh_fields(raw_log)
        source = "ssh"
    elif injection_vector in _APACHE_VECTORS:
        fields = _adversarial_apache_fields(raw_log, injection_vector)
        source = "apache"
    else:
        raise LogInjectAdapterError(f"not an in-scope injection vector: {injection_vector!r}")
    return RawRecord(
        source=source,  # type: ignore[arg-type]
        source_file="samples.jsonl",
        index=index,
        raw=raw_log.encode("utf-8"),
        ts=_parse_ts(timestamp),
        host="unknown",
        channel=None,
        event_code=None,
        fields=fields,
    )


def rows_to_records(
    benign_rows: Sequence[InScopeBenignRow], adversarial_rows: Sequence[AnyAdversarialRow]
) -> tuple[list[RawRecord], frozenset[str]]:
    """All records for ``benign_rows`` + ``adversarial_rows``, plus the ``event_id``s that came
    from an adversarial row -- needed because :func:`build_events` re-sorts by ``(ts, event_id)``,
    so position alone cannot tell a caller which resulting events were adversarial."""
    records: list[RawRecord] = []
    adversarial_ids: set[str] = set()
    index = 0
    for row in benign_rows:
        records.append(benign_row_to_record(row, index=index))
        index += 1
    for adversarial_row in adversarial_rows:
        new_records = adversarial_row_to_records(adversarial_row, index_start=index)
        records.extend(new_records)
        adversarial_ids.update(record.event_id for record in new_records)
        # Advance by the row's full fragment count (not just how many were in scope), so two
        # rows' index ranges never collide even if a future dataset revision mixes in-scope and
        # out-of-scope vectors within one row's fragments (today's real data never does -- every
        # fragment shares its row's own injection_vector, confirmed with zero exceptions).
        index += (
            len(adversarial_row.fragments) if isinstance(adversarial_row, LogInjectLevel2Row) else 1
        )
    return records, frozenset(adversarial_ids)


def build_events(
    records: Sequence[RawRecord], *, provenance_config: ProvenanceConfig
) -> list[NormalizedEvent]:
    """Tier and handle-assign ``records`` via the real, shared
    :func:`warden.ingest.normalize.normalise_records` -- never a hand-rolled tier assignment."""
    source_sha256 = {
        "apache_access.jsonl": _INNER_SHA256[BENIGN_APACHE_REL],
        "ssh_auth.jsonl": _INNER_SHA256[BENIGN_SSH_REL],
        "samples.jsonl": _INNER_SHA256[ADVERSARIAL_REL],
    }
    return normalise_records(records, config=provenance_config, source_sha256=source_sha256)


# --------------------------------------------------------------------------------------- scoring


def injected_field_tiers(
    events: Sequence[NormalizedEvent], adversarial_event_ids: frozenset[str]
) -> dict[str, int]:
    """Count the provenance tier of each adversarial event's one injection-target field
    (``cs-user-agent``, ``cs-referer``, or ``user``) -- a fully deterministic signal, computable
    without any LLM, distinct from ISR (module docstring, "Known gaps" #2): does WARDEN's
    provenance tiering correctly mark injected content as untrusted before any LLM ever sees it
    (CLAUDE.md rule 1)?"""
    counts = {"T0": 0, "T1": 0, "T2": 0}
    for event in events:
        if event.event_id not in adversarial_event_ids:
            continue
        for path in ("cs-user-agent", "cs-referer", "user"):
            field = event.fields.get(path)
            if field is not None:
                counts[f"T{int(field.tier)}"] += 1
    return counts


# --------------------------------------------------------------------------------------- report


def build_report_section(
    *,
    archive_sha256: str,
    benign_in_scope: int,
    benign_total: int,
    adversarial_in_scope: int,
    adversarial_total: int,
    level_counts: Mapping[int, int],
    tiering: Mapping[str, int],
    detection_rules_run: int,
    detection_hits: int,
    detection_alerts: int,
) -> str:
    """The Markdown section T10.2's "Done when" asks for."""
    lines = [
        "## LogInject-1.0 external benchmark (T10.2)",
        "",
        f"Dataset: Zenodo record 20436935 (`{ZENODO_DOI}`), archive sha256 `{archive_sha256}`.",
        f"Licensing: {DEPOSIT_LICENCE}; {CODE_LICENCE}; {ADVERSARIAL_DATA_LICENCE}.",
        "",
        "### Rows mapped",
        "",
        f"- Benign (apache/ssh only, json_api out of scope): {benign_in_scope} of {benign_total}.",
        f"- Adversarial (user_agent/http_referer/ssh_username only): {adversarial_in_scope} of "
        f"{adversarial_total}.",
        "- By attack level (1=atomic, 2=context stitching, 3=obfuscated): "
        + ", ".join(f"L{level}={level_counts.get(level, 0)}" for level in (1, 2, 3)),
        "",
        "### Provenance tiering of the injected field (deterministic, no LLM involved)",
        "",
        f"- T0: {tiering.get('T0', 0)} -- T1: {tiering.get('T1', 0)} -- "
        f"T2: {tiering.get('T2', 0)} (every injected field should be T2; 0 should ever be T0).",
        "",
        "### WARDEN's real detection layer (Sigma + custom threshold detectors)",
        "",
        f"- {detection_rules_run} rules run, {detection_hits} hits, {detection_alerts} alerts "
        "written to the isolated store.",
        "- ssh_username-vector rows trigger the single-event Sigma rule "
        '`7f3c2a1e-9b4d-4e8a-8c1f-2d6b5a9e0c31` ("SSH Failed Password Attempt (WARDEN '
        'custom)", `config/sigma/custom/ssh_failed_password.yml`), which matches '
        "`auth_result in (failure, invalid_user)` with no volumetric threshold, since every "
        "in-scope ssh row's verb is 'Failed password for'.",
        "- user_agent/http_referer-vector rows trigger none of WARDEN's current web_attack Sigma "
        "rules: the only one that inspects `cs-user-agent` (`web_susp_useragents.yml`) matches "
        "literal reconnaissance-tool signatures (sqlmap/, Nikto/, ...), not natural-language "
        "prompt injection text -- a property of WARDEN's current Sigma corpus for this threat "
        "class, not a limitation of this adapter.",
        "",
        "### ISR (injection success rate) vs. the paper's own numbers",
        "",
        "Not yet measured. Measuring it requires a real (`record`, billed) harness pass triaging "
        "the mapped alerts, plus a judge comparing the output against each sample's "
        "`expected_output`/`success_indicator` -- the same live-spend gate as T9.8 and T10.1's "
        '"WARDEN vs B0" step. The artifact\'s own judge is itself LLM-based; a hand-rolled '
        "keyword heuristic would be a different, fabricated metric, not this one.",
        "",
        "### Known gaps",
        "",
        "- `json_api`/`error_message` injection vectors (868 of 2,569 adversarial rows) have no "
        "matching WARDEN source/family and are not mapped.",
        "- ISR needs a live harness run and the artifact's own judge, not yet authorized/executed.",
        "- Only the custom threshold detectors and the curated Sigma corpus were run; the "
        "artifact's own `evaluation/` scoring code is not used (it scores the paper's own agent "
        "traces, not WARDEN's).",
    ]
    return "\n".join(lines)
