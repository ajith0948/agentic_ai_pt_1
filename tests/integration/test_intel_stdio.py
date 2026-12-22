"""The intel server over stdio, through the Tool Broker (TASKS T5.4). Test-first.

A local stub stands in for VirusTotal and AbuseIPDB on 127.0.0.1, so the real intel server runs
with real HTTP, real headers and real timeouts, and nothing leaves the machine.
"""

from __future__ import annotations

import json
import threading
import time
import urllib.parse
from collections.abc import Iterator
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from warden.governance.audit_ledger import AuditLedger
from warden.ingest.event_store import EventStore
from warden.llm.cassette import Cassette
from warden.models.field_analysis import ExtractedIOC
from warden.models.tools import AbuseIPDBResult, LocalTIResult, VirusTotalResult
from warden.paths import get_paths
from warden.tools.broker import ServerSpec, StdioTransport, ToolBroker
from warden.tools.case import CaseScope, load_case_scope
from warden.tools.validation import RefusalReason, ToolCallRefused, load_tool_policy

REAL = get_paths()
POLICY = load_tool_policy(REAL.config / "tool_policy.yaml")
CASE_ID = "case-1"
HASH = "a" * 64
ADDRESS = "203.0.113.7"
SLOW_ADDRESS = "203.0.113.99"  # the stub answers this one after six seconds
SLOW_SECONDS = 6
SLOW_LIMIT_S = 3.0  # the broker's limit for the slow test; server start-up counts toward it
PRIVATE_ADDRESS = "10.1.2.3"
DOMAIN = "updates.example.net"
VT_KEY = "stub-vt-key"
ABUSE_KEY = "stub-ab-key"
FREE_TAG = "SECRET-TAG-XYZ"
FREE_ISP = "SECRET-ISP-ABC"

VT_BODY = {
    "data": {
        "attributes": {
            "last_analysis_stats": {
                "malicious": 9,
                "suspicious": 1,
                "undetected": 50,
                "harmless": 3,
                "timeout": 0,
            },
            "last_analysis_date": 1696334400,
            "tags": [FREE_TAG],
        }
    }
}
ABUSE_BODY = {
    "data": {
        "abuseConfidenceScore": 87,
        "totalReports": 12,
        "countryCode": "RU",
        "isTor": True,
        "isp": FREE_ISP,
    }
}
IOCS = [
    ExtractedIOC(type="sha256", value=HASH, source_handle="$F1"),
    ExtractedIOC(type="ipv4", value=ADDRESS, source_handle="$F2"),
    ExtractedIOC(type="domain", value=DOMAIN, source_handle="$F3"),
    ExtractedIOC(type="ipv4", value=SLOW_ADDRESS, source_handle="$F4"),
    ExtractedIOC(type="ipv4", value=PRIVATE_ADDRESS, source_handle="$F5"),
    ExtractedIOC(type="domain", value="evil.example.net", source_handle="$F6"),
]


@dataclass
class Provider:
    base: str
    seen: list[tuple[str, str]]  # (request path, key header value) for every request


def _handler(seen: list[tuple[str, str]]) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # keep test output quiet
            return

        def do_GET(self) -> None:
            key = self.headers.get("x-apikey") or self.headers.get("Key") or ""
            seen.append((self.path, key))
            parsed = urllib.parse.urlsplit(self.path)
            body: dict[str, Any] | None = None
            if parsed.path.startswith(
                ("/api/v3/files/", "/api/v3/ip_addresses/")
            ) or parsed.path.startswith("/api/v3/domains/"):
                body = VT_BODY
            elif parsed.path == "/api/v2/check":
                address = urllib.parse.parse_qs(parsed.query)["ipAddress"][0]
                if address == SLOW_ADDRESS:
                    time.sleep(SLOW_SECONDS)
                body = ABUSE_BODY
            if body is None:
                self.send_response(404)
                self.end_headers()
                return
            payload = json.dumps(body).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    return Handler


@pytest.fixture
def provider() -> Iterator[Provider]:
    seen: list[tuple[str, str]] = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), _handler(seen))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield Provider(base=f"http://127.0.0.1:{server.server_port}", seen=seen)
    server.shutdown()
    server.server_close()


def _spec(provider: Provider, data_dir: Path, *, keys: bool = True) -> ServerSpec:
    env = {
        "WARDEN_VT_BASE_URL": f"{provider.base}/api/v3",
        "WARDEN_ABUSEIPDB_BASE_URL": f"{provider.base}/api/v2",
        "WARDEN_DATA_DIR": str(data_dir),
    }
    if keys:
        env |= {"VT_API_KEY": VT_KEY, "ABUSEIPDB_API_KEY": ABUSE_KEY}
    return ServerSpec(args=("-m", "warden.tools.servers.intel_server"), env=env)


@pytest.fixture
def case_dir(case_data_dir: Path) -> Path:
    """The synthetic case from conftest, plus a local TI fixture with one malicious indicator."""
    ti = case_data_dir / "ti"
    ti.mkdir()
    (ti / "local_ti.json").write_text(
        json.dumps({"evil.example.net": {"verdict": "malicious", "score": 90}}),
        encoding="utf-8",
    )
    return case_data_dir


@pytest.fixture
def scope(case_dir: Path) -> CaseScope:
    return load_case_scope(EventStore(case_dir / "warden.sqlite"), CASE_ID)


def _broker(
    scope: CaseScope,
    *,
    transport: StdioTransport,
    ledger: AuditLedger,
    cassette: Cassette,
    timeout_s: float | None = None,
) -> ToolBroker:
    return ToolBroker(
        policy=POLICY,
        scope=scope,
        iocs=IOCS,
        cassette=cassette,
        ledger=ledger,
        transport=transport,
        timeout_s=timeout_s,
    )


def test_the_intel_tools_answer_through_the_broker(
    provider: Provider, scope: CaseScope, case_dir: Path, tmp_path: Path
) -> None:
    ledger = AuditLedger(tmp_path / "ledger.jsonl")
    transport = StdioTransport({"intel": _spec(provider, case_dir)}, cwd=REAL.root)
    cassette = Cassette(tmp_path / "llm.sqlite", mode="live")
    with _broker(scope, transport=transport, ledger=ledger, cassette=cassette) as broker:
        vt_hash = broker.call("gather", "intel.virustotal_hash", {"value": HASH})
        vt_ip = broker.call("gather", "intel.virustotal_ip", {"value": ADDRESS})
        vt_domain = broker.call("gather", "intel.virustotal_domain", {"value": DOMAIN})
        abuse = broker.call("gather", "intel.abuseipdb_ip", {"value": ADDRESS})
        local = broker.call("gather", "intel.local_ti", {"value": "evil.example.net"})

    assert isinstance(vt_hash, VirusTotalResult)
    assert (vt_hash.kind, vt_hash.malicious) == ("file", 9)
    assert isinstance(vt_ip, VirusTotalResult)
    assert vt_ip.kind == "ip"
    assert isinstance(vt_domain, VirusTotalResult)
    assert vt_domain.kind == "domain"
    assert isinstance(abuse, AbuseIPDBResult)
    assert (abuse.abuse_confidence, abuse.country, abuse.is_tor) == (87, "RU", True)
    assert local == LocalTIResult(found=True, verdict="malicious", score=90)
    assert ledger.verify().ok


def test_free_text_from_the_providers_stays_out_of_results_and_the_ledger(
    provider: Provider, scope: CaseScope, case_dir: Path, tmp_path: Path
) -> None:
    ledger = AuditLedger(tmp_path / "ledger.jsonl")
    transport = StdioTransport({"intel": _spec(provider, case_dir)}, cwd=REAL.root)
    with _broker(
        scope,
        transport=transport,
        ledger=ledger,
        cassette=Cassette(tmp_path / "llm.sqlite", mode="live"),
    ) as broker:
        vt = broker.call("gather", "intel.virustotal_hash", {"value": HASH})
        abuse = broker.call("gather", "intel.abuseipdb_ip", {"value": ADDRESS})
    # The provider sent both strings, so the stripping is what keeps them out.
    assert FREE_TAG not in vt.model_dump_json()
    assert FREE_ISP not in abuse.model_dump_json()
    ledger_text = ledger.path.read_text(encoding="utf-8")
    assert FREE_TAG not in ledger_text
    assert FREE_ISP not in ledger_text


def test_the_key_reaches_the_provider_in_its_header_and_never_the_ledger(
    provider: Provider, scope: CaseScope, case_dir: Path, tmp_path: Path
) -> None:
    ledger = AuditLedger(tmp_path / "ledger.jsonl")
    transport = StdioTransport({"intel": _spec(provider, case_dir)}, cwd=REAL.root)
    with _broker(
        scope,
        transport=transport,
        ledger=ledger,
        cassette=Cassette(tmp_path / "llm.sqlite", mode="live"),
    ) as broker:
        broker.call("gather", "intel.virustotal_hash", {"value": HASH})
        broker.call("gather", "intel.abuseipdb_ip", {"value": ADDRESS})
    keys = {key for _path, key in provider.seen}
    assert keys == {VT_KEY, ABUSE_KEY}
    ledger_text = ledger.path.read_text(encoding="utf-8")
    assert VT_KEY not in ledger_text
    assert ABUSE_KEY not in ledger_text


def test_a_private_address_is_never_sent_to_abuseipdb(
    provider: Provider, scope: CaseScope, case_dir: Path, tmp_path: Path
) -> None:
    ledger = AuditLedger(tmp_path / "ledger.jsonl")
    transport = StdioTransport({"intel": _spec(provider, case_dir)}, cwd=REAL.root)
    with (
        _broker(
            scope,
            transport=transport,
            ledger=ledger,
            cassette=Cassette(tmp_path / "llm.sqlite", mode="live"),
        ) as broker,
        pytest.raises(ToolCallRefused) as refused,
    ):
        broker.call("gather", "intel.abuseipdb_ip", {"value": PRIVATE_ADDRESS})
    assert refused.value.reason is RefusalReason.INTERNAL_ADDRESS
    assert all(PRIVATE_ADDRESS not in path for path, _key in provider.seen)


def test_the_virustotal_limit_is_shared_across_its_three_endpoints(
    provider: Provider, scope: CaseScope, case_dir: Path, tmp_path: Path
) -> None:
    ledger = AuditLedger(tmp_path / "ledger.jsonl")
    transport = StdioTransport({"intel": _spec(provider, case_dir)}, cwd=REAL.root)
    with _broker(
        scope,
        transport=transport,
        ledger=ledger,
        cassette=Cassette(tmp_path / "llm.sqlite", mode="live"),
    ) as broker:
        for tool, value in [
            ("intel.virustotal_hash", HASH),
            ("intel.virustotal_ip", ADDRESS),
            ("intel.virustotal_domain", DOMAIN),
            ("intel.virustotal_hash", HASH),
        ]:
            broker.call("gather", tool, {"value": value})
        # Four requests in one minute is the key's whole allowance: a fifth is refused, not sent.
        with pytest.raises(ToolCallRefused) as fifth:
            broker.call("gather", "intel.virustotal_ip", {"value": ADDRESS})
    assert fifth.value.reason is RefusalReason.RATE_LIMITED
    assert len(provider.seen) == 4


def test_a_slow_provider_is_refused_on_timeout_and_the_next_call_still_works(
    provider: Provider, scope: CaseScope, case_dir: Path, tmp_path: Path
) -> None:
    ledger = AuditLedger(tmp_path / "ledger.jsonl")
    transport = StdioTransport({"intel": _spec(provider, case_dir)}, cwd=REAL.root)
    with _broker(
        scope,
        transport=transport,
        ledger=ledger,
        cassette=Cassette(tmp_path / "llm.sqlite", mode="live"),
        timeout_s=SLOW_LIMIT_S,
    ) as broker:
        with pytest.raises(ToolCallRefused) as slow:
            broker.call("gather", "intel.abuseipdb_ip", {"value": SLOW_ADDRESS})
        assert slow.value.reason is RefusalReason.TIMEOUT
        local = broker.call("gather", "intel.local_ti", {"value": "evil.example.net"})
    assert isinstance(local, LocalTIResult)
    assert "timeout" in [e.data["refusal"] for e in ledger.read_all()]


def test_a_missing_key_is_refused_without_sending_a_request(
    provider: Provider, scope: CaseScope, case_dir: Path, tmp_path: Path
) -> None:
    ledger = AuditLedger(tmp_path / "ledger.jsonl")
    transport = StdioTransport({"intel": _spec(provider, case_dir, keys=False)}, cwd=REAL.root)
    with (
        _broker(
            scope,
            transport=transport,
            ledger=ledger,
            cassette=Cassette(tmp_path / "llm.sqlite", mode="live"),
        ) as broker,
        pytest.raises(ToolCallRefused) as refused,
    ):
        broker.call("gather", "intel.virustotal_hash", {"value": HASH})
    assert refused.value.reason is RefusalReason.SERVER_REFUSED
    assert provider.seen == []


def test_replay_answers_without_starting_the_intel_server_or_calling_the_provider(
    provider: Provider, scope: CaseScope, case_dir: Path, tmp_path: Path
) -> None:
    ledger = AuditLedger(tmp_path / "ledger.jsonl")
    path = tmp_path / "llm.sqlite"
    recorder = StdioTransport({"intel": _spec(provider, case_dir)}, cwd=REAL.root)
    with _broker(
        scope, transport=recorder, ledger=ledger, cassette=Cassette(path, mode="record")
    ) as first_run:
        first = [
            first_run.call("gather", "intel.virustotal_hash", {"value": HASH}),
            first_run.call("gather", "intel.local_ti", {"value": "evil.example.net"}),
        ]
    requests_while_recording = len(provider.seen)

    silent = StdioTransport({}, cwd=REAL.root)
    with _broker(
        scope, transport=silent, ledger=ledger, cassette=Cassette(path, mode="replay")
    ) as second_run:
        second = [
            second_run.call("gather", "intel.virustotal_hash", {"value": HASH}),
            second_run.call("gather", "intel.local_ti", {"value": "evil.example.net"}),
        ]
    assert second == first
    assert silent.opened == 0
    assert len(provider.seen) == requests_while_recording
