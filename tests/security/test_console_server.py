"""The dashboard's server answers this computer's own page and nobody else (ARCHITECTURE §12.9)."""

from __future__ import annotations

import http.client
import json
import re
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from warden.console import server as console_server
from warden.console.collect import ConsoleError, group_incidents
from warden.console.server import Console, ConsoleServer
from warden.console.status import StatusBook
from warden.models.console import ConsoleItem, ConsoleRun, HealthCheck, StatusChange

STATIC = Path(console_server.__file__).parent / "static"
RUN = "20260101T000000Z-abcdef"


def _run(run_id: str) -> ConsoleRun:
    if run_id != RUN:
        raise ConsoleError("no such run")
    item = ConsoleItem(
        item_id="a",
        kind="web",
        source="s",
        system="<b>web</b>",
        title="t",
        attack_type="x",
        group="scan",
        verdict="attack",
        rules=None,
        ml="attack",
        agents="attack",
        truth=None,
        score=80,
        priority="high",
        evidence="<script>alert(1)</script>",
    )
    items, incidents = group_incidents(RUN, [item])
    return ConsoleRun(
        run_id=RUN,
        title="t",
        kind="own",
        made=None,
        events=1,
        alerts=1,
        files=[],
        notes=[],
        items=items,
        incidents=incidents,
    )


@pytest.fixture
def server(tmp_data_dir: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[ConsoleServer]:
    monkeypatch.setattr(console_server, "load_run", _run)
    healthy = [HealthCheck(name="n", ok=True, detail="d")]
    running = ConsoleServer(0, Console(health=lambda: healthy))
    threading.Thread(target=running.serve_forever, daemon=True).start()
    yield running
    running.shutdown()
    running.server_close()


def _ask(
    server: ConsoleServer,
    path: str,
    *,
    method: str = "GET",
    host: str | None = None,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    connection = http.client.HTTPConnection("127.0.0.1", server.port, timeout=10)
    connection.putrequest(method, path, skip_host=True)
    connection.putheader("Host", host or f"127.0.0.1:{server.port}")
    for name, value in (headers or {}).items():
        connection.putheader(name, value)
    if body is not None:
        connection.putheader("Content-Length", str(len(body)))
    connection.endheaders(body)
    answer = connection.getresponse()
    found = answer.status, dict(answer.getheaders()), answer.read()
    connection.close()
    return found


def _change(server: ConsoleServer, **changes: Any) -> bytes:
    incident = _run(RUN).incidents[0].incident_id
    values = {"run_id": RUN, "incident_id": incident, "status": "resolved"} | changes
    return json.dumps(values).encode()


OWN = {"X-Warden": "1"}


def test_it_listens_on_this_computer_only(server: ConsoleServer) -> None:
    assert server.server_address[0] == "127.0.0.1"


@pytest.mark.parametrize("path", ["/", "/api/runs", "/api/run?id=" + RUN])
@pytest.mark.parametrize("host", ["evil.example", "evil.example:8765", "127.0.0.1", "127.0.0.1:1"])
def test_another_name_is_refused(server: ConsoleServer, path: str, host: str) -> None:
    status, _, body = _ask(server, path, host=host)
    assert status == 403
    assert b"script" not in body


def test_every_answer_carries_the_safety_headers(server: ConsoleServer) -> None:
    for path in ("/", "/app.js", "/api/run?id=" + RUN, "/nothing"):
        headers = _ask(server, path)[1]
        policy = headers["Content-Security-Policy"]
        assert "default-src 'none'" in policy
        assert "script-src 'self';" in policy
        assert "unsafe" not in policy
        assert "frame-ancestors 'none'" in policy
        assert headers["X-Content-Type-Options"] == "nosniff"
        assert "Access-Control-Allow-Origin" not in headers


@pytest.mark.parametrize(
    "path",
    ["/../server.py", "/static/app.js", "/%2e%2e/server.py", "/app.js/..", "/.env", "/api"],
)
def test_only_listed_files_exist(server: ConsoleServer, path: str) -> None:
    assert _ask(server, path)[0] == 404


def test_log_text_is_sent_as_data(server: ConsoleServer) -> None:
    status, headers, body = _ask(server, "/api/run?id=" + RUN)
    assert status == 200
    assert headers["Content-Type"] == "application/json"
    assert json.loads(body)["items"][0]["evidence"] == "<script>alert(1)</script>"
    assert _ask(server, "/api/run?id=../x")[0] == 404


def test_a_status_is_saved(server: ConsoleServer) -> None:
    status, _, _ = _ask(server, "/api/incident", method="POST", body=_change(server), headers=OWN)
    assert status == 200
    run = json.loads(_ask(server, "/api/run?id=" + RUN)[2])
    assert run["incidents"][0]["status"] == "resolved"


@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"X-Warden": "0"},
        OWN | {"Origin": "https://evil.example"},
        OWN | {"Origin": "null"},
    ],
)
def test_another_site_cannot_change_anything(
    server: ConsoleServer, headers: dict[str, str]
) -> None:
    status, _, _ = _ask(
        server, "/api/incident", method="POST", body=_change(server), headers=headers
    )
    assert status == 403
    assert not server.console.book.path.exists()


@pytest.mark.parametrize(
    ("body", "status"),
    [
        (b"{}", 400),
        (b"not json", 400),
        (b"x" * 3000, 400),
        (json.dumps({"run_id": "x", "incident_id": "0" * 16, "status": "open"}).encode(), 404),
        (json.dumps({"run_id": RUN, "incident_id": "0" * 16, "status": "open"}).encode(), 404),
    ],
)
def test_a_bad_change_is_refused(server: ConsoleServer, body: bytes, status: int) -> None:
    assert _ask(server, "/api/incident", method="POST", body=body, headers=OWN)[0] == status
    assert not server.console.book.path.exists()


def test_a_failure_does_not_quote_a_log(
    server: ConsoleServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail(run_id: str) -> ConsoleRun:
        raise RuntimeError("SECRET from a log")

    monkeypatch.setattr(console_server, "load_run", fail)
    status, _, body = _ask(server, "/api/run?id=x")
    assert status == 500
    assert b"SECRET" not in body


def test_broken_statuses_are_not_overwritten(tmp_data_dir: Path) -> None:
    book = StatusBook()
    book.path.parent.mkdir(parents=True)
    book.path.write_text("{broken", encoding="utf-8")
    with pytest.raises(ConsoleError):
        book.save(StatusChange(run_id=RUN, incident_id="0" * 16, status="open"))
    assert book.path.read_text(encoding="utf-8") == "{broken"


def test_the_page_never_turns_text_into_markup_and_loads_nothing_from_outside() -> None:
    scripts = "".join(path.read_text(encoding="utf-8") for path in STATIC.glob("*.js"))
    for word in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(",
                 "new Function", "srcdoc", "DOMParser", "setHTML"):  # fmt: skip
        assert word not in scripts, word
    outside = re.compile(r"https?://(?!www\.w3\.org/2000/svg)")
    for path in STATIC.iterdir():
        assert not outside.search(path.read_text(encoding="utf-8")), path.name
    page = (STATIC / "index.html").read_text(encoding="utf-8")
    assert not re.search(r"<script(?! src=\"/)", page)
    assert " style=" not in page
