"""The dashboard's web server (ARCHITECTURE §12.9).

It answers on 127.0.0.1 only and has no login, so it must not be reachable from another computer
or from a web page the user has open:

* the ``Host`` header must be this server's own address, which stops DNS rebinding;
* a change needs the header ``X-Warden: 1`` and, if there is an ``Origin``, our own. Another site
  can send neither without asking first, and nothing here ever allows it;
* the page may load scripts, styles and data from this server only.

Logs hold text written by attackers. The page puts it on screen as text, never as markup.
"""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Callable
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Final
from urllib.parse import parse_qs, urlsplit

from pydantic import BaseModel, ValidationError

from warden.console.collect import ConsoleError, load_run, run_names, sealed_results
from warden.console.health import PcMeter, checks
from warden.console.status import StatusBook
from warden.models.console import ConsoleRun, HealthCheck, StatusChange

HOST: Final = "127.0.0.1"
PORT: Final = 8765
_STATIC = Path(__file__).parent / "static"
_FILES: Final = {  # the only files that can be asked for
    "/": ("index.html", "text/html; charset=utf-8"),
    "/app.css": ("app.css", "text/css; charset=utf-8"),
    "/charts.js": ("charts.js", "text/javascript; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
}
_HEADERS: Final = {
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
        "img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cache-Control": "no-store",
}
_BODY_LIMIT = 2_000
_HEALTH_SECONDS = 30.0


class Console:
    """What the server knows. Runs do not change, so each is read once."""

    def __init__(self, health: Callable[[], list[HealthCheck]] = checks) -> None:
        self.book = StatusBook()
        self.meter = PcMeter()
        self._health = health
        self._checked: tuple[float, list[HealthCheck]] | None = None
        self._runs: dict[str, ConsoleRun] = {}
        self._run_lock, self._health_lock = threading.Lock(), threading.Lock()

    def run(self, run_id: str) -> ConsoleRun:
        with self._run_lock:
            if run_id not in self._runs:
                self._runs[run_id] = load_run(run_id)
            found = self._runs[run_id]
        return self.book.apply(found)

    def health(self) -> list[HealthCheck]:
        with self._health_lock:
            now = time.monotonic()
            if self._checked is None or now - self._checked[0] > _HEALTH_SECONDS:
                self._checked = (now, self._health())
            return self._checked[1]

    def change(self, change: StatusChange) -> None:
        if change.incident_id not in {i.incident_id for i in self.run(change.run_id).incidents}:
            raise ConsoleError("no such incident")
        self.book.save(change)


def _json(value: BaseModel | list[Any]) -> bytes:
    if isinstance(value, BaseModel):
        return value.model_dump_json().encode()
    return json.dumps([row.model_dump(mode="json") for row in value]).encode()


class _Handler(BaseHTTPRequestHandler):
    server: ConsoleServer
    server_version = "WARDEN"
    sys_version = ""
    timeout = 30

    def log_message(self, format: str, *args: Any) -> None:
        """Quiet. A request line could hold anything."""

    def _send(self, status: HTTPStatus, body: bytes, kind: str = "application/json") -> None:
        self.send_response(status)
        for name, value in _HEADERS.items():
            self.send_header(name, value)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _refuse(self, status: HTTPStatus, reason: str) -> None:
        self.close_connection = True
        self._send(status, json.dumps({"error": reason}).encode())

    def _ours(self) -> bool:
        return self.headers.get_all("Host") in [[name] for name in self.server.names]

    def do_GET(self) -> None:
        if not self._ours():
            return self._refuse(HTTPStatus.FORBIDDEN, "wrong address")
        url = urlsplit(self.path)
        if url.path in _FILES:
            name, kind = _FILES[url.path]
            return self._send(HTTPStatus.OK, (_STATIC / name).read_bytes(), kind)
        console = self.server.console
        answers: dict[str, Callable[[], BaseModel | list[Any]]] = {
            "/api/runs": lambda: list(run_names()),
            "/api/run": lambda: console.run(parse_qs(url.query).get("id", [""])[0]),
            "/api/results": lambda: list(sealed_results()),
            "/api/health": lambda: list(console.health()),
            "/api/pc": console.meter.read,
        }
        if url.path not in answers:
            return self._refuse(HTTPStatus.NOT_FOUND, "nothing here")
        return self._answer(lambda: _json(answers[url.path]()))

    def do_POST(self) -> None:
        origin = self.headers.get("Origin")
        own = origin is None or origin in {f"http://{name}" for name in self.server.names}
        if not (self._ours() and own and self.headers.get("X-Warden") == "1"):
            return self._refuse(HTTPStatus.FORBIDDEN, "not from the dashboard")
        if self.path != "/api/incident":
            return self._refuse(HTTPStatus.NOT_FOUND, "nothing here")
        size = self.headers.get("Content-Length", "")
        if not (size.isascii() and size.isdigit() and int(size) <= _BODY_LIMIT):
            return self._refuse(HTTPStatus.BAD_REQUEST, "bad size")
        body = self.rfile.read(int(size))

        def save() -> bytes:
            self.server.console.change(StatusChange.model_validate_json(body))
            return b'{"saved": true}'

        return self._answer(save)

    def _answer(self, make: Callable[[], bytes]) -> None:
        try:
            body = make()
        except ConsoleError as exc:
            return self._refuse(HTTPStatus.NOT_FOUND, str(exc))
        except ValidationError:
            return self._refuse(HTTPStatus.BAD_REQUEST, "not a valid change")
        except Exception as exc:  # the message could quote a log
            return self._refuse(HTTPStatus.INTERNAL_SERVER_ERROR, f"failed ({type(exc).__name__})")
        return self._send(HTTPStatus.OK, body)


class ConsoleServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False  # on Windows it would let two servers share a port

    def __init__(self, port: int = PORT, console: Console | None = None) -> None:
        super().__init__((HOST, port), _Handler)
        self.console = console or Console()
        self.port = int(self.server_address[1])
        self.names = (f"{HOST}:{self.port}", f"localhost:{self.port}")

    @property
    def url(self) -> str:
        return f"http://{HOST}:{self.port}/"
