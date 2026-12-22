"""The Tool Broker: the only path from a graph node to an MCP server (ARCHITECTURE §10, TASKS T5.3).

Each call runs these steps in order. Any step can refuse, and every call ends with one ledger entry:

1. ``check_call`` (TASKS T5.2): node allowlist, argument rules, handles, validated IOCs, case scope.
2. The tool must have a result schema in ``RESULT_MODELS``. Without one, nothing is sent.
3. The cassette (ARCHITECTURE §8.3). A recorded answer is returned with no server started and no
   rate slot used. In ``replay`` mode a miss is refused, and no server is started.
4. The tool's rate limit (``rate_limit_rpm``). A wait is taken only if it fits in the timeout.
5. The call over MCP, bounded by the timeout. The reply must be structured and must match the
   tool's result model. Any extra field is refused, so free text passes only where a model names it.

Nodes call :meth:`ToolBroker.call` synchronously. The MCP sessions are async, so the broker runs
them on a private event loop in its own thread.
"""

from __future__ import annotations

import asyncio
import json
import sys
import threading
import time
from collections import deque
from collections.abc import Callable, Collection, Coroutine, Mapping
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol, TypeVar

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.types import CallToolResult, TextContent
from pydantic import BaseModel, ValidationError

from warden.canonical import canonical_json, sha256_hex
from warden.governance.audit_ledger import AuditLedger
from warden.llm.cassette import Cassette, CassetteMiss
from warden.models.actions import ActionResult
from warden.models.config_models import ToolPolicyConfig
from warden.models.field_analysis import ExtractedIOC
from warden.models.tools import (
    AbuseIPDBResult,
    AssetRecord,
    KBSearchResult,
    LocalTIResult,
    LogonHistoryResult,
    PriorAlertsResult,
    ProcessTreeResult,
    SearchEventsResult,
    VirusTotalResult,
)
from warden.tools.case import CaseScope
from warden.tools.validation import RefusalReason, ToolCallRefused, check_call

RESULT_MODELS: dict[str, type[BaseModel]] = {
    "siem.search_events": SearchEventsResult,
    "siem.process_tree": ProcessTreeResult,
    "siem.prior_alerts": PriorAlertsResult,
    "siem.logon_history": LogonHistoryResult,
    "assets.lookup_host": AssetRecord,
    "assets.lookup_user": AssetRecord,
    "kb.search": KBSearchResult,
    "intel.virustotal_hash": VirusTotalResult,
    "intel.virustotal_ip": VirusTotalResult,
    "intel.virustotal_domain": VirusTotalResult,
    "intel.abuseipdb_ip": AbuseIPDBResult,
    "intel.local_ti": LocalTIResult,
    "response.isolate_host": ActionResult,
    "response.unisolate_host": ActionResult,
    "response.block_external_ip": ActionResult,
    "response.unblock_ip": ActionResult,
    "response.kill_process": ActionResult,
    "response.quarantine_file": ActionResult,
    "response.disable_account": ActionResult,
    "response.enable_account": ActionResult,
    "response.add_to_watchlist": ActionResult,
}
RATE_WINDOW_S = 60.0
_STOP_TIMEOUT_S = 5.0
_MAX_TOOL_NAME = 80
_T = TypeVar("_T")


class ServerUnavailable(RuntimeError):
    """No server is configured under this name, or it would not start."""


@dataclass(frozen=True)
class ServerSpec:
    """How to start one MCP server. ``env`` is added to the MCP default environment, not to the
    whole parent environment, so API keys never reach a server unless named here."""

    args: tuple[str, ...]
    env: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class ToolReply:
    """What a transport returns for one call. ``structured`` is the server's JSON result."""

    structured: dict[str, Any] | None
    is_error: bool


class Transport(Protocol):
    async def call(self, server: str, tool: str, arguments: dict[str, Any]) -> ToolReply: ...

    async def close(self) -> None: ...


@dataclass
class _Connection:
    session: ClientSession
    stop: asyncio.Event
    task: asyncio.Task[None]


async def _serve(
    params: StdioServerParameters,
    ready: asyncio.Future[ClientSession],
    stop: asyncio.Event,
) -> None:
    """Own one stdio session. The MCP contexts are entered and left in this one task, because
    anyio cancel scopes must be exited in the task that entered them."""
    try:
        async with stdio_client(params) as (read, write), ClientSession(read, write) as session:
            await session.initialize()
            if not ready.done():
                ready.set_result(session)
            await stop.wait()
    except Exception as exc:
        if not ready.done():
            ready.set_exception(exc)


def _structured(result: CallToolResult) -> dict[str, Any] | None:
    data: Any = result.structuredContent
    if data is None:
        text = next((item.text for item in result.content if isinstance(item, TextContent)), None)
        if text is None:
            return None
        try:
            data = json.loads(text)
        except ValueError:
            return None
    if not isinstance(data, dict):
        return None
    if set(data) == {"result"} and isinstance(data["result"], dict):
        # FastMCP may wrap a non-model return value under "result". Unwrap it only then.
        return dict(data["result"])
    return dict(data)


class StdioTransport:
    """Long-lived MCP sessions over stdio, one per server, opened on first use.

    A call that fails drops its server's session, and the next call starts a new one. A call that
    times out keeps the session, because the server may still answer it later.
    """

    def __init__(self, servers: Mapping[str, ServerSpec], *, cwd: Path) -> None:
        self._servers = dict(servers)
        self._cwd = cwd
        self._connections: dict[str, _Connection] = {}
        self._starting: dict[str, asyncio.Task[_Connection]] = {}
        self.opened = 0  # sessions started over the life of this transport

    async def call(self, server: str, tool: str, arguments: dict[str, Any]) -> ToolReply:
        connection = await self._connection(server)
        try:
            result = await connection.session.call_tool(tool, arguments)
        except Exception:
            await self._drop(server)
            raise
        return ToolReply(structured=_structured(result), is_error=bool(result.isError))

    async def close(self) -> None:
        for server in list(self._connections):
            await self._drop(server)
        for server in list(self._starting):
            await self._abandon(server)

    async def _connection(self, server: str) -> _Connection:
        existing = self._connections.get(server)
        if existing is not None:
            return existing
        starting = self._starting.get(server)
        if starting is None:
            spec = self._servers.get(server)
            if spec is None:
                raise ServerUnavailable(f"no server named {server!r}")
            starting = asyncio.create_task(self._start(server, spec))
            self._starting[server] = starting
        try:
            # Shielded: a caller that times out while this is still starting must not abort or
            # waste it. The attempt keeps running, and the next call either finds it already
            # done in ``_connections`` or awaits the same (likely close to finished) task,
            # instead of paying subprocess startup cost again (the StdioTransport docstring's
            # "a call that times out keeps the session" promise, extended to cover startup too).
            connection = await asyncio.shield(starting)
        except asyncio.CancelledError:
            raise
        except Exception:
            self._starting.pop(server, None)
            raise
        self._starting.pop(server, None)
        self._connections[server] = connection
        self.opened += 1
        return connection

    async def _start(self, server: str, spec: ServerSpec) -> _Connection:
        params = StdioServerParameters(
            command=sys.executable,
            args=list(spec.args),
            env=dict(spec.env),
            cwd=str(self._cwd),
        )
        ready: asyncio.Future[ClientSession] = asyncio.get_running_loop().create_future()
        stop = asyncio.Event()
        task = asyncio.create_task(_serve(params, ready, stop))
        try:
            session = await ready
        except asyncio.CancelledError:
            stop.set()  # this attempt itself was cancelled (e.g. transport.close()); let it exit
            raise
        except Exception as exc:
            stop.set()
            raise ServerUnavailable(f"server {server!r} did not start") from exc
        return _Connection(session=session, stop=stop, task=task)

    async def _abandon(self, server: str) -> None:
        """Stop a startup attempt nothing claimed, whether it is still running or already done."""
        starting = self._starting.pop(server, None)
        if starting is None:
            return
        starting.cancel()
        try:
            connection = await starting
        except (asyncio.CancelledError, ServerUnavailable):
            return
        connection.stop.set()
        with suppress(Exception):
            await asyncio.wait_for(connection.task, timeout=_STOP_TIMEOUT_S)

    async def _drop(self, server: str) -> None:
        connection = self._connections.pop(server, None)
        if connection is None:
            return
        connection.stop.set()
        with suppress(Exception):  # a dying server may not exit cleanly
            await asyncio.wait_for(connection.task, timeout=_STOP_TIMEOUT_S)


class RateLimiter:
    """A sliding one-minute window per rule. A rule names one tool, or a group: the rule ``K`` also
    covers every tool named ``K_...``, and a group's members share one window, because a provider's
    allowance is per key, not per endpoint (TASKS T5.4). A tool's own rule takes precedence over a
    group rule. A call that would wait longer than its budget is refused rather than held past the
    timeout."""

    def __init__(
        self,
        limits: Mapping[str, int],
        *,
        clock: Callable[[], float],
        sleep: Callable[[float], None],
    ) -> None:
        self._limits = dict(limits)
        self._clock = clock
        self._sleep = sleep
        self._stamps: dict[str, deque[float]] = {}

    def _rule(self, tool: str) -> str | None:
        if tool in self._limits:
            return tool
        groups = [rule for rule in self._limits if tool.startswith(f"{rule}_")]
        return max(groups, key=len) if groups else None

    def acquire(self, tool: str, budget_s: float) -> None:
        rule = self._rule(tool)
        if rule is None:
            return
        limit = self._limits[rule]
        stamps = self._stamps.setdefault(rule, deque())
        waited = 0.0
        while True:
            now = self._clock()
            while stamps and stamps[0] <= now - RATE_WINDOW_S:
                stamps.popleft()
            if len(stamps) < limit:
                stamps.append(now)
                return
            wait = stamps[0] + RATE_WINDOW_S - now
            if waited + wait > budget_s:
                raise ToolCallRefused(RefusalReason.RATE_LIMITED, f"{tool} is over its rate limit")
            self._sleep(wait)
            waited += wait


def _validate(model: type[BaseModel], payload: bytes) -> BaseModel:
    try:
        return model.model_validate_json(payload)
    except ValidationError as exc:
        raise ToolCallRefused(
            RefusalReason.RESULT_INVALID, "the result does not match its schema"
        ) from exc


def _digest(tool: str, arguments: Mapping[str, object]) -> str:
    """A hash of the request for the ledger. The arguments themselves are not stored."""
    return sha256_hex(
        {"tool": tool, "arguments": {str(key): repr(value) for key, value in arguments.items()}}
    )


class ToolBroker:
    """The gate, the limits, the cassette and the ledger for one case. Use it as a context manager,
    or call :meth:`close` when the case is done."""

    def __init__(
        self,
        *,
        policy: ToolPolicyConfig,
        scope: CaseScope,
        iocs: Collection[ExtractedIOC] = (),
        cassette: Cassette,
        ledger: AuditLedger,
        transport: Transport,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
        timeout_s: float | None = None,
    ) -> None:
        self._policy = policy
        self._scope = scope
        self._iocs = list(iocs)
        self._cassette = cassette
        self._ledger = ledger
        self._transport = transport
        self._clock = clock
        self._timeout_s = policy.timeout_s if timeout_s is None else timeout_s
        self._limiter = RateLimiter(policy.rate_limit_rpm, clock=clock, sleep=sleep)
        self._lock = threading.Lock()
        self._closed = False
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(
            target=self._loop.run_forever, name="warden-tool-broker", daemon=True
        )
        self._thread.start()

    def __enter__(self) -> ToolBroker:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    def call(self, node: str, tool: str, arguments: Mapping[str, object]) -> BaseModel:
        """Run one call through every step above. Returns the validated result or raises
        :class:`ToolCallRefused`. Writes exactly one ledger entry, whatever the outcome."""
        started = self._clock()
        digest = _digest(tool, arguments)
        with self._lock:
            try:
                checked = check_call(
                    self._policy,
                    node=node,
                    tool=tool,
                    arguments=arguments,
                    scope=self._scope,
                    iocs=self._iocs,
                )
                model = RESULT_MODELS.get(tool)
                if model is None:
                    raise ToolCallRefused(
                        RefusalReason.NO_RESULT_SCHEMA, f"{tool} has no result schema"
                    )
                try:
                    payload, from_cache = self._cassette.call(
                        kind="tool",
                        provider="mcp",
                        model=tool,
                        request={"tool": tool, "arguments": dict(checked.arguments)},
                        live=lambda: self._live(tool, checked.arguments, started, model),
                    )
                except CassetteMiss as miss:
                    raise ToolCallRefused(
                        RefusalReason.CASSETTE_MISS, f"no recording of {tool} to replay"
                    ) from miss
                result = _validate(model, payload)
            except ToolCallRefused as refused:
                self._log(node, tool, digest, started, refusal=refused.reason)
                raise
            except Exception:
                self._log(node, tool, digest, started, refusal=RefusalReason.INTERNAL)
                raise
            self._log(
                node,
                tool,
                digest,
                started,
                source="cassette" if from_cache else "live",
                payload=payload,
            )
            return result

    def close(self) -> None:
        """Close every server session and stop the broker's event loop. Safe to call twice."""
        if self._closed:
            return
        self._closed = True
        try:
            future = asyncio.run_coroutine_threadsafe(self._transport.close(), self._loop)
            future.result(_STOP_TIMEOUT_S)
        finally:
            self._loop.call_soon_threadsafe(self._loop.stop)
            self._thread.join(_STOP_TIMEOUT_S)
            if not self._thread.is_alive():
                self._loop.close()

    def _run(self, awaitable: Coroutine[Any, Any, _T]) -> _T:
        future = asyncio.run_coroutine_threadsafe(awaitable, self._loop)
        try:
            # The inner timeout is the real limit. This outer wait is only a backstop.
            return future.result(self._timeout_s + _STOP_TIMEOUT_S)
        except TimeoutError:
            future.cancel()
            raise

    def _live(
        self,
        tool: str,
        arguments: Mapping[str, object],
        started: float,
        model: type[BaseModel],
    ) -> bytes:
        server, _, name = tool.partition(".")
        budget = self._timeout_s - (self._clock() - started)
        self._limiter.acquire(tool, budget)
        try:
            reply = self._run(
                asyncio.wait_for(
                    self._transport.call(server, name, dict(arguments)), self._timeout_s
                )
            )
        except ServerUnavailable as exc:
            raise ToolCallRefused(RefusalReason.NO_SERVER, f"no server for {tool}") from exc
        except TimeoutError as exc:
            raise ToolCallRefused(RefusalReason.TIMEOUT, f"{tool} did not answer in time") from exc
        except Exception as exc:
            raise ToolCallRefused(RefusalReason.SERVER_ERROR, f"{tool} failed") from exc
        if reply.is_error:
            raise ToolCallRefused(RefusalReason.SERVER_REFUSED, f"the server refused {tool}")
        if reply.structured is None:
            raise ToolCallRefused(RefusalReason.RESULT_INVALID, f"{tool} replied without a result")
        payload = canonical_json(reply.structured)
        _validate(model, payload)  # checked before it can be recorded, so bad replies never are
        return payload

    def _log(
        self,
        node: str,
        tool: str,
        digest: str,
        started: float,
        *,
        refusal: RefusalReason | None = None,
        source: str | None = None,
        payload: bytes | None = None,
    ) -> None:
        self._ledger.append(
            case_id=self._scope.case_id,
            node=node,
            kind="tool_call",
            data={
                "tool": tool[:_MAX_TOOL_NAME],
                "outcome": "refused" if refusal is not None else "ok",
                "refusal": refusal.value if refusal is not None else None,
                "source": source,
                "request_sha256": digest,
                "response_sha256": sha256_hex(payload) if payload is not None else None,
                "latency_ms": round((self._clock() - started) * 1000),
            },
        )
