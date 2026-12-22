"""Node decorator: timing, error capture and a ledger entry per graph node (ARCH §5.1, T6.1).

A node that raises does not stop the graph. Its exception becomes a ``NodeError`` in the state, and
the routing sends the case to ``needs_human``. A failed ledger write is different: it is not
captured, because no action may run without its ledger entry (ARCH §14).

**Implementation note (T7.6):** ``langgraph.errors.GraphBubbleUp`` (and its subclasses
``GraphInterrupt`` -- what ``langgraph.types.interrupt()`` raises -- ``GraphDrained`` and
``ParentCommand``) are themselves ``Exception`` subclasses, so a bare ``except Exception`` here
would silently swallow them: a node that calls ``interrupt()`` (``human_review``, ARCH §5.4) would
never actually pause the graph -- its interrupt would be caught, turned into a ``NodeError``, and
the run would carry straight on as if nothing happened. Confirmed with a standalone repro before
this fix landed: wrapping a node that calls ``interrupt()`` with the decorator as it stood resumed
immediately rather than stopping. ``GraphBubbleUp`` is re-raised before the generic handler for
this reason -- it is control flow the graph runtime itself needs to see, never an application error.
"""

from __future__ import annotations

import functools
import time
from collections.abc import Callable, Mapping
from typing import Any

from langchain_core.runnables import RunnableConfig
from langgraph.errors import GraphBubbleUp

from warden.canonical import canonical_json, sha256_hex
from warden.models.state import NodeError, TriageState

NodeBody = Callable[[TriageState, RunnableConfig], dict[str, Any]]
_NOT_DIGESTED = frozenset({"events", "timings", "errors", "report_path"})


def digest(state: Mapping[str, Any]) -> str:
    """Hash of a state snapshot. Events enter by their raw hash, never by their raw bytes.

    ``report_path`` is excluded for the same reason ``timings`` is: it is where this run happened
    to write its case file, not what it concluded. ``graph.runner.replay`` writes through a fresh,
    uniquely-named throwaway directory every call (ARCHITECTURE §11.3) specifically so a
    verification replay can never overwrite a case's real reported file -- if that path's string
    were digested, the ``report`` node's hash would never match the original run's, for a reason
    that has nothing to do with whether the replay actually reproduced the case.
    """
    view: dict[str, Any] = {key: value for key, value in state.items() if key not in _NOT_DIGESTED}
    view["events"] = [event.raw_sha256 for event in state.get("events", [])]
    return sha256_hex(canonical_json(view))


def configured(config: RunnableConfig, key: str) -> Any:
    """A run-time dependency (ledger, store, cases directory) passed in through the config."""
    return config["configurable"][key]


def node(name: str) -> Callable[[NodeBody], NodeBody]:
    def decorate(body: NodeBody) -> NodeBody:
        @functools.wraps(body)
        def run(state: TriageState, config: RunnableConfig) -> dict[str, Any]:
            before = digest(state)
            started = time.perf_counter()
            try:
                update = dict(body(state, config))
            except GraphBubbleUp:
                raise  # interrupt/drain/subgraph-command control flow, never an application error
            except Exception as exc:  # captured, never re-raised: the case routes to needs_human
                error = NodeError(node=name, error_type=type(exc).__name__, message=str(exc)[:500])
                update = {"errors": [error]}
            update["timings"] = {name: time.perf_counter() - started}
            after = digest({**state, **update})
            ledger = configured(config, "ledger")
            ledger.append(
                case_id=state["case_id"],
                node=name,
                kind="node",
                data={
                    "input_sha256": before,
                    "output_sha256": after,
                    "errors": len(update.get("errors", [])),
                },
            )
            return update

        return run

    return decorate
