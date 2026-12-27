"""Small application-side adapter. Standard library only, no automatic networking.

Keep role and decision assignments inside the server, after authorization. Neither
URI nor user input is an event field. The sink receives one bounded JSONL row.
"""

import json
import re
import time
from collections.abc import Callable
from contextlib import suppress
from secrets import token_hex

MAX_LINE = 512  # Same limit as the collector, excluding the optional LF.


def _event_fields(pairs):
    if len(pairs) != 4:
        raise ValueError("Expected four SDK fields")
    return dict(pairs)  # The exact set of four unique names is checked below.


# Slots are stable on disk to keep old traffic profiles readable.
SLOTS = {
    "home": "home",
    "read": "catalog",
    "session": "session",
    "login": "login",
    "logout": "logout",
    "list": "orders",
    "write": "checkout",
    "export": "export",
    "other": "other",
}
OPERATION = re.compile(r"[a-z][a-z0-9_-]{0,23}(?:\.[a-z][a-z0-9_-]{0,23}){0,2}")
ROLE = re.compile(r"[a-z][a-z0-9_-]{0,31}")
HEADERS = ("X-Panicless-Action", "X-Panicless-Role", "X-Panicless-Decision", "X-Panicless-Ref")
PRIVATE = frozenset(n.lower().encode() for n in HEADERS)


def row(action: str, status: int, elapsed_ms: int) -> bytes:
    if (
        type(action) is not str
        or action not in SLOTS
        or type(status) is not int
        or not 100 <= status <= 599
        or type(elapsed_ms) is not int
        or not 0 <= elapsed_ms <= 86_400_000
    ):
        raise ValueError("Invalid event")
    event = {"action": SLOTS[action], "status": status, "upstream": True, "elapsed_ms": elapsed_ms}
    return (json.dumps(event, separators=(",", ":")) + "\n").encode()


def decision_headers(operation: str, role: str, decision: str, status: int) -> dict[str, str]:
    if (
        not OPERATION.fullmatch(operation)
        or not ROLE.fullmatch(role)
        or type(status) is not int
        or not (
            (decision == "allow" and 200 <= status < 300)
            or (decision == "deny" and status in (401, 403))
        )
    ):
        raise ValueError("Invalid application decision")
    return dict(zip(HEADERS, (operation, role, decision, token_hex(16)), strict=True))


class Traffic:
    """ASGI middleware for FastAPI / Starlette. Configure one local nonblocking sink."""

    def __init__(self, app, *, routes: dict[tuple[str, str], str], sink: Callable[[bytes], None]):
        if any(v not in SLOTS for v in routes.values()) or not callable(sink):
            raise ValueError("Invalid mapping or sink")
        self.app, self.routes, self.sink = app, dict(routes), sink

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        # Discard inbound assertions even when mounted without the proxy.
        safe = {
            **scope,
            "headers": [(k, v) for k, v in scope.get("headers", []) if k.lower() not in PRIVATE],
        }
        started = time.monotonic_ns()
        status = None

        async def watch(message):
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
            await send(message)

        try:
            return await self.app(safe, receive, watch)
        finally:
            # Exclude unbound routes, including health checks and the evidence path.
            route = getattr(safe.get("route"), "path", None)
            action = self.routes.get((safe["method"], route or safe["path"]))
            if action and status is not None:
                # A sink failure must not change the HTTP response.
                with suppress(Exception):
                    self.sink(row(action, status, (time.monotonic_ns() - started) // 1_000_000))


def envelope(
    *, project: str, environment: str, ingress: str, deployment: str, build: str, event: bytes
) -> bytes:
    """Tag a validated row using the application's immutable deployment context."""
    tags = (project, environment, deployment, build)
    if ingress not in ("web", "onion") or not all(
        re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._:-]{0,95}", t) for t in tags
    ):
        raise ValueError("Invalid deployment labels")
    if not isinstance(event, (str, bytes, bytearray)) or len(event) > MAX_LINE + 1:
        raise ValueError("Expected one bounded SDK event")
    text = event if isinstance(event, str) else event.decode("utf-8")
    line = text.removesuffix("\n")
    if len(line.encode("utf-8")) > MAX_LINE or "\n" in line:
        raise ValueError("Expected one bounded SDK event")
    value = json.loads(line, object_pairs_hook=_event_fields)
    if (
        not isinstance(value, dict)
        or set(value) != {"action", "status", "upstream", "elapsed_ms"}
        or value["upstream"] is not True
        or value["action"] not in SLOTS.values()
    ):
        raise ValueError("Expected an SDK event")
    kind = next(k for k, v in SLOTS.items() if v == value["action"])
    checked = json.loads(row(kind, value["status"], value["elapsed_ms"]))
    data = {
        "project": project,
        "environment": environment,
        "deployment": deployment,
        "build": build,
        "ingress": ingress,
        "event": checked,
    }
    return (json.dumps(data, separators=(",", ":")) + "\n").encode()
