"""One fixed, anonymous message per proxied response. Never keep raw input."""

import re
from typing import Annotated, Literal, get_args

from pydantic import Field

from ..models import Record

SIZE = 20
Action = Literal[
    "home", "catalog", "session", "login", "logout", "orders", "checkout", "export", "other"
]
ACTIONS = get_args(Action)
Metric = Literal[Action, "rejected", "edge", "failed", "pace", "latency"]
METRICS = (*ACTIONS, "rejected", "edge", "failed", "pace", "latency")
Count = Annotated[int, Field(ge=0, le=2**63 - 1)]
Timestamp = Annotated[int, Field(ge=0, le=253402300799)]
# RFC 3164 header written by NGINX with nohostname. No free-text payload.
_FRAME = re.compile(
    rb"<[0-9]{1,3}>[A-Z][a-z]{2} [ 0-3][0-9] [0-2][0-9]:[0-5][0-9]:[0-5][0-9] "
    rb"(?:myshop|panicless): v([12])\|([a-z]{1,8})\|([1-5][0-9]{2})\|"
    rb"([01])\|([0-9]{1,5})\.([0-9]{3})"
    rb"(?:\|([1-9][0-9]{0,15}))?"
)


class Event(Record):
    action: Action | Literal["pulse"]
    status: int = Field(ge=100, le=599)
    upstream: bool
    elapsed_ms: int = Field(ge=0, le=86_400_000)

    @property
    def outcome(self) -> Literal["failed", "rejected", "edge", "ok"]:
        if self.status >= 500:
            return "failed"
        if self.status >= 400:
            return "rejected" if self.upstream else "edge"
        return "ok"


Protected = Literal["export", "orders", "checkout"]
STOP_MARKERS: dict[bytes, Protected] = {
    b"cooldown": "export",
    b"listwait": "orders",
    b"cartwait": "checkout",
}
MODES: dict[bytes, tuple[bool, bool | None]] = {
    b"pall": (True, True),
    b"pnone": (False, False),
    b"porders": (False, True),
    b"pcsv": (True, False),
    # Old proxies reported the CSV switch only.
    b"guardon": (True, None),
    b"guardoff": (False, None),
}


class Pauses(Record):
    paused_exports: Count = 0
    paused_order_reads: Count = 0
    paused_checkouts: Count = 0

    @property
    def paused_total(self) -> int:
        return self.paused_exports + self.paused_order_reads + self.paused_checkouts

    def add_pause(self, action: Protected) -> None:
        if action == "export":
            self.paused_exports += 1
        elif action == "orders":
            self.paused_order_reads += 1
        elif action == "checkout":
            self.paused_checkouts += 1


class Cooldown(Event):
    """Only accepted from the private proxy stream, never from generic JSONL."""

    action: Protected
    status: Literal[429]
    upstream: Literal[False]


class GuardPulse(Event):
    action: Literal["pulse"]
    active: bool
    orders_active: bool | None = None


def parse(frame: bytes) -> Event:
    return unpack(frame)[0]


def unpack(frame: bytes) -> tuple[Event, int | None]:
    match = _FRAME.fullmatch(frame)
    if not match:
        raise ValueError("Invalid local traffic frame")
    version, action, status, upstream, seconds, millis, counter = match.groups()
    sequence = int(counter) if counter else None
    if (version == b"2") != bool(sequence) or (sequence and sequence >= 2**53):
        raise ValueError("Invalid local sequence")
    fields = dict(
        status=int(status),
        upstream=upstream == b"1",
        elapsed_ms=int(seconds) * 1000 + int(millis),
    )
    if action in STOP_MARKERS:
        return Cooldown(action=STOP_MARKERS[action], **fields), sequence
    if action in MODES:
        csv, orders = MODES[action]
        return GuardPulse(action="pulse", active=csv, orders_active=orders, **fields), sequence
    return Event(action=action.decode("ascii"), **fields), sequence
