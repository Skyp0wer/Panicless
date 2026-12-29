"""An unfinished, anonymous group may follow a clean receiver change in memory."""

import time
from hashlib import sha256
from typing import Self

from pydantic import Field, model_validator

from ..inputs import unique_json
from ..models import Record
from .clock import SECOND, clock_offset
from .signals import SIZE, Action, Cooldown, Count, Event, Pauses
from .survey import Mode
from .wire import MAX_TAIL, STALE


def checkpoint(state) -> str:
    # Includes the full profile key. Never persist new fields in the checkpoint.
    return sha256(state.model_dump_json().encode()).hexdigest()


class Sample(Event):
    action: Action
    paused: bool

    def event(self):
        return (Cooldown if self.paused else Event)(**self.model_dump(exclude={"paused"}))


class Tail(Record):
    checkpoint: str = Field(pattern=r"^[a-f0-9]{64}$")
    sequence: int = Field(ge=1, lt=2**53)
    mode: Mode
    rules: int = Field(ge=0, le=128)
    first: Count
    last: Count
    request_read: Count
    clock_offset: Count
    items: list[Sample] = Field(min_length=1, max_length=SIZE - 1)

    @model_validator(mode="after")
    def check(self) -> Self:
        if (
            self.mode == "observe"
            or self.last < self.first
            or self.request_read < self.first
            or self.sequence < len(self.items)
        ):
            raise ValueError("Missing sequence or clock")
        for item in self.items:
            if item.paused:
                item.event()  # A pause can only be an identified edge refusal.
        return self

    def fresh(self, tick):
        # Monotonic time may stop while the VM is suspended. Check the
        # clock basis both on receipt and when the next event actually arrives.
        if self.request_read > tick or not 0 <= tick - self.last <= STALE * SECOND:
            return False
        offset = clock_offset()
        return offset is not None and abs(offset - self.clock_offset) < SECOND

    def apply(self, monitor, sequence, mode, rules, stamp, now):
        tick = time.monotonic_ns()
        if (
            sequence != self.sequence + 1
            or self.mode != mode
            or self.rules != rules
            or monitor.signal is not None
            or monitor.batch
            or stamp is None
            or not self.last <= stamp <= tick
            or not self.fresh(tick)
        ):
            return
        # The checkpoint already includes the approvals survey and counts the
        # partial group as discarded. Reclassify only, never replay a survey,
        # refresh an approval, inherit a guard pulse or suppress a restart gap.
        state = monitor.state
        pauses = Pauses()
        batch = [item.event() for item in self.items]
        for item in batch:
            if isinstance(item, Cooldown):
                pauses.add_pause(item.action)
        if state.discarded < len(batch) or any(
            getattr(state, key) < count for key, count in pauses
        ):
            return
        state.discarded -= len(batch)
        for key, count in pauses:
            setattr(state, key, getattr(state, key) - count)
        monitor.batch = batch
        monitor._start_ns = self.first
        monitor._latest_ns = self.last
        monitor._request_read_ns = self.request_read
        monitor.first = now - (tick - self.first) / 10**9
        monitor.request = now - (tick - self.request_read) / 10**9
        monitor.dirty = True


def read(message, original):
    if not message or len(message) > MAX_TAIL:
        return None
    try:
        tail = Tail.model_validate(unique_json(message))
    except (ValueError, RecursionError):
        return None
    if tail.checkpoint == original and tail.fresh(time.monotonic_ns()):
        return tail
    return None


def seal(monitor) -> bytes:
    """Close first. Even if transfer fails, the saved counters remain correct."""
    items = list(monitor.batch)
    first, last = monitor._start_ns, monitor._latest_ns
    request_read = monitor._request_read_ns
    monitor.close()
    if (
        not items
        or monitor.degraded
        or monitor.stale
        or not monitor.state.scope.startswith("edge.")
    ):
        return b""
    offset = clock_offset()
    if offset is None:
        return b""
    try:
        tail = Tail(
            checkpoint=checkpoint(monitor.state),
            sequence=monitor.sequence,
            mode=monitor.mode,
            rules=monitor.rules,
            first=first,
            last=last,
            request_read=request_read,
            clock_offset=offset,
            items=[Sample(**e.model_dump(), paused=isinstance(e, Cooldown)) for e in items],
        )
    except ValueError:
        return b""
    return tail.model_dump_json().encode() if tail.fresh(time.monotonic_ns()) else b""
