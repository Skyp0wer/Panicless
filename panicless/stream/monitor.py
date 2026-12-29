"""Bounded in-process counters. No raw requests or per-visitor state."""

import time
from collections import Counter
from typing import Literal, Self

from pydantic import Field, model_validator

from ..models import Record
from .model import SIZE, WARMUP, Hold, State, hold_reason, measure
from .partial import Tail
from .signals import ACTIONS, Action, Cooldown, Count, Event, GuardPulse, Pauses, Timestamp, unpack
from .survey import Mode, Survey, decode
from .wire import STALE as STALE

IDLE = 300
Timing = Literal["pace", "latency", "both"]


class Recent(Pauses):
    buckets: list[Count] = Field(min_length=12, max_length=12)
    actions: dict[Action, Count]
    rejected: Count
    edge: Count
    failed: Count


class Snapshot(Record):
    at: Timestamp
    started: Timestamp
    state: State
    delivery: Literal["waiting", "live", "stale", "degraded"]
    last_signal: Timestamp | None
    last_request: Timestamp | None
    partial: Count = Field(lt=SIZE)
    hold: Hold | None
    minute: Count
    recent: Recent
    storage_ok: bool
    interrupted: bool
    guard: bool | None = None
    orders_guard: bool | None = None
    sequenced: bool = False
    mode: Mode | None = None
    rules: Count = Field(default=0, le=128)
    # The original field counts pending CSV responses, kept for old snapshots.
    paused_pending: Count = 0
    order_reads_pending: Count = 0
    checkouts_pending: Count = 0

    @property
    def warmup_remaining(self) -> int:
        """Only accepted groups count. A screening pass may reduce the candidate set."""
        return 0 if self.mode == "observe" else max(0, WARMUP - self.state.learned)

    @property
    def recovery_remaining(self) -> int:
        # A previous recovering row loses continuity on restart, idle or loss.
        if not self.state.open_alert or self.mode == "observe":
            return 0
        row = self.state.last
        return 1 if not self.interrupted and row and row.phase == "recovering" else 2

    @property
    def timing_signal(self) -> Timing | None:
        """Only describe the latest continuous group. Keep the original alert intact."""
        row = self.state.last
        if not row or self.interrupted or self.mode == "observe" or not row.changes:
            return None
        metrics = {change.metric for change in row.changes}
        if metrics == {"pace", "latency"}:
            return "both"
        if metrics == {"pace"}:
            return "pace"
        if metrics == {"latency"}:
            return "latency"
        return None

    @property
    def timing_only(self) -> bool:
        return self.timing_signal is not None

    @property
    def paused_exports(self) -> int:
        return self.state.paused_exports + self.paused_pending

    @property
    def paused_order_reads(self) -> int:
        return self.state.paused_order_reads + self.order_reads_pending

    @property
    def paused_checkouts(self) -> int:
        return self.state.paused_checkouts + self.checkouts_pending

    @property
    def paused_total(self) -> int:
        return self.paused_exports + self.paused_order_reads + self.paused_checkouts

    @model_validator(mode="after")
    def check_delivery(self) -> Self:
        if (
            (self.mode is not None and not self.state.scope.startswith("edge."))
            or (self.rules and self.mode not in ("protect", "strict"))
            or sum(self.recent.buckets) != self.minute
            or sum(self.recent.actions.values()) != self.minute
            or self.recent.failed + self.recent.rejected + self.recent.edge > self.minute
            or self.paused_pending + self.order_reads_pending + self.checkouts_pending
            > self.partial
            or self.recent.paused_total > self.recent.edge
            or self.recent.paused_exports
            > min(self.recent.actions.get("export", 0), self.paused_exports)
            or self.recent.paused_order_reads
            > min(self.recent.actions.get("orders", 0), self.paused_order_reads)
            or self.recent.paused_checkouts
            > min(self.recent.actions.get("checkout", 0), self.paused_checkouts)
            or (self.orders_guard is not None and self.guard is None)
            or (self.guard is not None and self.delivery != "live")
            or (
                self.state.scope.startswith("app.")
                and (self.guard is not None or self.paused_total)
            )
            or self.minute > self.total
            or (self.hold is not None and not self.partial)
            or (self.hold == "rejected" and self.partial < 5)
            or (self.delivery == "waiting") != (self.last_signal is None)
            or (self.delivery == "live" and self.at - self.last_signal > STALE)
            or ((self.partial or self.minute) and self.last_request is None)
        ):
            raise ValueError("Invalid delivery indicator")
        return self

    @property
    def total(self) -> int:
        return self.state.groups * SIZE + self.state.discarded + self.partial


class Monitor:
    def __init__(self, state: State, now: float):
        self.state = state
        self.started = int(now)
        self.signal: float | None = None
        self.request: float | None = None
        self.sequence: int | None = None
        self.guard: bool | None = None
        self.orders_guard: bool | None = None
        self.guard_at: float | None = None
        self.pulses = 0
        self.mode = None
        self.rules = 0
        self.minute: dict[int, Counter[str]] = {}
        self.batch: list[Event] = []
        self.tail: Tail | None = None
        self.first = 0.0
        # Volatile arrival times never enter a checkpoint, survey or live snapshot.
        self._start_ns: int | None = None
        self._latest_ns: int | None = None
        self._request_read_ns: int | None = None
        self.continuous = False
        self.degraded = False
        self.stale = False
        self.storage_ok = True
        # Counts survive a collector restart. An old sequence can no longer
        # attest to continuity for a NEW policy decision, even after a clean exit.
        self.dirty = state.survey is not None
        if state.survey is not None:
            state.survey.interrupt()

    @classmethod
    def for_datagrams(cls, state: State, now: float) -> Self:
        """A new socket cannot account for frames sent between two receivers."""
        monitor = cls(state, now)
        if state.groups or state.discarded or (state.survey and any(state.survey.hours)):
            # Sequence numbers are intentionally volatile. Record a boundary, not a
            # guess at how many requests were missed. Merely reading a profile or
            # rendering a saved snapshot must never increment the counter.
            monitor._break(gap=True)
        return monitor

    def _include_pauses(self, state: State):
        for event in self.batch:
            if isinstance(event, Cooldown):
                state.add_pause(event.action)

    def checkpoint(self) -> bytes:
        # A stopped process cannot prove that its in-memory batch survived.
        # Save its counts, never its samples. Only scalar counters change on
        # this copy. The running batch can still finish and be scored once.
        state = self.state
        if self.batch:
            state = state.model_copy()
            state.discarded += len(self.batch)
            self._include_pauses(state)
        return state.model_dump_json().encode()

    def _finish_batch(self):
        self._include_pauses(self.state)
        self.batch.clear()
        self._start_ns = self._latest_ns = self._request_read_ns = None

    def _break(self, *, gap: bool):
        self.tail = None
        self.state.discarded += len(self.batch)
        self._finish_batch()
        if gap:
            self.guard_at = None
            self.state.gaps = min(self.state.gaps + 1, 2**63 - 1)
            if self.state.survey:
                self.state.survey.interrupt()
        self.continuous = False
        self.dirty = True

    def _interrupt_delivery(self):
        if self.signal is not None and not self.stale:
            self._break(gap=True)
        self.tail = None
        self.signal = self.guard_at = None
        self.stale = False

    def replace_source(self):
        """A new receive queue cannot claim continuity with the previous one."""
        self._interrupt_delivery()
        self.sequence = None
        self.degraded = False

    def clock_changed(self, now: int):
        """Keep durable counts and the socket serial. Never re-date old activity."""
        self._interrupt_delivery()
        self.request = None
        self.minute.clear()
        self.started = min(self.started, now)

    def tick(self, now: float):
        if self.tail and not self.tail.fresh(time.monotonic_ns()):
            self.tail = None
        for second in list(self.minute):
            if second <= int(now) - 60 or second > int(now):
                del self.minute[second]
        if self.signal is not None and not self.stale and not 0 <= now - self.signal <= STALE:
            self._break(gap=True)
            self.stale = True
        if (
            self.request is not None
            and now - self.request > IDLE
            and (self.continuous or self.batch)
        ):
            self._break(gap=False)

    def receive(self, frame: bytes, now: float, *, arrived_ns: int | None = None):
        tail, self.tail = self.tail, None
        try:
            prefix, separator, extra = frame.partition(b";")
            event, sequence = unpack(prefix)
            sample = None
            if separator:
                if not self.state.scope.startswith("edge.") or sequence is None:
                    raise ValueError("Unexpected metadata")
                mode, rules, sample = decode(extra, event)
            elif self.mode is not None:
                raise ValueError("Lost signal metadata")
        except ValueError:
            self.invalidate(now)
            return
        previous = self.sequence
        if previous is not None and sequence == previous:
            self.invalidate(now)
            return
        if previous is not None and sequence != previous + 1:
            # Even a single dropped frame can create a false shift in a small
            # group. Never join actions from opposite sides of a loss or reset.
            if self.signal is None or 0 <= now - self.signal <= STALE:
                self._break(gap=True)
        elif previous is None and sequence is not None and self.signal is not None:
            self._break(gap=False)
        self.sequence = sequence
        if sample is not None:
            if tail and (event.action != "pulse" or (event.status == 200 and event.upstream)):
                tail.apply(self, sequence, mode, rules, arrived_ns, now)
            if self.mode is not None and (mode != self.mode or rules != self.rules):
                self._break(gap=False)
                if self.state.survey:
                    self.state.survey.interrupt()
            self.mode, self.rules = mode, rules
            if event.action != "pulse":
                if self.state.survey is None:
                    self.state.survey = Survey()
                self.state.survey.add(sample, int(now))
                self.dirty = True
        self.observe(event, now, arrived_ns=arrived_ns)

    def reject(self):
        # A foreign envelope is discarded. Delivery on the current tagged stream
        # can continue without manufacturing a health signal or joining partial groups.
        self.state.invalid += 1
        self._break(gap=True)

    def invalidate(self, now: float):
        self.tick(now)
        self.sequence = None
        self.state.invalid += 1
        self.degraded = True
        self._break(gap=True)

    def observe(self, event: Event, now: float, *, arrived_ns: int | None = None):
        self.tick(now)
        self.signal = now
        self.stale = False
        if self.batch:
            if arrived_ns is None or self._latest_ns is None or arrived_ns < self._latest_ns:
                # A missing or reversed timestamp invalidates the whole interval.
                self._start_ns = None
            self._latest_ns = arrived_ns
        if event.action == "pulse":
            failed = not event.upstream or event.status != 200
            if failed and not self.degraded:
                self._break(gap=True)
            if not failed and isinstance(event, GuardPulse):
                self.guard = event.active
                self.orders_guard = event.orders_active
                self.guard_at = now
                self.pulses += 1
            else:
                self.guard_at = None
            self.degraded = failed
            return
        self.request = now
        counts = self.minute.setdefault(int(now), Counter())
        counts["requests"] += 1
        counts[event.action] += 1
        counts[event.outcome] += 1
        if isinstance(event, Cooldown):
            counts["pause_" + event.action] += 1
            if self.degraded:
                self.state.add_pause(event.action)
        if self.degraded or self.mode == "observe":
            self.state.discarded += 1
            self.dirty = True
            return
        if not self.batch:
            self.first = now
            self._start_ns = arrived_ns
            self._latest_ns = arrived_ns
        # Pulse frames validate transport continuity but cannot restart the customer idle timer.
        self._request_read_ns = time.monotonic_ns() if arrived_ns is not None else None
        self.batch.append(event)
        self.dirty = True
        if len(self.batch) == SIZE:
            duration = now - self.first
            if self._start_ns is not None and arrived_ns is not None:
                duration = (arrived_ns - self._start_ns) / 1_000_000_000
            self.state.score(measure(self.batch, duration), int(now), continuous=self.continuous)
            self.continuous = True
            self._finish_batch()

    def snapshot(self, now: float) -> Snapshot:
        self.tick(now)
        delivery = "live"
        if self.signal is None:
            delivery = "waiting"
        elif self.stale:
            delivery = "stale"
        elif self.degraded:
            delivery = "degraded"
        buckets = [0] * 12
        counts: Counter[str] = Counter()
        for second, items in self.minute.items():
            buckets[11 - (int(now) - second) // 5] += items["requests"]
            counts.update(items)
        pending = Counter(event.outcome for event in self.batch)
        pauses = Counter(e.action for e in self.batch if isinstance(e, Cooldown))
        fresh = (
            delivery == "live" and self.guard_at is not None and 0 <= now - self.guard_at <= STALE
        )
        return Snapshot(
            at=int(now),
            started=self.started,
            state=self.state.model_copy(deep=True),
            delivery=delivery,
            last_signal=int(self.signal) if self.signal is not None else None,
            last_request=int(self.request) if self.request is not None else None,
            partial=len(self.batch),
            hold=hold_reason(pending["failed"], pending["edge"], pending["rejected"]),
            minute=counts["requests"],
            recent=Recent(
                buckets=buckets,
                actions={k: counts[k] for k in ACTIONS if counts[k]},
                failed=counts["failed"],
                edge=counts["edge"],
                paused_exports=counts["pause_export"],
                paused_order_reads=counts["pause_orders"],
                paused_checkouts=counts["pause_checkout"],
                rejected=counts["rejected"],
            ),
            sequenced=self.sequence is not None,
            mode=self.mode,
            rules=self.rules,
            paused_pending=pauses["export"],
            order_reads_pending=pauses["orders"],
            checkouts_pending=pauses["checkout"],
            guard=self.guard if fresh else None,
            orders_guard=self.orders_guard if fresh else None,
            storage_ok=self.storage_ok,
            interrupted=not self.continuous,
        )

    def close(self):
        if self.batch:
            self._break(gap=False)
