"""Apply local datagrams in arrival order, including a bounded observer handover."""

import asyncio
import socket
import time
from collections import deque
from collections.abc import Callable

from .monitor import Monitor
from .wire import STALE, Arrival, Frame


class DatagramReader(Arrival):
    def __init__(self, receiver: socket.socket, pending: deque[Frame] | None = None):
        super().__init__(receiver)
        self.pending = pending if pending is not None else deque()

    def _read(self):
        if not self.pending:
            return self.read()
        frame, stamp = self.pending.popleft()
        if stamp is not None and not 0 <= time.monotonic_ns() - stamp <= STALE * 10**9:
            stamp = None
        return frame, stamp

    def _one(self, monitor: Monitor, now: Callable[[], float]) -> bool:
        try:
            frame, arrival = self._read()
        except BlockingIOError:
            return False
        monitor.receive(frame, now(), arrived_ns=arrival)
        return True

    def collect(self, monitor: Monitor, now: Callable[[], float]) -> None:
        for _ in range(64):
            if not self._one(monitor, now):
                break

    async def finish_group(
        self, monitor: Monitor, now: Callable[[], float], *, budget: float = 8.0
    ) -> None:
        """Finish one active group on a shared queue. Leave the next frame to its new owner."""
        if not monitor.batch or monitor.request is None:
            return
        clock = asyncio.get_running_loop().time
        until = clock() + budget
        gaps = monitor.state.gaps
        discarded = monitor.state.discarded
        # A low-rate, ongoing onion visit can need several seconds for 20
        # operations. A quiet shop or a lone heartbeat must not extend the wait.
        left = 512
        while left:
            if (
                not monitor.batch
                or monitor.state.gaps != gaps
                or monitor.state.discarded != discarded
                or clock() >= until
                or now() - monitor.request >= min(2, budget)
            ):
                return
            if self._one(monitor, now):
                left -= 1
            else:
                # Normal background sampling has stopped for this final group.
                self.align_if_empty()
                await asyncio.sleep(0.01)
