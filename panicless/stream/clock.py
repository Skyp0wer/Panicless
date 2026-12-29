"""Time shared by an observer and a group handed to the next observer."""

import time
from typing import TYPE_CHECKING

from .wire import _clocks

if TYPE_CHECKING:
    from .monitor import Monitor

SECOND = 10**9


def clock_offset() -> int | None:
    """Get the epoch offset only when the two clock reads are close enough."""
    return _clocks()[1]


class ObserverClock:
    """Use monotonic intervals, keeping the snapshot comparable to the host clock."""

    def __init__(self, monitor: "Monitor"):
        self.monitor = monitor
        self.offset = time.time_ns() - time.monotonic_ns()

    def __call__(self) -> float:
        current = time.monotonic_ns() + self.offset
        # The host compares whole epoch seconds. Ignore small wall corrections
        # within a second so a VM adjustment cannot split a group on every read.
        if abs(time.time_ns() - current) >= SECOND:
            # The reader could have been descheduled between the first two
            # calls. Require a closely spaced pair, as for kernel timestamps.
            offset = clock_offset()
            if offset is not None and abs(offset - self.offset) >= SECOND:
                self.offset = offset
                current = time.monotonic_ns() + offset
                self.monitor.clock_changed(current // SECOND)
            else:
                current = time.monotonic_ns() + self.offset
        return current / SECOND
