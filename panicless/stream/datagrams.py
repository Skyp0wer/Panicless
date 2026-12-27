"""Read the proxy's local datagrams. Only rate measurement can use socket timestamps."""

import os
import socket
import struct
import sys
import time
from collections.abc import Callable

from .monitor import STALE, Monitor

# Linux asm-generic/socket.h, SO_TIMESTAMPNS_NEW and struct __kernel_timespec.
# Restrict the numeric option to known ABIs. Python does not always export it.
_TIMESTAMP = 64
_TIMESPEC = struct.Struct("=qq")
_NS = 1_000_000_000
_DRIFT_NS = 1_000_000


def _enable(receiver: socket.socket) -> bool:
    if sys.platform != "linux" or os.uname().machine not in {"aarch64", "x86_64"}:
        return False
    try:
        receiver.setsockopt(socket.SOL_SOCKET, _TIMESTAMP, 1)
    except OSError:
        return False
    return True


def _timestamp(control: list[tuple[int, int, bytes]], flags: int) -> int | None:
    # Receiving ancillary data on AF_UNIX can also transfer file descriptors.
    # This protocol never needs them. Close all complete entries, even on truncation.
    for level, kind, value in control:
        if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
            end = len(value) - len(value) % struct.calcsize("i")
            for (fd,) in struct.iter_unpack("i", value[:end]):
                os.close(fd)
    if flags & (socket.MSG_CTRUNC | socket.MSG_TRUNC) or len(control) != 1:
        return None
    level, kind, value = control[0]
    if level != socket.SOL_SOCKET or kind != _TIMESTAMP or len(value) != _TIMESPEC.size:
        return None
    seconds, nanos = _TIMESPEC.unpack(value)
    if seconds < 0 or not 0 <= nanos < _NS:
        return None
    return seconds * _NS + nanos


class DatagramReader:
    """A single nonblocking receiver. No changes to the producer, TTLs or snapshot format."""

    def __init__(self, receiver: socket.socket):
        self.socket = receiver
        self.stamped = _enable(receiver)
        self._offset = time.time_ns() - time.monotonic_ns()
        self._uncertain = False

    def _read(self) -> tuple[bytes, int | None]:
        if not self.stamped:
            return self.socket.recv(256), None
        frame, control, flags, _ = self.socket.recvmsg(
            256, socket.CMSG_SPACE(_TIMESPEC.size), getattr(socket, "MSG_CMSG_CLOEXEC", 0)
        )
        stamp = _timestamp(control, flags)
        # Kernel datagrams use CLOCK_REALTIME. On a wall-clock step or an unreliable
        # sample, ignore the queued timestamps until the socket has drained.
        wall = time.time_ns()
        offset = wall - time.monotonic_ns()
        if abs(offset - self._offset) > _DRIFT_NS:
            self._uncertain = True
            self._offset = offset
        if flags & socket.MSG_TRUNC:
            return b"", None
        if self._uncertain or stamp is None or not 0 <= wall - stamp <= STALE * _NS:
            return frame, None
        return frame, stamp - self._offset

    def collect(self, monitor: Monitor, now: Callable[[], float]) -> None:
        for _ in range(64):
            try:
                frame, arrival = self._read()
            except BlockingIOError:
                self._uncertain = False
                break
            monitor.receive(frame, now(), arrived_ns=arrival)
