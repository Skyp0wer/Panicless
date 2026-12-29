"""Stable local framing and Linux receive timestamps. Also shipped in the relay image."""

import math
import os
import socket
import struct
import sys
import time
from collections import deque

STALE = 35
IDLE_POLL = 0.25
CAPACITY = 8192
BATCH = 64
MAX_FRAME = 256
MAX_TAIL = 4096
VERSION = b"v4"
OFFER = struct.Struct("!2sH")
RECORD = struct.Struct("!Hq")
MAX_PACKET = (MAX_FRAME + RECORD.size) * BATCH

type Frame = tuple[bytes, int | None]

# Linux asm-generic/socket.h, SO_TIMESTAMPNS_NEW and struct __kernel_timespec.
# Restrict the numeric option to known ABIs. Python does not always export it.
_TIMESTAMP = 64
_TIMESPEC = struct.Struct("=qq")
_NS = 1_000_000_000
_DRIFT_NS = 1_000_000


def _clocks() -> tuple[int, int | None]:
    # The scheduler can suspend the reader between any two clock accesses.
    # Bound that uncertainty before comparing the two time bases. A real jump
    # will still be present on the next closely paired sample.
    for _ in range(3):
        start = time.monotonic_ns()
        wall = time.time_ns()
        end = time.monotonic_ns()
        if 0 <= end - start <= _DRIFT_NS // 4:
            return wall, wall - (start + end) // 2
    return wall, None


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


class Arrival:
    """A single nonblocking receiver. No changes to the producer, TTLs or snapshot format."""

    def __init__(self, receiver: socket.socket):
        self.socket = receiver
        self.stamped = _enable(receiver)
        _, self._offset = _clocks()
        self._uncertain = self._offset is None

    def align_if_empty(self) -> None:
        """Refresh an idle reader's baseline only across a proven empty boundary."""
        if not self.stamped:
            return
        # The previous reader may have held this socket for days. Take the
        # sample BEFORE checking for data so a concurrent send cannot be given
        # a new offset on the strength of an earlier empty queue.
        _, offset = _clocks()
        if offset is None:
            return
        try:
            self.socket.recv(1, socket.MSG_PEEK | socket.MSG_DONTWAIT)
        except BlockingIOError:
            self._offset = offset
            self._uncertain = False
        except OSError:
            # An optional calibration cannot certify a failed socket.
            self._uncertain = True

    def read(self) -> tuple[bytes, int | None]:
        if not self.stamped:
            # recv() cannot report MSG_TRUNC. One extra byte distinguishes an
            # exact fit from a partial event on systems without timestamps.
            frame = self.socket.recv(MAX_FRAME + 1)
            return (frame if len(frame) <= MAX_FRAME else b""), None
        try:
            frame, control, flags, _ = self.socket.recvmsg(
                MAX_FRAME, socket.CMSG_SPACE(_TIMESPEC.size), getattr(socket, "MSG_CMSG_CLOEXEC", 0)
            )
        except BlockingIOError:
            # Both the observer and the unattended queue use this boundary.
            # A callback that simply hit its batch limit has not drained it.
            self._uncertain = False
            raise
        stamp = _timestamp(control, flags)
        # Kernel datagrams use CLOCK_REALTIME. On a wall-clock step or an unreliable
        # sample, ignore the queued timestamps until the socket has drained.
        wall, offset = _clocks()
        if offset is None:
            self._uncertain = True
        elif self._offset is None or abs(offset - self._offset) > _DRIFT_NS:
            self._uncertain = True
            self._offset = offset
        if flags & socket.MSG_TRUNC:
            return b"", None
        if self._uncertain or stamp is None or not 0 <= wall - stamp <= STALE * _NS:
            return frame, None
        return frame, stamp - self._offset


def offer(count: int) -> bytes:
    if not 0 <= count <= CAPACITY:
        raise ValueError("Invalid pending count")
    return OFFER.pack(VERSION, count)


def packets(frames: list[Frame]):
    """Packets fit a local SOCK_SEQPACKET. No addresses, requests, or persistent files."""
    for i in range(0, len(frames), BATCH):
        packet = bytearray()
        for frame, stamp in frames[i : i + BATCH]:
            if len(frame) > MAX_FRAME:
                raise ValueError("Unexpected event size")
            packet.extend(RECORD.pack(len(frame), -1 if stamp is None else stamp))
            packet.extend(frame)
        yield bytes(packet)


def pending(client: socket.socket, message: bytes) -> deque[Frame]:
    if len(message) != OFFER.size:
        raise ValueError("Invalid queue header")
    version, count = OFFER.unpack(message)
    if version != VERSION or count > CAPACITY:
        raise ValueError("Invalid pending count")
    frames = deque()
    for _ in range(math.ceil(count / BATCH)):
        packet = client.recv(MAX_PACKET + 1)
        if len(packet) > MAX_PACKET:
            raise ValueError("Unexpected packet size")
        pos = 0
        for _ in range(min(BATCH, count - len(frames))):
            if len(packet) - pos < RECORD.size:
                raise ValueError("Missing signal")
            length, stamp = RECORD.unpack_from(packet, pos)
            pos += RECORD.size
            if stamp < -1 or length > MAX_FRAME or length > len(packet) - pos:
                raise ValueError("Invalid signal")
            frames.append((packet[pos : pos + length], None if stamp == -1 else stamp))
            pos += length
        if pos != len(packet):
            raise ValueError("Extra signal")
    return frames
