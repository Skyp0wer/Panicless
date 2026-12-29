"""Own the lab socket or borrow the installation's bounded kernel receive queue."""

import array
import os
import select
import socket
import stat
import struct
from collections import deque
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from pathlib import Path

from .wire import MAX_TAIL, OFFER, Frame, pending


def identity(path: Path):
    info = path.lstat()
    if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.geteuid():
        raise ValueError("Invalid signal socket")
    return info.st_dev, info.st_ino


@dataclass
class Lease:
    owner: socket.socket
    key: tuple[int, int]
    pending: deque[Frame]
    tail: bytes = b""

    def take_tail(self):
        message, self.tail = self.tail, b""
        return message

    def finish(self, tail):
        if 0 < len(tail) <= MAX_TAIL:
            # Failure is safe. The completed checkpoint accounts for these events.
            with suppress(OSError):
                self.owner.sendall(tail)

    def current(self, path: Path) -> bool:
        # Even if the inode is reused, the old owner cannot keep its lease alive.
        return not select.select([self.owner], [], [], 0)[0] and identity(path) == self.key


@contextmanager
def receive_offer(client: socket.socket):
    # Some Python versions accept flags in recv_fds without passing them to
    # recvmsg. On Linux the kernel must set close-on-exec during the handoff.
    rights = array.array("i")
    atomic = getattr(socket, "MSG_CMSG_CLOEXEC", 0)
    data, fields, flags, _ = client.recvmsg(
        OFFER.size + MAX_TAIL + 1, socket.CMSG_SPACE(rights.itemsize), atomic
    )
    try:
        # Even a rejected transfer may have installed more than one descriptor
        # in the receiver. Collect every complete handle before validation.
        for level, kind, value in fields:
            if (level, kind) == (socket.SOL_SOCKET, socket.SCM_RIGHTS):
                rights.frombytes(value[: len(value) - len(value) % rights.itemsize])
        if (
            len(fields) != 1
            or len(rights) != 1
            or len(fields[0][2]) != rights.itemsize
            or not OFFER.size <= len(data) <= OFFER.size + MAX_TAIL
            or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)
        ):
            raise ValueError("Unexpected receiver envelope")
        if not atomic:
            # Local Unix platforms without the Linux flag, including macOS tests.
            os.set_inheritable(rights[0], False)
        if os.get_inheritable(rights[0]):
            raise ValueError("Unexpected receiver inheritance")
        with socket.socket(fileno=rights[0]) as received:
            rights.pop()
            yield data, received
    finally:
        for fd in rights:
            os.close(fd)


@contextmanager
def borrow(path: Path, scope: str):
    """Linux-only, from a private owner socket. Never receive FDs on the event path."""
    before = identity(path)
    lease = path.with_name("receiver.sock")
    identity(lease)
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as client:
        client.settimeout(2)
        client.connect(str(lease))
        cred = client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        if struct.unpack("3i", cred)[1] != os.geteuid():
            raise ValueError("Unexpected receiver owner")
        client.sendall(scope.encode("ascii"))
        with receive_offer(client) as (data, received):
            if (
                identity(path) != before
                or received.family != socket.AF_UNIX
                or received.type != socket.SOCK_DGRAM
                or received.getsockname() != str(path)
            ):
                raise ValueError("Unexpected signal source")
            received.setblocking(False)
            frames = pending(client, data[: OFFER.size])
            if identity(path) != before:
                raise ValueError("Replaced signal queue")
            client.sendall(b"ok")
            yield received, Lease(client, before, frames, data[OFFER.size :])


@contextmanager
def channel(path: Path, *, scope: str | None = None):
    if scope is not None:
        with borrow(path, scope) as lease:
            yield lease
        return
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as receiver:
        if path.is_socket():
            path.unlink()
        receiver.setblocking(False)
        receiver.bind(str(path))
        path.chmod(0o660)
        try:
            yield receiver, None
        finally:
            path.unlink(missing_ok=True)
