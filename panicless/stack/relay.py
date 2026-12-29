"""Stable local TCP listener. Standalone stdlib service in the relay image.

The CLI can only select one of two prewired Unix sockets using docker exec.
The public path copies bytes once and never interprets or replays requests.
"""

import asyncio
import json
import os
import re
import socket
import struct
import sys
import time
from contextlib import closing, suppress
from http.client import HTTPConnection, HTTPException
from pathlib import Path
from tempfile import NamedTemporaryFile
from uuid import uuid4

if __package__:
    from ..stream import wire
    from ..stream.connections import tracked
    from .selector import COMMAND, parse
else:
    # The image contains just these root-owned files. Python runs in isolated mode.
    sys.path.insert(0, "/opt/panicless")
    import wire
    from connections import tracked
    from selector import COMMAND, parse

RUN = Path("/run/panicless")
MAX_CLIENTS = 512
IDLE_TIMEOUT = 10
SERVE_INTERVAL = 1.0
DRAIN_INTERVAL = 0.040
MAX_TRANSFER = 4 * 1024 * 1024
FAILURE = (OSError, ValueError, HTTPException)
LANES = ("a", "b")


class Busy(TimeoutError):
    """Only the wait for in-flight traffic expired. Probes and transfers are separate."""


def require(ok):
    if not ok:
        raise ValueError("Unconfirmed local transition")


def endpoint(lane, purpose):
    require(lane in LANES and purpose in ("traffic", "drain", "probe", "check", "transfer"))
    return f"/run/{lane}/{purpose}.sock"


class Local(HTTPConnection):
    def __init__(self, path, timeout):
        super().__init__("localhost", timeout=timeout)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


def exchange(client, path, *, nonce=None, body=None, limit=1024 * 1024, keep=False):
    headers = {"Connection": "keep-alive" if keep else "close"}
    if nonce:
        headers["X-Panicless-Operation"] = nonce
    with closing(client):
        client.request("GET" if body is None else "POST", path, body=body, headers=headers)
        with client.getresponse() as response:
            data = response.read(limit + 1)
            require(len(data) <= limit and not response.length)
            return response.status, response.headers, data


def probe(lane, crs):
    # Rehearse both server blocks without admitting synthetic traffic to the profile.
    for single in (False, True):
        verify(endpoint(lane, "check" if single else "probe"), crs, single)


async def preflight(lane, crs):
    # Leave room for admission, transfer and persistence inside the owner's timeout.
    async with asyncio.timeout(7):
        await asyncio.to_thread(probe, lane, crs)


def verify(path, crs, single):
    proxy = "modsecurity-crs/" + crs
    code, h, body = exchange(Local(path, 3), os.environ["HEALTH"], keep=single)
    if single:
        require(h.get_all("Connection") == ["close"])
    require(code == 200 and h.get_all("X-Panicless-Upstream") == ["1"])
    require(h.get_all("X-Panicless-Proxy") == [proxy])
    require(h.get_all("X-Content-Type-Options") == ["nosniff"])
    if os.environ.get("SHOP") == "1":
        require(json.loads(body) == {"ingress": os.environ["INGRESS"], "build": "C"})
    nonce = uuid4().hex
    code, h, _ = exchange(Local(path, 3), os.environ["CANARY"], nonce=nonce, keep=single)
    if single:
        require(h.get_all("Connection") == ["close"])
    require(code == 403 and h.get_all("X-Panicless-Upstream") == ["0"])
    require(h.get_all("X-Panicless-Proxy") == [proxy])
    require(h.get_all("X-Panicless-Proof") == [nonce])


def handoff(before, after, *, policy=False):
    require(before != after)
    # The source stays untouched. A failed transfer cannot change the active guard.
    start = time.monotonic()
    code, _, data = exchange(Local(endpoint(before, "transfer"), 0.35), "/", limit=MAX_TRANSFER)
    require(code == 200 and data and time.monotonic() - start < 0.35)
    if policy:
        # Keep the sequence, never apply a shadow pause under a new policy.
        data = new_policy(data)
    code, _, answer = exchange(Local(endpoint(after, "transfer"), 0.35), "/", body=data, limit=16)
    require(code == 200 and answer == b"ok" and time.monotonic() - start < 0.7)


def new_policy(data):
    before = json.loads(data)
    require(isinstance(before, dict) and before.get("v") == 1)
    sent = before.get("sent")
    require(type(sent) is int and 0 <= sent <= 2**53 - 1)
    return json.dumps(
        dict(v=1, sent=sent, myshop_exports=[], myshop_orders=[], pl_limits=[])
    ).encode("ascii")


def detached(lane):
    # A recorded selection may outlive an explicit down followed by --recover.
    # Both previous shopping sockets must be detached before a replacement.
    for purpose in ("traffic", "drain"):
        with socket.socket(socket.AF_UNIX) as client:
            client.settimeout(1)
            try:
                client.connect(endpoint(lane, purpose))
            except (FileNotFoundError, ConnectionRefusedError):
                continue
            return False
    return True


def remember(lane):
    # No user data or timers on disk. A process restart can only resume the
    # last committed lane. It cannot choose an untested alternative on its own.
    require(lane in LANES)
    with NamedTemporaryFile(dir=RUN, delete_on_close=False) as tmp:
        tmp.write(lane.encode("ascii"))
        tmp.flush()
        os.fsync(tmp.fileno())
        tmp.close()
        os.replace(tmp.name, RUN / "active")


def selection():
    try:
        value = (RUN / "active").read_text("ascii")
    except FileNotFoundError:
        return None
    require(value in LANES)
    return value


async def pump(reader, writer):
    while chunk := await reader.read(32768):
        writer.write(chunk)
        await writer.drain()
    writer.write_eof()


async def tunnel(first, reader, writer, path):
    upstream, backend = await asyncio.wait_for(asyncio.open_unix_connection(path, limit=32768), 2)
    try:
        backend.write(first)
        await backend.drain()
        # A client may half-close its write side and still expect the response.
        sending = asyncio.create_task(pump(reader, backend))
        try:
            await pump(upstream, writer)
        finally:
            sending.cancel()
            with suppress(asyncio.CancelledError, OSError):
                await sending
    finally:
        backend.close()


class Listener:
    def __init__(self, active):
        self.active = active
        self.lock = asyncio.Lock()
        self.idle = asyncio.Event()
        self.idle.set()
        self.admit = asyncio.Event()
        if active:
            self.admit.set()
        self.clients = 0
        self.busy = 0
        self.paused_at = None
        self.longest_us = 0
        self.moves = 0
        self.drains = 0
        self.draining = False

    @tracked
    async def accept(self, reader, writer):
        self.clients += 1
        try:
            if self.clients > MAX_CLIENTS:
                return
            first = await asyncio.wait_for(reader.read(32768), 60)
            if not first:
                return
            while not self.admit.is_set():
                await asyncio.wait_for(self.admit.wait(), 10)
            # No await between testing the admission gate and pinning the lane.
            self.busy += 1
            self.idle.clear()
            try:
                path = endpoint(self.active, "drain" if self.draining else "traffic")
                await tunnel(first, reader, writer, path)
            finally:
                self.busy -= 1
                if not self.busy:
                    self.idle.set()
        except (OSError, ValueError, RuntimeError):
            # Never start a second request after a partial upstream write.
            pass
        finally:
            self.clients -= 1
            writer.close()

    def pause(self):
        if self.admit.is_set():
            self.paused_at = time.monotonic_ns()
            self.admit.clear()

    def resume(self):
        if self.paused_at is not None:
            duration = (time.monotonic_ns() - self.paused_at) // 1000
            self.longest_us = max(self.longest_us, duration)
            self.paused_at = None
        if self.active:
            self.admit.set()

    async def boundary(self):
        async with asyncio.timeout(IDLE_TIMEOUT):
            while self.busy:
                try:
                    async with asyncio.timeout(SERVE_INTERVAL):
                        while self.busy:
                            await self.idle.wait()
                except TimeoutError:
                    # An unbroken stream of short calls may never be idle. Give
                    # those calls a small head start. Keep a long stream intact.
                    # Only new connections get the same gateway with HTTP persistence
                    # disabled. NGINX signals close in the response. Existing visits,
                    # including idle readers and partial orders, keep their original path.
                    self.draining = True
                    self.pause()
                    self.drains += 1
                    try:
                        async with asyncio.timeout(DRAIN_INTERVAL):
                            await self.idle.wait()
                    except TimeoutError:
                        self.resume()
            self.pause()

    async def choose(self, before, after, crs, *, policy=False, stopped=False):
        # Wait for a natural boundary while the old gateway serves normally.
        # A long stream defers the update instead of terminating a connection.
        require(self.active == before and after in LANES)
        if before == after:
            return
        if stopped:
            require(before in LANES and await asyncio.to_thread(detached, before))
        await preflight(after, crs)
        try:
            try:
                await self.boundary()
            except TimeoutError as exc:
                raise Busy from exc
            if stopped:
                # A stopped process has no state to export. The prior worker
                # retains its own counters with their original expiry times.
                require(await asyncio.to_thread(detached, before))
            elif before is not None:
                await asyncio.to_thread(handoff, before, after, policy=policy)
            await asyncio.to_thread(remember, after)
            self.active = after
            if before is not None:
                self.moves += 1
        finally:
            self.draining = False
            self.resume()

    async def command(self, line):
        action, old, lane, crs = parse(line.split(" "))
        if action == "current":
            return self.active or "empty"
        require(not self.lock.locked())
        if action == "timing":
            # Aggregate durations only, available to the installation owner.
            return f"{self.moves} {self.longest_us} {self.drains}"
        async with self.lock:
            if action == "probe":
                await preflight(lane, crs)
            elif action == "attach":
                await self.choose(self.active, lane, crs, stopped=self.active not in (None, lane))
            else:
                await self.choose(
                    old, lane, crs, policy=action == "policy", stopped=action == "rescue"
                )
        return "ok"

    @tracked
    async def control(self, reader, writer):
        try:
            try:
                line = await asyncio.wait_for(reader.readline(), 2)
                require(line.endswith(b"\n"))
                result = await self.command(line[:-1].decode("ascii"))
            except Busy:
                result = "busy"
            except FAILURE:
                result = "error"
            writer.write(result.encode("ascii") + b"\n")
            await writer.drain()
        finally:
            writer.close()


def heartbeat():
    client = HTTPConnection("127.0.0.1", 8080, timeout=3)
    exchange(client, os.environ["HEALTH"])


async def beat(listener):
    # After an unplanned relay restart the producer may still have the old
    # datagram destination open. Only issue extra health checks on that path.
    delays = iter((0.4, 1.0, 2.0)) if listener.active else iter(())
    while True:
        if listener.active:
            with suppress(*FAILURE):
                await asyncio.to_thread(heartbeat)
        await asyncio.sleep(next(delays, 8))


def prepare_queue(receiver, previous, scope, ingress):
    # A new owner of the SAME profile needs the entire backlog. A different
    # application release must start at a clean boundary, including on rollback.
    require(ingress in ("onion", "web"))
    require(re.fullmatch(rb"edge\." + ingress.encode("ascii") + rb"\.[0-9a-f]{64}", scope))
    if previous is None or previous == scope:
        return
    for _ in range(1024):
        try:
            receiver.recv(1)
        except BlockingIOError:
            return
    raise ValueError("No clean profile boundary")


class Backlog:
    """One reader at a time. Hold only proxy events while the owner is absent."""

    def __init__(self, receiver):
        self.socket = receiver
        self.reader = wire.Arrival(receiver)
        self.frames: list[wire.Frame] = []
        self.tail = b""
        self.expiry = None

    def forget(self):
        self.tail = b""
        if self.expiry is not None:
            self.expiry.cancel()
            self.expiry = None

    def release(self, message):
        self.forget()
        if 0 < len(message) <= wire.MAX_TAIL:
            self.tail = message
            self.expiry = asyncio.get_running_loop().call_later(wire.STALE, self.forget)

    def reset(self):
        self.forget()
        self.frames.clear()

    def collect(self):
        for _ in range(wire.BATCH):
            if len(self.frames) == wire.CAPACITY:
                # Preserve the oldest events. The observer checks the serial
                # on return. A full buffer must not spin the event loop.
                asyncio.get_running_loop().remove_reader(self.socket)
                return
            try:
                self.frames.append(self.reader.read())
            except BlockingIOError:
                return

    async def accept(self, server):
        """Own reads and clock sampling only until another receiver connects."""
        loop = asyncio.get_running_loop()
        if len(self.frames) == wire.CAPACITY:
            return await loop.sock_accept(server)
        timer = None

        def align():
            nonlocal timer
            if len(self.frames) < wire.CAPACITY:
                # The VM can adjust wall time between two heartbeats. Only an
                # empty socket permits adopting a different clock offset.
                self.reader.align_if_empty()
                timer = loop.call_later(wire.IDLE_POLL, align)

        loop.add_reader(self.socket, self.collect)
        try:
            align()
            return await loop.sock_accept(server)
        finally:
            if timer is not None:
                timer.cancel()
            loop.remove_reader(self.socket)

    async def transfer(self, client):
        loop = asyncio.get_running_loop()
        message = wire.offer(len(self.frames)) + self.tail
        require(socket.send_fds(client, [message], [self.socket.fileno()]) == len(message))
        async with asyncio.timeout(2):
            for packet in wire.packets(self.frames):
                await loop.sock_sendall(client, packet)
            require(await loop.sock_recv(client, 3) == b"ok")
        self.reset()


async def leases(server, receiver):
    # An observer reads directly from the kernel during ordinary operation.
    # A gateway can write events but has neither this UID nor socket permissions.
    loop = asyncio.get_running_loop()
    backlog = Backlog(receiver)
    previous = None
    while True:
        client, _ = await backlog.accept(server)
        with client, suppress(OSError, ValueError):
            client.setblocking(False)
            cred = client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
            require(struct.unpack("3i", cred)[1] == os.geteuid())
            scope = await asyncio.wait_for(loop.sock_recv(client, 128), 2)
            prepare_queue(receiver, previous, scope, os.environ["INGRESS"])
            if previous is not None and previous != scope:
                backlog.reset()
            previous = scope
            await backlog.transfer(client)
            # A clean owner may leave a single volatile group after checkpoint.
            # Continue waiting for EOF before offering this queue to a successor.
            end = await loop.sock_recv(client, wire.MAX_TAIL + 1)
            if end and not await loop.sock_recv(client, 1):
                backlog.release(end)


def bind(sock, name, mode):
    path = RUN / name
    if path.is_socket():
        path.unlink()
    sock.setblocking(False)
    sock.bind(str(path))
    path.chmod(mode)


async def serve():
    os.umask(0o077)
    listener = Listener(selection())
    with (
        socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as receiver,
        socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as lease,
    ):
        bind(receiver, "events.sock", 0o660)
        bind(lease, "receiver.sock", 0o600)
        lease.listen(2)
        if Path(COMMAND).is_socket():
            Path(COMMAND).unlink()
        async with (
            await asyncio.start_unix_server(listener.control, COMMAND, limit=64) as control,
            await asyncio.start_server(listener.accept, "0.0.0.0", 8080, limit=32768) as edge,
        ):
            await asyncio.gather(
                control.serve_forever(),
                edge.serve_forever(),
                beat(listener),
                leases(lease, receiver),
            )


if __name__ == "__main__":
    if sys.argv[1:]:
        raise SystemExit(2)
    try:
        asyncio.run(serve())
    except FAILURE:
        raise SystemExit(2) from None
