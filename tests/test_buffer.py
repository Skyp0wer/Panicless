"""Offline observations stay scoped, bounded, ordered and reversible before ACK."""

import array
import asyncio
import os
import socket
import time
from collections import deque
from types import SimpleNamespace

import pytest

from panicless.stack import relay
from panicless.stream import receiver, wire
from panicless.stream.datagrams import DatagramReader
from panicless.stream.receiver import Lease, identity


def decode(frames):
    packets = iter(wire.packets(frames))
    client = SimpleNamespace(recv=lambda size: next(packets))
    got = wire.pending(client, wire.offer(len(frames)))
    assert not list(packets)
    return got


@pytest.mark.parametrize("count", [0, 1, 63, 64, 65, 81, wire.CAPACITY])
def test_local_event_framing_has_no_implicit_truncation(count):
    frames = [(bytes([n % 256]) * (n % 257), n if n % 3 else None) for n in range(count)]
    assert decode(frames) == deque(frames)
    with pytest.raises(ValueError):
        wire.offer(wire.CAPACITY + 1)
    with pytest.raises(ValueError):
        list(wire.packets([(b"x" * 257, None)]))


@pytest.mark.parametrize(
    "message,packet",
    [
        (b"v2", b""),
        (b"v3\x00\x00", b""),
        (b"v5\x00\x00", b""),
        (wire.OFFER.pack(wire.VERSION, wire.CAPACITY + 1), b""),
        (wire.offer(1), b""),
        (wire.offer(1), b"X" * (wire.MAX_PACKET + 1)),
        (wire.offer(1), wire.RECORD.pack(0, -2)),
        (wire.offer(1), wire.RECORD.pack(wire.MAX_FRAME + 1, 0) + b"x" * 257),
        (wire.offer(1), wire.RECORD.pack(2, 0) + b"x"),
        (wire.offer(1), wire.RECORD.pack(1, 0) + b"xx"),
        (wire.offer(2), wire.RECORD.pack(1, 0) + b"x"),
    ],
)
def test_queue_protocol_rejects_bad_envelopes(message, packet):
    with pytest.raises(ValueError):
        wire.pending(SimpleNamespace(recv=lambda size: packet), message)


def test_backlog_keeps_original_timestamps_unless_stale_or_invalid():
    stamp = time.monotonic_ns()
    frames = [(b"a", stamp), (b"old", stamp - 40 * 10**9), (b"future", stamp + 10**10)]
    if frames[1][1] < 0:
        frames[1] = (b"old", None)
    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    with a, b:
        reader = DatagramReader(b, decode(frames))
        a.send(b"live")
        assert reader._read() == frames[0]
        assert reader._read() == (b"old", None)
        assert reader._read() == (b"future", None)
        assert reader._read()[0] == b"live"


@pytest.mark.parametrize("state", ["empty", "fills", "full"])
def test_idle_sampling_stops_on_capacity_and_on_handoff(monkeypatch, state):
    async def test():
        monkeypatch.setattr(wire, "IDLE_POLL", 0.001)
        monkeypatch.setattr(wire, "CAPACITY", 2)
        loop = asyncio.get_running_loop()
        a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        with a, b:
            b.setblocking(False)
            storage = relay.Backlog(b)
            if state == "full":
                storage.frames = [(b"A", None), (b"B", None)]
            ticks = []
            active = asyncio.Event()

            def sample():
                ticks.append(len(storage.frames))
                if len(ticks) == 2:
                    active.set()

            async def accept(_):
                if state != "full":
                    await asyncio.wait_for(active.wait(), 2)
                if state == "fills":
                    a.send(b"A")
                    a.send(b"B")
                    async with asyncio.timeout(2):
                        while len(storage.frames) != 2:
                            await asyncio.sleep(0.001)
                if state != "empty":
                    a.send(b"waiting")
                    await asyncio.sleep(0.01)
                    assert not loop.remove_reader(b)
                return "new", "reader"

            monkeypatch.setattr(storage.reader, "align_if_empty", sample)
            monkeypatch.setattr(loop, "sock_accept", accept)
            assert await storage.accept(None) == ("new", "reader")
            assert not loop.remove_reader(b)
            n = len(ticks)
            assert n == 0 if state == "full" else n >= 2
            assert all(value < wire.CAPACITY for value in ticks)
            a.send(b"new")
            await asyncio.sleep(0.01)
            assert len(ticks) == n
            if state != "empty":
                assert [v for v, _ in storage.frames] == [b"A", b"B"]
                assert b.recv(32) == b"waiting"
            assert b.recv(32) == b"new"

    asyncio.run(test())


def test_full_gap_buffer_does_not_read_past_its_limit(monkeypatch):
    async def test():
        monkeypatch.setattr(wire, "CAPACITY", 2)
        a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        with a, b:
            b.setblocking(False)
            backlog = relay.Backlog(b)
            for x in (b"first", b"second", b"third"):
                a.send(x)
            asyncio.get_running_loop().add_reader(b, backlog.collect)
            backlog.collect()
            assert [v for v, _ in backlog.frames] == [b"first", b"second"]
            assert b.recv(32) == b"third"
            assert not asyncio.get_running_loop().remove_reader(b)

    asyncio.run(test())


@pytest.mark.parametrize(
    "error",
    [
        None,
        "no-fd",
        "multiple",
        "extra",
        "short",
        "oversize",
        "truncated",
        "partial",
        "owned",
        "exception",
    ],
)
def test_queue_takes_one_noninheritable_socket_and_closes_every_copy(monkeypatch, error):
    # Exercise the Linux call contract even when the test runner lacks the flag.
    flag = 0x40000000
    monkeypatch.setattr(socket, "MSG_CMSG_CLOEXEC", flag, raising=False)
    handles = []
    body = wire.offer(0) + b"tail"

    class Control:
        def recvmsg(self, size, room, options):
            assert size == wire.OFFER.size + wire.MAX_TAIL + 1
            assert room == socket.CMSG_SPACE(array.array("i").itemsize)
            assert options == flag
            for _ in range({"no-fd": 0, "multiple": 2}.get(error, 1)):
                handles.append(os.dup(origin.fileno()))
            if error == "owned":
                os.set_inheritable(handles[0], True)
            raw = array.array("i", handles).tobytes()
            fields = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, raw)] if raw else []
            if error == "extra":
                fields.append((socket.SOL_SOCKET, 0, b""))
            if error == "partial":
                fields[0] = (socket.SOL_SOCKET, socket.SCM_RIGHTS, raw + b"z")
            message = {"short": b"v", "oversize": b"_" * size}.get(error, body)
            return message, fields, socket.MSG_CTRUNC if error == "truncated" else flag, None

    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as origin:

        def use():
            with receiver.receive_offer(Control()) as (data, received):
                assert error in (None, "exception") and data == body
                assert not received.get_inheritable() and received.fileno() == handles[0]
                if error == "exception":
                    raise RuntimeError("local reader cancelled")

        if error:
            with pytest.raises(RuntimeError if error == "exception" else ValueError):
                use()
        else:
            use()
        for fd in handles:
            with pytest.raises(OSError):
                os.fstat(fd)
        assert origin.fileno() >= 0


def test_native_offer_keeps_inheritance_disabled_for_the_next_program():
    ctrl, client = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    marker = wire.offer(0) + b"prior"
    with ctrl, client, a, b:
        assert socket.send_fds(ctrl, [marker], [a.fileno()]) == len(marker)
        with receiver.receive_offer(client) as (data, copy):
            assert data == marker and not copy.get_inheritable()
            b.send(b"event")
            assert copy.recv(5) == b"event"
        assert copy.fileno() == -1
        b.send(b"other")
        assert a.recv(5) == b"other"


@pytest.mark.parametrize("ack", [True, False])
def test_unconfirmed_transfer_keeps_the_buffer(ack):
    async def test():
        a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        s, c = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        with a, b, s, c:
            b.setblocking(False)
            s.setblocking(False)
            backlog = relay.Backlog(b)
            backlog.release(b"prior")
            a.send(b"old")
            backlog.collect()
            expected = deque(backlog.frames)
            assert expected[0][0] == b"old"
            a.send(b"later")
            c.send(b"ok" if ack else b"no")
            if ack:
                await backlog.transfer(s)
                assert not backlog.frames and not backlog.tail and backlog.expiry is None
            else:
                with pytest.raises(ValueError):
                    await backlog.transfer(s)
                assert deque(backlog.frames) == expected and backlog.tail == b"prior"
            with receiver.receive_offer(c) as (data, live):
                assert data[wire.OFFER.size :] == b"prior" and not live.get_inheritable()
                assert wire.pending(c, data[: wire.OFFER.size]) == expected
                assert live.recv(32) == b"later"

    asyncio.run(test())


def test_only_small_handover_messages_can_wait_briefly_for_the_same_owner(monkeypatch):
    async def test():
        monkeypatch.setattr(wire, "STALE", 0.01)
        a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        with a, b:
            b.setblocking(False)
            storage = relay.Backlog(b)
            storage.release(b"x" * (wire.MAX_TAIL + 1))
            assert not storage.tail and storage.expiry is None
            a.send(b"one")
            storage.collect()
            storage.release(b"partial")
            await asyncio.sleep(0.03)
            assert not storage.tail and storage.expiry is None and storage.frames
            storage.release(b"partial")
            storage.reset()
            assert not storage.tail and storage.expiry is None and not storage.frames

    asyncio.run(test())


def test_lease_follows_owner_even_if_socket_identity_did_not_change(monkeypatch, tmp_path):
    key = (3, 5)
    path = tmp_path / "events.sock"
    monkeypatch.setattr(receiver, "identity", lambda name: key)
    a, b = socket.socketpair()
    with a, b:
        lease = Lease(a, key, deque())
        assert lease.current(path)
        key = (3, 6)
        assert not lease.current(path)
        key = lease.key
        assert lease.current(path)
        b.close()
        assert not lease.current(path)


def test_signal_path_cannot_be_a_file_or_symlink(tmp_path):
    path = tmp_path / "events.sock"
    path.touch()
    other = tmp_path / "link"
    other.symlink_to(path)
    for name in (path, other):
        with pytest.raises(ValueError):
            identity(name)
