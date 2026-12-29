"""Clock and platform controls for the same reader used by the web and onion containers."""

import asyncio
import os
import socket
import struct
import time
from types import SimpleNamespace

import pytest

from panicless.stack import relay
from panicless.stream import datagrams, wire
from panicless.stream.model import SCOPE, State
from panicless.stream.monitor import Monitor

NS = 1_000_000_000
MS = 1_000_000
BASE = 1767180000 * NS


def event(i, kind="catalog"):
    return f"<190>Dec 26 13:02:09 myshop: v2|{kind}|200|1|0.019|{i}".encode()


def packet(raw, when):
    return raw, [(socket.SOL_SOCKET, 64, struct.pack("=qq", *divmod(when, NS)))], 0, None


class Local:
    def __init__(self):
        self.items = []
        self.enabled = False

    def setsockopt(self, level, name, value):
        assert (level, name, value) == (socket.SOL_SOCKET, 64, 1)
        self.enabled = True

    def pop(self):
        if not self.items:
            raise BlockingIOError
        return self.items.pop(0)

    def recvmsg(self, limit, size, flags):
        assert self.enabled and limit == 256 and size == socket.CMSG_SPACE(16)
        assert flags == getattr(socket, "MSG_CMSG_CLOEXEC", 0)
        return self.pop()

    def recv(self, limit, flags=0):
        if flags:
            assert self.enabled and limit == 1 and flags == socket.MSG_PEEK | socket.MSG_DONTWAIT
            if not self.items:
                raise BlockingIOError
            return self.items[0][0][:limit]
        assert not self.enabled and limit == wire.MAX_FRAME + 1
        return self.pop()[0]


class Clock:
    base = BASE
    now = 0

    def time_ns(self):
        return self.base + self.now

    def monotonic_ns(self):
        return self.now

    def current(self):
        return 121 + self.now / NS


@pytest.fixture
def lab(monkeypatch):
    s = Local()
    t = Clock()
    monkeypatch.setattr(wire, "time", t)
    monkeypatch.setattr(wire, "sys", SimpleNamespace(platform="linux"))
    monkeypatch.setattr(
        wire, "os", SimpleNamespace(uname=lambda: SimpleNamespace(machine="aarch64"))
    )
    reader = datagrams.DatagramReader(s)
    assert reader.stamped
    return s, t, reader, Monitor.for_datagrams(State(scope=SCOPE), t.current())


@pytest.mark.parametrize("delta", [12_076_153, -12_076_153, 2 * NS])
@pytest.mark.parametrize("role", ["owner", "relay"])
def test_idle_reader_resamples_the_offset_after_another_owner_used_the_socket(lab, role, delta):
    s, t, reader, _ = lab
    buffer = relay.Backlog(s)
    t.now = 12 * NS
    t.base += delta
    if role == "relay":
        buffer.reader.align_if_empty()
    else:
        reader.align_if_empty()
    t.now += 400 * MS
    s.items.extend(packet(event(i), t.base + 12 * NS + i * MS) for i in range(1, 21))
    if role == "relay":
        buffer.collect()
        frames = buffer.frames
    else:
        frames = [reader.read() for _ in range(20)]
    assert frames == [(event(i), 12 * NS + i * MS) for i in range(1, 21)]


@pytest.mark.parametrize("during", [True, False])
def test_new_offset_cannot_cross_a_queued_packet_including_during_calibration(
    lab, monkeypatch, during
):
    s, t, reader, _ = lab
    t.now = 12 * NS
    t.base += 12_076_153

    def arrive():
        s.items.append(packet(event(1), t.base + t.now))
        monkeypatch.setattr(t, "time_ns", lambda: t.base + t.now)
        return t.base + t.now

    if during:
        monkeypatch.setattr(t, "time_ns", arrive)
    else:
        arrive()
    reader.align_if_empty()
    assert len(s.items) == 1
    assert reader.read() == (event(1), None)
    s.items.append(packet(event(2), t.base + t.now))
    reader.align_if_empty()
    assert reader.read() == (event(2), None)
    reader.align_if_empty()
    s.items.append(packet(event(3), t.base + t.now))
    assert reader.read() == (event(3), t.now)


@pytest.mark.parametrize("delta", [8_288_736, -5_439_952])
@pytest.mark.parametrize("queued", [False, True])
def test_unowned_socket_only_updates_clocks_across_proven_empty_intervals(
    lab, monkeypatch, delta, queued
):
    s, t, _, _ = lab
    timers = []
    readers = {}
    backlog = relay.Backlog(s)
    monkeypatch.setattr(relay, "Backlog", lambda sock: backlog)

    def later(seconds, fn):
        assert 0 < seconds <= 0.25
        timers.append(fn)
        return SimpleNamespace(cancel=lambda: timers.remove(fn))

    async def accept(_):
        # The input is quiet for most of one heartbeat period while Compose
        # starts the next reader. The VM clock steps once within that period.
        for n in range(1, 33):
            t.now = n * 250 * MS
            if n == 5:
                t.base += delta
                if queued:
                    s.items.append(packet(event(1), t.base + t.now))
            if timers:
                assert len(timers) == 1
                timers.pop(0)()
        if not queued:
            s.items.append(packet(event(1), t.base + t.now))
        assert len(s.items) == 1
        readers[s]()
        assert not s.items
        raise asyncio.CancelledError

    loop = SimpleNamespace(
        sock_accept=accept,
        call_later=later,
        add_reader=readers.__setitem__,
        remove_reader=readers.pop,
    )
    monkeypatch.setattr(relay, "asyncio", SimpleNamespace(get_running_loop=lambda: loop))
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(relay.leases(None, s))
    assert not readers and not timers
    assert backlog.frames == [(event(1), None if queued else 8 * NS)]


@pytest.mark.parametrize("delta", [8_288_736, -5_439_952])
@pytest.mark.parametrize("queued", [False, True])
def test_final_group_updates_idle_clock_without_crossing_queued_events(
    lab, monkeypatch, delta, queued
):
    s, t, reader, m = lab
    s.items.append(packet(event(1), BASE))
    reader.collect(m, t.current)

    async def advance(_):
        t.now += 10 * MS
        if t.now == (180 if queued else 50) * MS:
            t.base += delta
        if t.now == 180 * MS:
            t.now = 500 * MS
            # Delivery lag makes it possible to distinguish arrival and read clocks.
            s.items.extend(packet(event(i), t.base + (180 + i) * MS) for i in range(2, 21))

    loop = SimpleNamespace(time=lambda: t.now / NS)
    monkeypatch.setattr(
        datagrams, "asyncio", SimpleNamespace(get_running_loop=lambda: loop, sleep=advance)
    )
    asyncio.run(reader.finish_group(m, t.current))
    assert m.state.groups == 1 and not m.state.gaps and not m.state.discarded
    assert m.state.last.values.values["pace"] == pytest.approx(38 if queued else 95)


def test_empty_check_leaves_even_zero_length_datagrams_for_the_monitor():
    sender, receiver = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    with sender, receiver:
        receiver.setblocking(False)
        reader = wire.Arrival(receiver)
        sender.send(b"")
        reader.align_if_empty()
        assert reader.read()[0] == b""
        reader.align_if_empty()
        with pytest.raises(BlockingIOError):
            reader.read()


def test_64_at_a_time_and_real_acceleration(lab):
    s, t, reader, m = lab
    # 7 steady groups, followed by two genuinely fast ones, delivered together.
    t.now = 2 * NS
    for i in range(1, 181):
        stamp = 10 * MS * min(i, 140) + MS * max(0, i - 140)
        s.items.append(packet(event(i), BASE + stamp))
    for n in (64, 128, 180):
        reader.collect(m, t.current)
        assert m.snapshot(t.current()).total == n
    assert [w.phase for w in m.state.history][-4:] == ["normal", "normal", "watch", "alert"]
    assert m.state.active.groups == 7 and m.state.alerts == 1 and m.state.excluded == 2
    assert all(w.at == 123 for w in m.state.history)
    assert m.state.last_alert.changes[0].metric == "pace"


@pytest.mark.parametrize("pause_at", ["install", "read"])
def test_a_scheduler_pause_between_clock_reads_does_not_invent_a_jump(lab, monkeypatch, pause_at):
    s, t, _, _ = lab

    # Both clocks advance together. Only the thread was descheduled in between.
    def sample():
        value = t.base + t.now
        t.now += 3 * MS
        monkeypatch.setattr(t, "time_ns", lambda: t.base + t.now)
        return value

    t.now = NS
    if pause_at == "install":
        monkeypatch.setattr(t, "time_ns", sample)
    backlog = relay.Backlog(s)
    t.now = 2 * NS
    if pause_at == "read":
        monkeypatch.setattr(t, "time_ns", sample)
    s.items.extend(packet(event(i), BASE + NS + i * MS) for i in range(1, 21))
    backlog.collect()
    assert backlog.frames == [(event(i), NS + i * MS) for i in range(1, 21)]


def test_repeated_scheduler_pauses_are_bounded_and_do_not_hide_a_clock_jump(lab, monkeypatch):
    s, t, _, _ = lab
    backlog = relay.Backlog(s)
    t.now = NS
    calls = []

    def interrupted():
        wall = t.base + t.now
        t.now += 3 * MS
        calls.append(wall)
        if len(calls) == 1:
            t.base += 5 * MS
        return wall

    monkeypatch.setattr(t, "time_ns", interrupted)
    s.items.append(packet(event(1), BASE + 5 * MS))
    backlog.collect()
    assert len(calls) == 3 and backlog.frames == [(event(1), None)]
    monkeypatch.setattr(t, "time_ns", lambda: t.base + t.now)
    s.items.append(packet(event(2), t.base + 10 * MS))
    backlog.collect()
    assert backlog.frames[-1] == (event(2), None)
    s.items.append(packet(event(3), t.base + 20 * MS))
    backlog.collect()
    assert backlog.frames[-1] == (event(3), 20 * MS)


@pytest.mark.parametrize("delta", [3 * NS, -3 * NS, 2 * MS, -2 * MS])
def test_clock_jump_discards_timing_until_empty_including_next_callback(lab, delta):
    s, t, reader, m = lab
    t.now = NS
    for i in range(1, 11):
        s.items.append(packet(event(i), BASE + i * 10 * MS))
    reader.collect(m, t.current)
    assert m.snapshot(t.current()).partial == 10
    t.now = 2 * NS
    t.base += delta
    for i in range(11, 101):
        s.items.append(packet(event(i), t.base + i * 10 * MS))
    reader.collect(m, t.current)
    assert len(s.items) == 26
    reader.collect(m, t.current)
    assert m.state.history[0].values.values["pace"] == pytest.approx(19)
    assert all(w.values.values["pace"] == 950 for w in m.state.history[1:])
    assert not m.state.gaps and not m.state.invalid
    t.now = 3 * NS
    s.items.extend(packet(event(i), t.base + 2 * NS + i * MS * 5) for i in range(101, 121))
    reader.collect(m, t.current)
    assert m.state.last.values.values["pace"] == pytest.approx(200)


@pytest.mark.parametrize("delta", [3 * NS, -3 * NS, 2 * MS, -2 * MS])
def test_clock_recovers_for_the_next_batch_held_between_observers(lab, delta):
    s, t, _, _ = lab
    buffer = relay.Backlog(s)
    t.now = 2 * NS
    t.base += delta
    for i in range(1, 81):
        s.items.append(packet(event(i), t.base + i * 10 * MS))
    buffer.collect()
    assert len(buffer.frames) == wire.BATCH
    buffer.collect()
    assert len(buffer.frames) == 80 and all(stamp is None for _, stamp in buffer.frames)
    # This time the socket really drained. Wall and monotonic clocks agree again.
    t.now = 3 * NS
    for i in range(81, 101):
        s.items.append(packet(event(i), t.base + 2 * NS + i * 5 * MS))
    buffer.collect()
    assert buffer.frames[80:] == [(event(i), 2 * NS + i * 5 * MS) for i in range(81, 101)]


def test_plain_socket_never_returns_a_truncated_event(monkeypatch):
    sender, receiver = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    with sender, receiver:
        monkeypatch.setattr(wire, "_enable", lambda _: False)
        receiver.setblocking(False)
        reader = wire.Arrival(receiver)
        full = b"x" * wire.MAX_FRAME
        sender.send(full)
        sender.send(full + b"y")
        sender.send(event(1))
        assert reader.read() == (full, None)
        assert reader.read() == (b"", None)
        assert reader.read() == (event(1), None)


@pytest.mark.parametrize(
    "mode",
    [
        "no-data",
        "mistyped",
        "level",
        "short",
        "future",
        "too-old",
        "reordered",
        "duplicate",
        "truncated",
        "bad-ns",
        "negative",
    ],
)
def test_unusable_timing_never_hides_a_valid_event(lab, mode):
    s, t, reader, m = lab
    t.now = 40 * NS
    for i in range(1, 41):
        msg = packet(event(i), BASE + 39 * NS + i * 10 * MS)
        if i == 12:
            f, control, flags, peer = msg
            level, kind, data = control[0]
            modified = {
                "no-data": [],
                "mistyped": [(level, 1000, data)],
                "level": [(level + 1, kind, data)],
                "short": [(level, kind, data[:8])],
                "future": packet(f, BASE + t.now + 1)[1],
                "too-old": packet(f, BASE)[1],
                "reordered": packet(f, BASE + 39 * NS + 9 * 10 * MS)[1],
                "duplicate": control * 2,
                "truncated": control,
                "bad-ns": [(level, kind, struct.pack("=qq", BASE // NS + 38, NS + 120 * MS))],
                "negative": [(level, kind, struct.pack("=qq", -1, 7))],
            }[mode]
            msg = (f, modified, socket.MSG_CTRUNC if mode == "truncated" else flags, peer)
        s.items.append(msg)
    reader.collect(m, t.current)
    assert [v.values.values["pace"] for v in m.state.history] == [950, 100]
    snap = m.snapshot(t.current())
    assert snap.total == 40 and snap.minute == 40 and snap.delivery == "live"
    assert not m.state.invalid and not m.state.gaps


@pytest.mark.parametrize("connected,delivery", [(False, "waiting"), (True, "degraded")])
def test_truncated_body_is_not_a_valid_signal(lab, connected, delivery):
    s, t, reader, m = lab
    if connected:
        s.items.append(packet(event(1), BASE))
    valid, control, _, _ = packet(event(2), BASE)
    s.items.append((valid, control, socket.MSG_TRUNC, None))
    reader.collect(m, t.current)
    snap = m.snapshot(t.current())
    assert m.state.invalid == 1 and snap.delivery == delivery
    assert snap.total == int(connected) and not snap.partial


@pytest.mark.parametrize("flags", [0, socket.MSG_CTRUNC, socket.MSG_TRUNC])
def test_unneeded_file_descriptors_closed_even_if_control_truncated(flags):
    with open(os.devnull, "rb") as source:
        fds = [os.dup(source.fileno()) for _ in range(2)]
        control = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("ii", *fds))]
        assert wire._timestamp(control, flags) is None
        for fd in fds:
            with pytest.raises(OSError):
                os.fstat(fd)
        assert source.read() == b""


@pytest.mark.parametrize(
    "os_name,arch,attempt",
    [
        ("darwin", "arm64", False),
        ("linux", "s390x", False),
        ("linux", "riscv64", False),
        ("linux", "aarch64", True),
        ("linux", "x86_64", True),
    ],
)
def test_no_platform_support_preserves_normal_reader(monkeypatch, os_name, arch, attempt):
    s = Local()
    seen = []

    def unavailable(*args):
        seen.append(args)
        raise OSError("option unavailable")

    monkeypatch.setattr(s, "setsockopt", unavailable)
    monkeypatch.setattr(wire, "sys", SimpleNamespace(platform=os_name))
    monkeypatch.setattr(wire, "os", SimpleNamespace(uname=lambda: SimpleNamespace(machine=arch)))
    reader = datagrams.DatagramReader(s)
    assert not reader.stamped and bool(seen) == attempt
    m = Monitor(State(scope=SCOPE), 0)
    for i in range(1, 21):
        s.items.append(packet(event(i), BASE))
        reader.collect(m, lambda i=i: i / 20)
    assert m.state.last.values.values["pace"] == pytest.approx(20)


def test_local_socket_stamp_precedes_read_when_kernel_supports_it():
    sender, receiver = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    with sender, receiver:
        receiver.setblocking(False)
        reader = datagrams.DatagramReader(receiver)
        start = time.monotonic_ns()
        assert sender.send(event(1)) == len(event(1))
        end = time.monotonic_ns()
        time.sleep(0.015)
        raw, at = reader._read()
        assert raw == event(1)
        if reader.stamped:
            assert at is not None and start - 2 * MS <= at <= end + 2 * MS
        else:
            assert at is None


@pytest.mark.parametrize("initial", [0, 1, 18, 19, 20])
def test_shared_shutdown_leaves_the_following_group_with_the_new_owner(lab, initial):
    s, t, reader, m = lab
    t.now = NS
    frames = [packet(event(i), BASE + i * MS * 10) for i in range(1, 42)]
    s.items.extend(frames[:initial])
    reader.collect(m, t.current)

    async def trial():
        finish = asyncio.create_task(reader.finish_group(m, t.current))
        await asyncio.sleep(0)
        s.items.extend(frames[initial:])
        await asyncio.wait_for(finish, 1)

    asyncio.run(trial())
    m.close()
    assert m.state.groups == int(bool(initial))
    assert m.state.discarded == m.state.gaps == 0
    assert s.items == frames[20 if initial else 0 :]
    after = Monitor.for_datagrams(m.state, t.current())
    reader.collect(after, t.current)
    assert after.snapshot(t.current()).total == 41
    assert after.state.groups == 2 and after.state.gaps == int(bool(initial))


@pytest.mark.parametrize("spacing,groups,seconds", [(300, 1, 5.7), (600, 0, 8.0), (None, 0, 2.0)])
def test_grace_covers_slow_continuous_visits_but_ends_on_silence_or_deadline(
    lab, monkeypatch, spacing, groups, seconds
):
    s, t, reader, m = lab
    s.items.append(packet(event(1), BASE))
    reader.collect(m, t.current)

    async def advance(_):
        t.now += 10 * MS
        if spacing and t.now % (spacing * MS) == 0:
            s.items.append(packet(event(1 + t.now // (spacing * MS)), BASE + t.now))

    loop = SimpleNamespace(time=lambda: t.now / NS)
    monkeypatch.setattr(
        datagrams, "asyncio", SimpleNamespace(get_running_loop=lambda: loop, sleep=advance)
    )
    asyncio.run(reader.finish_group(m, t.current))
    m.close()
    assert m.state.groups == groups
    assert t.now / NS == pytest.approx(seconds)
    assert m.state.discarded == (0 if groups else (14 if spacing else 1))
    assert m.state.gaps == 0


@pytest.mark.parametrize("cause", ["idle", "timeout", "lost", "invalid", "pulses"])
def test_finish_does_not_invent_data_or_wait_indefinitely(lab, cause):
    s, t, reader, m = lab
    t.now = NS
    s.items.append(packet(event(1), BASE))
    reader.collect(m, t.current)
    if cause == "idle":
        t.now = 4 * NS
        s.items.append(packet(event(2), BASE + t.now))
    elif cause == "lost":
        s.items.extend(packet(event(i), BASE) for i in range(3, 5))
    elif cause == "invalid":
        s.items.extend([packet(b"unknown", BASE), packet(event(2), BASE)])
    elif cause == "pulses":
        s.items.extend(packet(event(i, "pulse"), BASE) for i in range(2, 515))

    async def trial():
        await asyncio.wait_for(
            reader.finish_group(m, t.current, budget=0.02 if cause == "timeout" else 2), 0.5
        )

    asyncio.run(trial())
    m.close()
    assert m.state.groups == 0
    assert m.state.discarded == (2 if cause == "lost" else 1)
    assert m.state.gaps == int(cause in ("lost", "invalid"))
    assert m.state.invalid == int(cause == "invalid")
    assert len(s.items) == int(cause != "timeout")
